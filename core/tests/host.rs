use malt_core::{
    host::Computer,
    json::{decode, encode},
    query::Request,
    tree::*,
    writer::*,
    *,
};
#[test]
fn host_lifecycle() {
    let mut computer = Computer::default();
    let state = State::new(Descriptor::map(Profile::Kzg4096));
    let raw = encode(&state).unwrap();
    let h: Handle = decode(&computer.create(&raw).unwrap()).unwrap();
    let b = computer.export(&h.handle).unwrap();
    assert_eq!(host::prepare(&raw).unwrap(), b);
    let mut new = state.clone();
    let target = Cid::raw(b"target");
    new.insert(b"x", target.clone());
    let delta = Delta {
        changes: vec![Change {
            label: vec![120],
            before: None,
            after: Some(target.to_string()),
        }],
        ..Delta::default()
    };
    let other: Handle =
        decode(&computer.apply(&h.handle, &encode(&delta).unwrap()).unwrap()).unwrap();
    let next = computer.export(&other.handle).unwrap();
    assert_eq!(host::update(&b, &encode(&new).unwrap()).unwrap(), next);
    let imported: Handle = decode(&computer.import(&next).unwrap()).unwrap();
    assert_eq!(imported.root, other.root);
    let w = computer.0.get(&other.handle).unwrap();
    let mut streamed = Vec::new();
    w.write_candidate(&mut streamed).unwrap();
    assert_eq!(streamed, next);
    assert!(w.write_candidate(&mut [0u8; 32][..]).is_err());
    let request = encode(&Request::binding(w.root(), b"x")).unwrap();
    let r = host::execute(&request, w.nodes()).unwrap();
    host::verify(&request, &r).unwrap();
    let mut batch = Batch {
        profile: BATCH.into(),
        transaction_id: "tx".into(),
        base: h.root.clone(),
        root: other.root.clone(),
        candidates: vec![decode(&b).unwrap(), decode(&next).unwrap()],
    };
    let data = encode(&batch).unwrap();
    let receipt = Receipt {
        profile: RECEIPT.into(),
        transaction_id: "tx".into(),
        base: h.root,
        root: other.root.clone(),
        digest: host::validate_batch(&data).unwrap(),
        durable_boundary: "ok".into(),
    };
    assert_eq!(
        host::validate_receipt(&data, &encode(&receipt).unwrap()).unwrap(),
        other.root
    );
    let ipa = Computer::for_profile(Profile::Ipa256);
    assert!(ipa.validate_batch(&data).is_err());
    let ack = encode(&receipt).unwrap();
    assert_eq!(ipa.validate_receipt(&data, &ack).unwrap(), other.root);
    let invalid = String::from_utf8(data)
        .unwrap()
        .replace("\"vc_profile\":1", "\"vc_profile\":99");
    assert!(decode::<Batch>(invalid.as_bytes()).is_err());
    assert!(ipa.validate_receipt(invalid.as_bytes(), &ack).is_err());
    batch.candidates.swap(0, 1);
    assert!(batch.validate().is_err());
    computer.discard(&h.handle).unwrap();
    computer.clear();
    assert!(computer.export(&other.handle).is_err());
}
#[test]
fn strict_requests() {
    let root = Descriptor::map(Profile::Kzg4096).root(&[0; 48]).unwrap();
    let s = String::from_utf8(encode(&Request::binding(&root, b"x")).unwrap()).unwrap();
    for bad in [
        s.replace("eA==", "eB=="),
        s.replace("\"steps\":[]", "\"steps\":[],\"steps\":[]"),
        s.replace("\"steps\":[]", "\"steps\":[],\"unknown\":1"),
        s.replace("\"eA==\"", "null"),
        s.replace("[]", &format!("[{}]", vec!["\"YQ==\""; 257].join(","))),
        format!("{s}{{}}"),
    ] {
        assert!(decode::<Request>(bad.as_bytes()).is_err(), "{bad}")
    }
    assert!(decode::<Request>(b"[]").is_err())
}

#[test]
fn normalized_empty_state() {
    let raw=br#"{"descriptor":{"version":0,"layout":1,"derivation_profile":2,"vc_profile":2},"entries":null,"payload_cid":null}"#;
    let s: State = decode(raw).unwrap();
    assert_eq!(encode(&s).unwrap(), raw);
    let w = Writer::build(s).unwrap();
    assert!(String::from_utf8(encode(&w.export()).unwrap())
        .unwrap()
        .contains("\"entries\":[]"));
}

#[test]
fn sparse_kzg_candidates_survive_roundtrip_and_batch() {
    // Each pair shares one root slot and occupies two child slots. The old
    // expansion estimate rejected even a single 641-node candidate.
    let mut state = State::new(Descriptor::direct_map(Profile::Kzg4096));
    let target = Cid::raw(b"test");
    for slot in 0u32..640 {
        for digit in 0..2 {
            let mut key = [0; 32];
            key[..4].copy_from_slice(&((slot << 20) | (digit << 8)).to_be_bytes());
            state.insert(key, target.clone());
        }
    }
    let mut host = Computer::for_profile(Profile::Kzg4096);
    let raw = encode(&state).unwrap();
    let first = host.prepare(&raw).unwrap();
    let handle: Handle = decode(&host.import(&first).unwrap()).unwrap();
    assert_eq!(host.export(&handle.handle).unwrap(), first);
    assert_eq!(host.update(&first, &raw).unwrap(), first);
    state.entries[0].target = Cid::raw(b"next");
    let second = host.update(&first, &encode(&state).unwrap()).unwrap();
    let base: Candidate = decode(&first).unwrap();
    assert_eq!(base.nodes.len(), 641);
    assert_eq!(base.encode().unwrap(), first);
    let changed: Candidate = decode(&second).unwrap();
    assert_eq!(changed.previous, base.root);
    let batch = Batch {
        profile: BATCH.into(),
        transaction_id: "roundtrip".into(),
        base: base.root.clone(),
        root: changed.root.clone(),
        candidates: vec![base, changed],
    };
    let expected = batch.digest().unwrap();
    let data = encode(&batch).unwrap();
    drop(batch);
    assert_eq!(host.validate_batch(&data).unwrap(), expected);
}

#[test]
fn session_quotas_are_explicit() {
    let writer = Writer::build(State::new(Descriptor::map(Profile::Ipa256))).unwrap();
    let mut session = Session::default();
    for _ in 0..65 {
        session.retain(writer.clone()).unwrap();
    }
    let mut bounded = Session::new(1, writer.charge());
    bounded.retain(writer.clone()).unwrap();
    assert!(bounded.retain(writer).is_err());
}

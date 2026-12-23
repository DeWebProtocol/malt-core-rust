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

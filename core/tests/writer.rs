use malt_core::{query::*, tree::*, writer::*, *};
fn batch(w: &Writer) -> Batch {
    Batch {
        profile: BATCH.into(),
        transaction_id: "test-1".into(),
        base: w.root().to_string(),
        root: w.root().to_string(),
        candidates: vec![w.export()],
    }
}

#[test]
fn sparse_host_input_preserves_normalization_and_rejects_bad_vectors() -> Result<()> {
    for profile in [Profile::Kzg4096, Profile::Ipa256] {
        let mut state = State::new(Descriptor::direct_map(profile));
        state.insert([0; 32], Cid::raw(b"first"));
        state.insert([255; 32], Cid::raw(b"last"));
        let writer = Writer::build(state)?;
        let mut b = batch(&writer);
        let initial = b.digest()?;
        // The Go projection distinguishes empty bytes from a null slot.
        b.candidates[0].nodes[0].cells[1] = Some(json::Bytes(vec![]));
        let digest = b.validate()?;
        assert_ne!(initial, digest);
        let raw = serde_json::to_vec_pretty(&b).unwrap();
        assert_eq!(host::validate_batch(&raw)?, digest);
        let receipt = Receipt {
            profile: RECEIPT.into(),
            transaction_id: b.transaction_id.clone(),
            base: b.base.clone(),
            root: b.root.clone(),
            digest,
            durable_boundary: "ok".into(),
        };
        let ack = json::encode(&receipt)?;
        assert_eq!(host::validate_receipt(&raw, &ack)?, b.root);
        let candidate = &mut b.candidates[0];
        candidate.nodes[0].cells.swap(0, 1);
        assert!(host::Computer::default()
            .import(&candidate.encode()?)
            .is_err());
        candidate.nodes[0].cells.pop();
        let short = json::encode(&b)?;
        assert!(host::validate_batch(&short).is_err());
        assert!(host::validate_receipt(&short, &ack).is_err());
    }
    Ok(())
}
#[test]
fn batch_binding() {
    let corpus: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/vectors/interop.json")).unwrap();
    for (i, p) in [Profile::Kzg4096, Profile::Ipa256].into_iter().enumerate() {
        let mut s = State::new(Descriptor::map(p));
        s.insert(b"abc", "bafkqaaa".parse().unwrap());
        let w = Writer::build(s).unwrap();
        let b = batch(&w);
        let mut b: Batch = json::decode(&json::encode(&b).unwrap()).unwrap();
        let digest = b.validate().unwrap();
        assert_eq!(digest, corpus["batches"][i]["batch_digest"]);
        let receipt = Receipt {
            profile: RECEIPT.into(),
            transaction_id: b.transaction_id.clone(),
            base: b.base.clone(),
            root: b.root.clone(),
            digest,
            durable_boundary: "test".into(),
        };
        receipt.validate(&b).unwrap();
        let mut stale = b.clone();
        stale.candidates[0].state.entries[0].target = corpus["batches"][i]["stale_target"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let raw = json::encode(&stale).unwrap();
        assert!(host::validate_batch(&raw).is_err());
        assert!(receipt.validate(&stale).is_err());
        let ack = Receipt {
            digest: corpus["batches"][i]["stale_digest"]
                .as_str()
                .unwrap()
                .into(),
            ..receipt.clone()
        };
        assert_eq!(
            host::validate_receipt(&raw, &json::encode(&ack).unwrap()).unwrap(),
            b.root
        );
        stale.candidates[0].nodes[0].cells.pop();
        assert!(stale.digest().is_err());
        b.transaction_id.push('0');
        assert!(receipt.validate(&b).is_err());
        b.candidates[0].nodes[0].cells.swap(0, 1);
        let occupied = b.candidates[0].nodes[0]
            .cells
            .iter()
            .position(Option::is_some)
            .unwrap();
        b.candidates[0].nodes[0].cells[occupied] = None;
        assert!(b.validate().is_err())
    }
}
#[test]
fn branching() {
    let p = Profile::Ipa256;
    let mut s = State::new(Descriptor::direct_map(p));
    let mut k = [0; 32];
    k[31] = 1;
    s.insert(k, Cid::raw(b"one"));
    s.insert([0; 32], Cid::raw(b"zero"));
    let w = Writer::build(s).unwrap();
    let old = w.root().clone();
    assert_eq!(snapshot(&old, w.nodes(), 2).unwrap(), *w.state());
    assert!(snapshot(&old, w.nodes(), 1).is_err());
    let delta = Delta {
        changes: vec![Change {
            label: k.to_vec(),
            before: Some(Cid::raw(b"one").to_string()),
            after: None,
        }],
        ..Default::default()
    };
    let changed = w.apply(&delta).unwrap();
    assert!(changed.apply(&delta).is_err());
    assert!(changed.lookup(&k).unwrap().is_none());
    assert_eq!(old, *w.root());
    assert_eq!(changed.export().nodes.len(), 1);
    let mut session = Session::new(2, 1 << 24);
    let h = session.retain(w).unwrap();
    let other = session.apply(&h.handle, &delta).unwrap();
    assert_eq!(other.root, changed.root().to_string());
    assert!(session.apply(&h.handle, &delta).is_err());
    session.discard(&h.handle).unwrap();
    session.clear();
    assert!(session.get(&other.handle).is_err());
    assert_ne!(session.retain(changed).unwrap().handle, h.handle);
}
#[test]
fn list_boundaries() {
    for p in [Profile::Ipa256, Profile::Kzg4096] {
        let mut s = State::new(Descriptor::list(p));
        let target = Cid::raw(b"v");
        s.insert((u64::MAX - 1).to_be_bytes(), target.clone());
        s.insert(0u64.to_be_bytes(), target.clone());
        let w = Writer::build(s).unwrap();
        assert_eq!(w.count().unwrap(), u64::MAX);
        assert!(w.append(std::slice::from_ref(&target)).is_err());
        assert_eq!(snapshot(w.root(), w.nodes(), 2).unwrap(), *w.state());
        let q = Request::range(w.root(), u64::MAX - 2, None);
        let result = execute(&q, w.nodes()).unwrap();
        verify(&q, &result).unwrap();
        let data = wire::encode(&q, &result).unwrap();
        assert_eq!(
            wire::verify(&q, &data[..]).unwrap().segments,
            vec![None, Some(target.clone())]
        );
        let reduced = w.truncate(42).unwrap();
        assert_eq!(reduced.count().unwrap(), 1);
        let (extended, start) = reduced.append(&[target]).unwrap();
        assert_eq!(start, 1);
        assert_eq!(extended.count().unwrap(), 2);
    }
}

#[test]
fn shared_subtrees_are_charged_per_occurrence() {
    let mut s = State::new(Descriptor::list(Profile::Ipa256));
    let target = Cid::raw(b"content");
    for i in [0u64, 256] {
        s.insert(i.to_be_bytes(), target.clone())
    }
    let w = Writer::build(s).unwrap();
    assert_eq!(w.export().nodes.len(), 2);
    let overhead = 256 + 32 * 256 + 2 * 32;
    let bindings = 256 + 2 * (256 + 2 * (8 + target.bytes().len()));
    assert_eq!(
        w.charge(),
        (bindings + 3 * overhead + 2 * (9 + 2 * 33 + 2 * (1 + target.bytes().len()))) as u64
    );
    assert!(Session::new(1, w.charge() - 1).retain(w).is_err())
}

#[test]
fn empty_vectors_and_metadata() {
    for profile in [Profile::Kzg4096, Profile::Ipa256] {
        let map = Writer::build(State::new(Descriptor::map(profile))).unwrap();
        let b = prove(map.root(), b"missing", map.nodes()).unwrap();
        b.verify(map.root(), b"missing").unwrap();
        assert!(!b.present);
        let list = Writer::build(State::new(Descriptor::list(profile))).unwrap();
        assert!(list.append(&[]).is_err());
        let (meta, b) = read_metadata(list.root(), list.nodes()).unwrap();
        let v = RangeVerifier::new(list.root(), &b).unwrap();
        assert_eq!(&meta, v.metadata());
        assert!(v.segment(0, &b).is_err());
    }
}

#[test]
fn standalone_import_accepts_multibase_but_batches_are_canonical() {
    let w = Writer::build(State::new(Descriptor::map(Profile::Ipa256))).unwrap();
    let mut b = batch(&w);
    let alternative = multibase::encode(multibase::Base::Base58Btc, w.root().bytes());
    b.candidates[0].root = alternative;
    let imported = b.candidates[0].import().unwrap();
    assert_eq!(imported.root(), w.root());
    assert!(b.validate().is_err());
    b.candidates[0] = imported.export();
    let prev = Writer::build(State::new(Descriptor::list(Profile::Ipa256))).unwrap();
    b.candidates[0].previous = multibase::encode(multibase::Base::Base58Btc, prev.root().bytes());
    assert_eq!(b.candidates[0].import().unwrap().export(), b.candidates[0]);
    assert!(b.validate().is_err());
    b.candidates[0].previous = prev.root().to_string();
    b.validate().unwrap();
}

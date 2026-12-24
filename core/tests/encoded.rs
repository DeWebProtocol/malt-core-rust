use malt_core::{encoded::*, tree::*, *};
#[derive(Default)]
struct Memory(ArcSet);
impl ArcLookup for Memory {
    fn batch_get(&self, scope: &str, keys: &[String]) -> Result<ArcSet> {
        assert_eq!(scope, "scope");
        match_paths(keys)?;
        Ok(keys
            .iter()
            .filter_map(|k| self.0.get(k).map(|v| (k.clone(), v.clone())))
            .collect())
    }
}
impl ArcUpdater for Memory {
    fn update_node(&mut self, scope: &str, id: Cid, values: ArcSet) -> Result<()> {
        assert_eq!(scope, "scope");
        assert!(id.root().is_err());
        assert_eq!(identity(&parse_identity(&id)?)?, id);
        self.0.extend(values);
        Ok(())
    }
}
#[test]
fn encoded_nodes() {
    let mut store = Encoded {
        scope: "scope".into(),
        store: Memory::default(),
    };
    let mut state = State::new(Descriptor::map(Profile::Ipa256));
    state.insert(b"x", Cid::raw(b"text"));
    let root = state.build(&mut store).unwrap();
    assert_eq!(snapshot(&root, &store, 1).unwrap(), state);
    let (_, r) = root.root().unwrap();
    store.store.0.remove(&paths(&r).unwrap()[0]);
    assert!(store.get_node(&r).is_err());
    assert_eq!(path("//a///b/").unwrap(), "a/b")
}

#[test]
fn encoded_map_update_only_emits_changed_nodes() {
    use malt_core::writer::{Change, Delta};
    let store = || Encoded {
        scope: "scope".into(),
        store: Memory::default(),
    };
    let (mut base, mut out) = (store(), store());
    let mut state = State::new(Descriptor::map(Profile::Ipa256));
    let original = Cid::raw(b"first");
    let next = Cid::raw(b"second");
    state.insert(b"x", original.clone());
    let root = state.build(&mut base).unwrap();
    let delta = Delta {
        changes: vec![Change {
            label: b"x".to_vec(),
            before: Some(original.to_string()),
            after: Some(next.to_string()),
        }],
        ..Default::default()
    };
    let updated = tree::apply(&root, &delta, &base, &mut out).unwrap();
    assert_eq!(snapshot(&root, &base, 1).unwrap(), state);
    state.entries[0].target = next;
    assert_eq!(snapshot(&updated, &out, 1).unwrap(), state);
}

#[test]
fn sparse_lookup_checks_canonical_slot_keys() -> Result<()> {
    struct Sparse(ArcSet);
    impl ArcLookup for Sparse {
        fn batch_get(&self, _: &str, _: &[String]) -> Result<ArcSet> {
            panic!("sparse node lookup should avoid key enumeration")
        }
        fn get_node_arcs(&self, _: &str, _: &NodeRef) -> Result<ArcSet> {
            Ok(self.0.clone())
        }
    }
    let mut store = Encoded {
        scope: "scope".into(),
        store: Memory::default(),
    };
    let mut s = State::new(Descriptor::list(Profile::Kzg4096));
    s.insert(0u64.to_be_bytes(), Cid::raw(b"value"));
    let root = s.build(&mut store)?;
    let (_, node) = root.root()?;
    assert_eq!(store.store.0.len(), 3);
    let mut sparse = Encoded {
        scope: "scope".into(),
        store: Sparse(store.store.0.clone()),
    };
    assert_eq!(sparse.get_node(&node)?, store.get_node(&node)?);
    let keys = paths(&node)?;
    let prefix = keys[0].strip_suffix("width").unwrap();
    for suffix in [
        "slots/01",
        "slots/+1",
        "slots/",
        "slots/4096",
        "slots/2/",
        "other",
    ] {
        let mut arcs = store.store.0.clone();
        let cell = arcs.remove(&keys[2]).unwrap();
        arcs.insert(format!("{prefix}{suffix}"), cell);
        sparse.store.0 = arcs;
        assert!(sparse.get_node(&node).is_err());
    }
    Ok(())
}

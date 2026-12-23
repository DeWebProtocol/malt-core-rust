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

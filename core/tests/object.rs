use malt_core::{json::Bytes, object::Graph, query::*, tree::Nodes, *};
#[test]
fn graph_history() {
    let mut graph = Graph::default();
    let doc = graph.immutable(b"text");
    let list = graph.collection(Descriptor::list(Profile::Ipa256)).unwrap();
    graph.append(list, &[doc, doc]).unwrap();
    let top = graph
        .tagged(
            Profile::Kzg4096,
            &[("reports", Some(list)), ("missing", None)],
        )
        .unwrap();
    let first = graph.commit(top).unwrap();
    assert_eq!(first.blocks.len(), 1);
    assert_eq!(first.arc_sets.len(), 2);
    let mut nodes = Nodes::default();
    first.materialize(&mut nodes).unwrap();
    graph.set(list, 0u64.to_be_bytes(), top).unwrap();
    assert!(graph.commit(top).is_err());
    assert_eq!(graph.writer(top).unwrap().root(), &first.after);
    let revised = graph.immutable(b"updated");
    graph.set(list, 0u64.to_be_bytes(), revised).unwrap();
    let delta = graph.commit(top).unwrap();
    assert_eq!(delta.before.as_ref(), Some(&first.after));
    assert_eq!(delta.blocks.len(), 1);
    assert_eq!(delta.arc_sets.len(), 2);
    assert_eq!(delta.arc_sets[0].changes.len(), 1);
    delta.materialize(&mut nodes).unwrap();
    for (root, cid) in [
        (first.after, Cid::raw(b"text")),
        (delta.after, Cid::raw(b"updated")),
    ] {
        let mut q = Request::binding(&root, 0u64.to_be_bytes());
        q.steps.push(Bytes(b"reports".to_vec()));
        let r = execute(&q, &nodes).unwrap();
        verify(&q, &r).unwrap();
        assert_eq!(r.binding.unwrap().target, Some(cid))
    }
    assert!(graph.commit(top).unwrap().arc_sets.is_empty());
}

#[test]
fn foreign_vertices_cannot_alias_local_indices() {
    let mut a = Graph::default();
    let mut b = Graph::default();
    let left = a.immutable(b"left");
    let right = b.immutable(b"right");
    let d = Descriptor::map(Profile::Ipa256);
    let x = a.collection(d).unwrap();
    let y = b.collection(d).unwrap();
    b.set(y, b"x", right).unwrap();
    assert!(b.set(y, b"x", left).is_err());
    assert!(b.set(x, b"x", right).is_err());
    assert!(b.delete(x, b"x").is_err());
    assert!(b.set_payload(x, None).is_err());
    assert!(b.commit(x).is_err());
    assert_eq!(b.get(y, b"x").unwrap(), Some(right));
    b.commit(y).unwrap();
    assert!(b.writer(x).is_err());
    assert_eq!(
        b.writer(y).unwrap().lookup(b"x").unwrap(),
        Some(&Cid::raw(b"right"))
    );
}

#[test]
fn remove_shifts_over_gaps_but_clear_preserves_positions() {
    let mut g = Graph::default();
    let a = g.immutable(b"a");
    let b = g.immutable(b"b");
    let l = g.collection(Descriptor::list(Profile::Ipa256)).unwrap();
    g.append(l, &[a]).unwrap();
    g.set(l, 2u64.to_be_bytes(), b).unwrap();
    assert_eq!(g.at(l, 1).unwrap(), None);
    assert!(g.set_at(l, 3, b).is_err());
    g.remove(l, 1).unwrap();
    assert_eq!(g.at(l, 1).unwrap(), Some(b));
    assert_eq!(g.count(l).unwrap(), 2);
    g.clear(l, 0).unwrap();
    assert_eq!(g.at(l, 1).unwrap(), Some(b));
    g.set_at(l, 0, a).unwrap();
    g.remove(l, 0).unwrap();
    assert_eq!(g.at(l, 0).unwrap(), Some(b));
    assert!(g.remove(l, 1).is_err());
    assert_eq!(g.bindings(l).unwrap(), 1);
    let d = g.commit(l).unwrap();
    assert_eq!(g.committed(l).unwrap(), &d.after);
    assert_eq!(g.payload(b).unwrap(), Some(Cid::raw(b"b")));
}

#[test]
fn same_root_with_newly_local_descendants_has_no_delta() {
    let mut g = Graph::default();
    let doc = g.immutable(b"body");
    let child = g.tagged(Profile::Ipa256, &[("doc", Some(doc))]).unwrap();
    let cid = g.commit(child).unwrap().after;
    let remote = g.external(cid.clone());
    let parent = g
        .tagged(Profile::Kzg4096, &[("child", Some(remote))])
        .unwrap();
    let prev = g.commit(parent).unwrap();
    assert!(g.writer(child).is_err());
    g.set(parent, b"child", child).unwrap();
    let next = g.commit(parent).unwrap();
    assert_eq!(prev.after, next.after);
    assert!(next.blocks.is_empty() && next.arc_sets.is_empty() && next.external.is_empty());
    assert_eq!(g.writer(child).unwrap().root(), &cid);
}

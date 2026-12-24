use malt_core::{commitment::Cells, query::prove, tree::*, writer::*, *};
use std::{cell::RefCell, sync::Arc};

struct Capture<'a>(&'a dyn Lookup, RefCell<Nodes>);
impl Lookup for Capture<'_> {
    fn get_node(&self, r: &NodeRef) -> Result<Arc<Cells>> {
        let cells = self.0.get_node(r)?;
        self.1.borrow_mut().put_node(r.clone(), cells.clone())?;
        Ok(cells)
    }
}

fn path(w: &Writer, key: &[u8]) -> Nodes {
    let src = Capture(w.nodes(), RefCell::default());
    prove(w.root(), key, &src)
        .unwrap()
        .verify(w.root(), key)
        .unwrap();
    src.1.into_inner()
}
fn change(key: impl Into<Vec<u8>>, before: Option<&Cid>, after: Option<&Cid>) -> Change {
    Change {
        label: key.into(),
        before: before.map(ToString::to_string),
        after: after.map(ToString::to_string),
    }
}
fn delta(changes: Vec<Change>) -> Delta {
    Delta {
        changes,
        ..Default::default()
    }
}

fn check(w: &Writer, src: &dyn Lookup, d: Delta) -> Writer {
    let expected = w.apply(&d).unwrap();
    let mut out = Nodes::default();
    let next = tree::apply(w.root(), &d, src, &mut out).unwrap();
    assert_eq!(&next, expected.root());
    let mut base = Nodes::default();
    w.copy_to(&mut base).unwrap();
    for (r, cells) in out.0 {
        assert_eq!(expected.nodes().get_node(&r).unwrap(), cells);
        base.put_node(r, cells).unwrap();
    }
    assert_eq!(snapshot(&next, &base, 1000).unwrap(), *expected.state());
    expected
}

#[test]
fn edit_with_only_the_query_path() {
    let (a, b, c) = (Cid::raw(b"A"), Cid::raw(b"B"), Cid::raw(b"C"));
    for p in [Profile::Kzg4096, Profile::Ipa256] {
        let mut s = State::new(Descriptor::list(p));
        let key = 0u64.to_be_bytes();
        s.insert(key, a.clone());
        s.insert((p.slots() as u64).to_be_bytes(), b.clone());
        let w = Writer::build(s).unwrap();
        let partial = path(&w, &key);
        assert_eq!((w.export().nodes.len(), partial.0.len()), (3, 2));
        assert!(Writer::recover(w.root(), &partial, 2).is_err());
        let next = check(&w, &partial, delta(vec![change(key, Some(&a), Some(&c))]));
        assert_eq!(next.lookup(&key).unwrap(), Some(&c));
        let root_ref = w.root().root().unwrap().1;
        let root_only = Nodes([(root_ref.clone(), partial.get_node(&root_ref).unwrap())].into());
        let mut out = Nodes::default();
        let new = tree::set_payload(w.root(), Some(&a), &root_only, &mut out).unwrap();
        assert_eq!(out.0.len(), 1);
        assert_eq!(
            query::read_metadata(&new, &out).unwrap().0.payload_cid,
            Some(a.clone())
        );
        let cleared = tree::set_payload(&new, None, &out, &mut Nodes::default()).unwrap();
        assert_eq!(&cleared, w.root());
        let empty = tree::truncate(w.root(), 0, &root_only, &mut Nodes::default()).unwrap();
        assert_eq!(&empty, w.truncate(0).unwrap().root());
    }
}

#[test]
fn map_split_and_collapse_skip_unrelated_branch() {
    let (a, b) = (Cid::raw(b"A"), Cid::raw(b"B"));
    for p in [Profile::Kzg4096, Profile::Ipa256] {
        let key = |x, y| {
            let mut k = [0; 32];
            k[0] = x;
            k[2] = y;
            k
        };
        let mut s = State::new(Descriptor::direct_map(p));
        for k in [key(1, 1), key(1, 2), key(2, 1), key(2, 2)] {
            s.insert(k, a.clone())
        }
        let w = Writer::build(s).unwrap();
        let partial = path(&w, &key(1, 1));
        assert!(partial.0.len() < w.export().nodes.len());
        let next = check(
            &w,
            &partial,
            delta(vec![
                change(key(1, 2), Some(&a), None),
                change(key(1, 1), Some(&a), Some(&b)),
            ]),
        );
        let short = path(&next, &key(1, 1));
        assert_eq!(short.0.len(), 1);
        let back = check(
            &next,
            &short,
            delta(vec![
                change(key(1, 2), None, Some(&a)),
                change(key(1, 1), Some(&b), Some(&a)),
            ]),
        );
        assert_eq!(back.root(), w.root());
    }
}

#[test]
fn sparse_tail_growth_cut_and_promotion() {
    let (x, y) = (Cid::raw(b"x"), Cid::raw(b"y"));
    for p in [Profile::Kzg4096, Profile::Ipa256] {
        let n = p.slots() as u64;
        let mut s = State::new(Descriptor::list(p));
        s.insert((n - 2).to_be_bytes(), x.clone());
        s.payload_cid = Some(y.clone());
        let w = Writer::build(s).unwrap();
        let targets = [x.clone(), y.clone()];
        let mut out = Nodes::default();
        let (new, start) = tree::append(w.root(), &targets, w.nodes(), &mut out).unwrap();
        let next = w.append(&targets).unwrap().0;
        assert_eq!((&new, start), (next.root(), n - 1));
        assert_eq!(snapshot(&new, &out, 3).unwrap(), *next.state());
        let high = (u64::MAX - 1).to_be_bytes();
        let tall = check(
            &next,
            next.nodes(),
            delta(vec![
                change(high, None, Some(&x)),
                change(n.to_be_bytes(), Some(&y), None),
            ]),
        );
        assert!(tree::append(tall.root(), &targets, tall.nodes(), &mut out).is_err());
        let middle = check(
            &tall,
            tall.nodes(),
            delta(vec![change(high, Some(&x), None)]),
        );
        assert_eq!(middle.count().unwrap(), n);
        for cut in [0, n - 2, n - 1, n, n + 1, u64::MAX] {
            let mut out = Nodes::default();
            let root = tree::truncate(tall.root(), cut, tall.nodes(), &mut out).unwrap();
            assert_eq!(&root, tall.truncate(cut).unwrap().root());
        }
        let partial = path(&tall, &(n - 2).to_be_bytes());
        check(
            &tall,
            &partial,
            Delta {
                count: Some(n - 1),
                ..Default::default()
            },
        );
        check(
            &w,
            w.nodes(),
            Delta {
                count: Some(n + 1),
                changes: vec![change(n.to_be_bytes(), None, Some(&x))],
                ..Default::default()
            },
        );
    }
}

#[test]
fn corrupt_or_incomplete_input_writes_nothing() {
    let (x, y) = (Cid::raw(b"x"), Cid::raw(b"y"));
    let mut s = State::new(Descriptor::list(Profile::Ipa256));
    let (a, b) = (0u64.to_be_bytes(), 256u64.to_be_bytes());
    s.insert(a, x.clone());
    s.insert(b, y.clone());
    let w = Writer::build(s).unwrap();
    // Swapping pages can reuse the first computed vector for the second read.
    let swap = delta(vec![
        change(a, Some(&x), Some(&y)),
        change(b, Some(&y), Some(&x)),
    ]);
    check(&w, &path(&w, &a), swap);
    let first = change(a, Some(&x), Some(&Cid::raw(b"distinct")));
    let mut out = Nodes::default();
    let d = delta(vec![first.clone(), change(b, Some(&y), Some(&x))]);
    let mut partial = path(&w, &a);
    assert!(tree::apply(w.root(), &d, &partial, &mut out).is_err());
    let root = w.root().root().unwrap().1;
    let child = partial.0.iter_mut().find(|(r, _)| **r != root).unwrap().1;
    Arc::make_mut(child)[0] = leaf(Layout::List, &[], &y);
    assert_eq!(
        tree::apply(w.root(), &d, &partial, &mut out),
        Err("incorrect vector commitment")
    );
    for d in [
        delta(vec![first.clone(), change(b, Some(&x), None)]),
        delta(vec![first.clone(), first.clone()]),
        delta(vec![change(u64::MAX.to_be_bytes(), None, Some(&x))]),
        delta(vec![change(257u64.to_be_bytes(), Some(&x), None)]),
        Delta {
            count: Some(300),
            ..Default::default()
        },
        Delta {
            count: Some(0),
            changes: vec![first],
            ..Default::default()
        },
    ] {
        assert!(tree::apply(w.root(), &d, w.nodes(), &mut out).is_err());
    }
    assert!(out.0.is_empty());
}

#[test]
fn shared_pages_are_edited_by_position() {
    let (a, b) = (Cid::raw(b"A"), Cid::raw(b"B"));
    let mut s = State::new(Descriptor::list(Profile::Ipa256));
    for i in [0u64, 256, 512] {
        s.insert(i.to_be_bytes(), a.clone())
    }
    let w = Writer::build(s).unwrap();
    check(
        &w,
        w.nodes(),
        delta(vec![
            change(0u64.to_be_bytes(), Some(&a), Some(&b)),
            change(256u64.to_be_bytes(), Some(&a), None),
        ]),
    );
}

use malt_core::{tree::*, writer::*, *};
use std::sync::Arc;

fn check(w: &Writer) {
    let rebuilt = Writer::build(w.state().clone()).unwrap();
    assert_eq!(w.root(), rebuilt.root());
    assert_eq!(w.charge(), rebuilt.charge());
    assert_eq!(w.export().nodes, rebuilt.export().nodes);
    assert_eq!(w.export().import().unwrap().state(), w.state());
}
fn edit(label: impl Into<Vec<u8>>, before: Option<&Cid>, after: Option<&Cid>) -> Change {
    Change {
        label: label.into(),
        before: before.map(ToString::to_string),
        after: after.map(ToString::to_string),
    }
}
fn apply(w: &Writer, changes: Vec<Change>) -> Writer {
    w.apply(&Delta {
        changes,
        ..Default::default()
    })
    .unwrap()
}

#[test]
fn map_splits_merges_and_retains_unmodified_branches() {
    for p in [Profile::Ipa256, Profile::Kzg4096] {
        let mut s = State::new(Descriptor::direct_map(p));
        let (x, y) = (Cid::raw(b"old"), Cid::raw(b"new"));
        let key = |a, b| {
            let mut k = [0; 32];
            k[0] = a;
            k[31] = b;
            k
        };
        for k in [key(1, 0), key(5, 1), key(5, 2)] {
            s.insert(k, x.clone())
        }
        let base = Writer::build(s).unwrap();
        let old = base.export();
        let branch = apply(
            &base,
            vec![
                edit(key(1, 2), None, Some(&y)),
                edit(key(1, 1), None, Some(&x)),
            ],
        );
        check(&branch);
        let mut shared = 0;
        for v in &old.nodes {
            let r = NodeRef::from_bytes(&v.reference).unwrap();
            if let Ok(c) = branch.nodes().get_node(&r) {
                assert!(Arc::ptr_eq(&c, &base.nodes().get_node(&r).unwrap()));
                shared += 1;
            }
        }
        assert_eq!(shared + 1, old.nodes.len());
        let merged = apply(
            &branch,
            vec![
                edit(key(1, 0), Some(&x), None),
                edit(key(1, 2), Some(&y), None),
            ],
        );
        check(&merged);
        assert_eq!(merged.lookup(&key(1, 1)).unwrap(), Some(&x));
        assert_eq!(base.export(), old);
        assert_eq!(
            branch.update(merged.state().clone()).unwrap().export(),
            merged.export()
        );
    }
}

#[test]
fn list_shared_pages_growth_shrink_and_sparse_tail() {
    for p in [Profile::Ipa256, Profile::Kzg4096] {
        let n = p.slots() as u64;
        let (x, y) = (Cid::raw(b"x"), Cid::raw(b"y"));
        let mut s = State::new(Descriptor::list(p));
        s.payload_cid = Some(x.clone());
        for i in [0, n, n * 2] {
            s.insert(i.to_be_bytes(), x.clone())
        }
        let base = Writer::build(s).unwrap();
        let middle = apply(&base, vec![edit(n.to_be_bytes(), Some(&x), Some(&y))]);
        check(&middle);
        assert_eq!(middle.export().nodes.len(), 3);
        let tall = apply(
            &middle,
            vec![edit((u64::MAX - 1).to_be_bytes(), None, Some(&y))],
        );
        check(&tall);
        let short = tall.truncate(n + 1).unwrap();
        check(&short);
        assert_eq!(short.lookup(&n.to_be_bytes()).unwrap(), Some(&y));
        check(&tall.truncate(0).unwrap());
        let small = short.truncate(1).unwrap();
        check(&small);
        let full = apply(&small, vec![edit((n - 2).to_be_bytes(), None, Some(&y))]);
        let (larger, start) = full.append(&[x, y]).unwrap();
        assert_eq!(start, n - 1);
        check(&larger);
        assert_eq!(larger.truncate(n - 1).unwrap().root(), full.root());
        assert_eq!(base.export().nodes.len(), 2);
    }
}

#[test]
fn edit_sizes_across_recommit_thresholds_match_rebuilds() {
    for p in [Profile::Ipa256, Profile::Kzg4096] {
        let old = Cid::raw(b"before");
        let new = Cid::raw(b"after");
        for (size, counts) in [(16u64, &[9u64][..]), (160, &[8, 9, 16, 32, 33][..])] {
            let mut state = State::new(Descriptor::list(p));
            for i in 0..size {
                state.insert(i.to_be_bytes(), old.clone());
            }
            let base = Writer::build(state.clone()).unwrap();
            for &n in counts {
                let mut expected = state.clone();
                let changes = (0..n)
                    .map(|i| {
                        expected.entries[i as usize].target = new.clone();
                        edit(i.to_be_bytes(), Some(&old), Some(&new))
                    })
                    .collect();
                let delta = Delta {
                    changes,
                    ..Default::default()
                };
                let root = expected.build(&mut Nodes::default()).unwrap();
                assert_eq!(base.apply(&delta).unwrap().root(), &root);
                assert_eq!(
                    tree::apply(base.root(), &delta, base.nodes(), &mut Nodes::default()).unwrap(),
                    root
                );
            }
        }
    }
}

#[test]
fn successive_sparse_batches_match_complete_states() {
    for p in [Profile::Ipa256, Profile::Kzg4096] {
        let n = p.slots() as u64;
        let mut s = State::new(Descriptor::list(p));
        let mut w = Writer::build(s.clone()).unwrap();
        let mut entries = std::collections::BTreeMap::new();
        let mut seed = 29u64;
        for step in 0..16 {
            let mut changes = vec![];
            for page in 0..4 {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                let i = page * n + ((seed >> 32) % 4);
                let before = entries.remove(&i);
                let after = if before.is_some() && seed & 2 != 0 {
                    None
                } else {
                    Some(Cid::raw(&seed.to_be_bytes()))
                };
                changes.push(edit(i.to_be_bytes(), before.as_ref(), after.as_ref()));
                if let Some(value) = after {
                    entries.insert(i, value);
                }
            }
            changes.reverse();
            s.entries = entries
                .iter()
                .rev()
                .map(|(i, t)| Entry {
                    label: i.to_be_bytes().to_vec(),
                    target: t.clone(),
                })
                .collect();
            s.payload_cid = (step % 3 == 0).then(|| Cid::raw(&[step]));
            let delta = Delta {
                changes,
                payload_cid: Some(
                    s.payload_cid
                        .as_ref()
                        .map(ToString::to_string)
                        .unwrap_or_default(),
                ),
                ..Delta::default()
            };
            let updated = w.apply(&delta).unwrap();
            let local = tree::apply(w.root(), &delta, w.nodes(), &mut Nodes::default()).unwrap();
            assert_eq!(&local, updated.root());
            assert_eq!(updated.export(), w.update(s.clone()).unwrap().export());
            let rebuilt = Writer::build(s.clone()).unwrap();
            assert_eq!(updated.export().nodes, rebuilt.export().nodes);
            assert_eq!(updated.root(), rebuilt.root());
            assert_eq!(updated.charge(), rebuilt.charge());
            w = updated;
        }
    }
}

#![cfg(not(target_family = "wasm"))]
use malt_core::{commitment::Cells, query, tree::*, wire, *};
use std::{rc::Rc, sync::Arc, thread};

// Storage callbacks are allowed to use caller-local state. A repeated page
// must still be submitted twice even if Nodes deduplicates the actual data.
struct Store {
    owner: Rc<thread::ThreadId>,
    writes: Vec<NodeRef>,
    nodes: Nodes,
}
impl Updater for Store {
    fn put_node(&mut self, key: NodeRef, cells: Arc<Cells>) -> Result<()> {
        assert_eq!(*self.owner, thread::current().id());
        self.writes.push(key.clone());
        self.nodes.put_node(key, cells)
    }
}
impl Lookup for Store {
    fn get_node(&self, key: &NodeRef) -> Result<Arc<Cells>> {
        assert_eq!(*self.owner, thread::current().id());
        self.nodes.get_node(key)
    }
}

#[derive(Debug, PartialEq)]
struct Output {
    root: Cid,
    writes: Vec<NodeRef>,
    nodes: Nodes,
    proofs: Vec<Vec<u8>>,
}

fn run(s: &State, labels: &[Vec<u8>]) -> Result<Output> {
    let mut store = Store {
        owner: Rc::new(thread::current().id()),
        writes: vec![],
        nodes: Nodes::default(),
    };
    let root = s.build(&mut store)?;
    let mut proofs = vec![];
    for label in labels {
        let binding = query::prove(&root, label, &store)?;
        binding.verify(&root, label)?;
        assert_eq!(binding.present, s.entries.iter().any(|e| e.label == *label));
        proofs.push(wire::encode_binding(&root, label, &binding)?);
        for (depth, node) in binding.proof.nodes.iter().enumerate() {
            if !node.proof.is_empty() {
                let mut bad = binding.clone();
                bad.proof.nodes[depth].proof[8] ^= 1;
                assert!(bad.verify(&root, label).is_err());
            }
            if !node.metadata_proof.is_empty() {
                let mut bad = binding.clone();
                bad.proof.nodes[depth].metadata_proof[8] ^= 1;
                assert!(bad.verify(&root, label).is_err());
            }
        }
    }
    Ok(Output {
        root,
        writes: store.writes,
        nodes: store.nodes,
        proofs,
    })
}

#[test]
fn serial_and_parallel_materialization_match() -> Result<()> {
    let pool = |n| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(n)
            .build()
            .unwrap()
    };
    let (one, four) = (pool(1), pool(4));
    let compare = |s: &State, labels: &[Vec<u8>]| -> Result<Output> {
        let serial = one.install(|| run(s, labels))?;
        assert_eq!(serial, four.install(|| run(s, labels))?);
        Ok(serial)
    };
    for p in [Profile::Kzg4096, Profile::Ipa256] {
        let mut map = State::new(Descriptor::direct_map(p));
        let key = |branch, tail| {
            let mut k = vec![0; 32];
            k[0] = branch;
            k[2] = tail;
            k
        };
        compare(&map, &[key(0, 0)])?;
        for branch in [3, 1, 2] {
            for tail in [1, 2] {
                map.insert(key(branch, tail), Cid::raw(&[branch, tail]));
            }
        }
        compare(&map, &[key(1, 2), key(2, 3)])?;
        let mut list = State::new(Descriptor::list(p));
        let page = p.slots() as u64;
        let label = |i: u64| i.to_be_bytes().to_vec();
        for i in [0, page, 2 * page] {
            list.insert(label(i), Cid::raw(b"same page"));
        }
        let output = compare(&list, &[label(page), label(page + 1), label(2 * page + 1)])?;
        assert_eq!(output.writes.len(), 4);
        assert_eq!(output.nodes.0.len(), 2);
    }
    Ok(())
}

#[test]
fn kzg_empty_and_singleton_openings() -> Result<()> {
    let p = Profile::Kzg4096;
    for cells in [vec![vec![]], vec![b"one".to_vec()]] {
        let root = p.commit(&cells)?;
        let proof = p.prove(&root, &cells, 0)?;
        p.verify(&root, 0, &cells[0], &proof)?;
        for prefix in [0x80, 0xe0] {
            let mut invalid = [0; 48];
            invalid[0] = prefix;
            assert!(p.verify(&invalid, 0, &cells[0], &proof).is_err());
            let mut bad = proof.clone();
            bad[..48].copy_from_slice(&invalid);
            assert!(p.verify(&root, 0, &cells[0], &bad).is_err());
        }
    }
    Ok(())
}

#[test]
fn prepared_openings_across_sparse_and_dense_vectors() -> Result<()> {
    let pool = |n| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(n)
            .build()
            .unwrap()
    };
    let (one, four) = (pool(1), pool(4));
    for p in [Profile::Ipa256, Profile::Kzg4096] {
        let last = p.slots() - 1;
        let mut cells = vec![vec![]; p.slots()];
        for n in [23, 24, 25, 211, 256] {
            // Use non-contiguous positions including the highest slot.
            for j in 0..n {
                cells[last - ((j * 73) & last)] = (j as u64 + 1).to_be_bytes().to_vec();
            }
            let root = p.commit(&cells)?;
            let prepared = p.prepare(&root, Arc::new(cells.clone()))?;
            for i in [0, last] {
                let proof = one.install(|| prepared.open(i))?;
                assert_eq!(proof, four.install(|| prepared.open(i))?);
                p.verify(&root, i, &cells[i], &proof)?;
            }
        }
        let root = p.commit(&cells)?;
        let indices = [0, last, 0];
        let (values, proof) = p.batch_prove(&root, &cells, &indices)?;
        p.batch_verify(&root, &indices, &values, &proof)?;
    }
    Ok(())
}

#[test]
fn batch_bindings_share_only_one_snapshot() -> Result<()> {
    use std::cell::Cell;
    struct Counted(Nodes, Cell<usize>);
    impl Lookup for Counted {
        fn get_node(&self, key: &NodeRef) -> Result<Arc<Cells>> {
            self.1.set(self.1.get() + 1);
            self.0.get_node(key)
        }
    }
    for profile in [Profile::Kzg4096, Profile::Ipa256] {
        for d in [Descriptor::map(profile), Descriptor::list(profile)] {
            let mut state = State::new(d);
            let labels = [1u64, 0, 1, 3].map(u64::to_be_bytes);
            for label in &labels[..2] {
                state.insert(*label, Cid::raw(label));
            }
            let mut store = Counted(Nodes::default(), Cell::new(0));
            let root = state.build(&mut store.0)?;
            let bindings = query::prove_many(&root, &labels, &store)?;
            assert_eq!(store.1.get(), 1);
            assert_eq!(bindings.len(), labels.len());
            for (label, binding) in labels.iter().zip(&bindings) {
                assert_eq!(*binding, query::prove(&root, label, &store.0)?);
                binding.verify(&root, label)?;
            }
            assert_eq!(bindings[0], bindings[2]);
            assert!(!bindings[3].present);
            assert!(query::prove_many(&root, &[&labels[0][..], &[]], &store).is_err());
            store.0 = Nodes::default();
            assert!(query::prove_many(&root, &labels, &store).is_err());
            assert!(query::prove_many(&root, &[] as &[&[u8]], &store).is_err());
            let many = vec![labels[0]; query::MAX_RANGE as usize + 1];
            assert_eq!(
                query::prove_many(&root, &many, &store),
                Err("invalid binding count")
            );
        }
    }
    Ok(())
}

#[test]
fn shared_checks_require_the_same_slot_cell_and_proof() -> Result<()> {
    for profile in [Profile::Ipa256, Profile::Kzg4096] {
        let mut s = State::new(Descriptor::list(profile));
        for i in [0, 1, profile.slots() as u64] {
            s.insert(i.to_be_bytes(), Cid::raw(&i.to_be_bytes()));
        }
        let mut store = Nodes::default();
        let root = s.build(&mut store)?;
        let labels = [0u64, 1, 0, 2, u64::MAX].map(u64::to_be_bytes);
        let bindings = query::prove_many(&root, &labels, &store)?;
        query::verify_many(&root, &labels, &bindings)?;
        assert!(query::verify_many(&root, &labels[..4], &bindings).is_err());
        let mut reordered = bindings.clone();
        reordered.swap(0, 1);
        assert!(query::verify_many(&root, &labels, &reordered).is_err());
        for part in 0..5 {
            let mut bad = bindings.clone();
            let path = &mut bad[2].proof.nodes;
            match part {
                0 => path[0].metadata_proof[10] ^= 1,
                1 => path[0].proof[10] ^= 1,
                2 => path[0].cell[1] ^= 1,
                3 => path[1].proof[10] ^= 1,
                _ => bad[2].target = Some(Cid::raw(b"wrong")),
            }
            assert!(query::verify_many(&root, &labels, &bad).is_err());
        }
        let q = query::Request::range(&root, 0, Some(2));
        let mut answer = query::execute(&q, &store)?;
        query::verify(&q, &answer)?;
        let mut bytes = wire::encode(&q, &answer)?;
        wire::verify(&q, &bytes[..])?;
        let second = &mut answer.range.as_mut().unwrap().segments[1].proof.nodes[0];
        let raw = profile.witness(1, &second.cell, &second.proof)?;
        let at = bytes.windows(raw.len()).rposition(|w| w == raw).unwrap();
        bytes[at + 10] ^= 1;
        assert!(wire::verify(&q, &bytes[..]).is_err());
        second.proof[10] ^= 1;
        assert!(query::verify(&q, &answer).is_err());
    }
    Ok(())
}

#[test]
fn batch_windows_preserve_order_and_caller_local_lookups() -> Result<()> {
    for p in [Profile::Kzg4096, Profile::Ipa256] {
        let mut state = State::new(Descriptor::list(p));
        let last = p.slots() as u64 + 7;
        for i in [0, 2, last] {
            state.insert(i.to_be_bytes(), Cid::raw(&i.to_be_bytes()));
        }
        let mut store = Store {
            owner: Rc::new(thread::current().id()),
            writes: vec![],
            nodes: Nodes::default(),
        };
        let root = state.build(&mut store)?;
        let keys = [0, 2, 1, last, u64::MAX].map(u64::to_be_bytes);
        let singles = keys
            .iter()
            .map(|label| query::prove(&root, label, &store))
            .collect::<Result<Vec<_>>>()?;
        let labels: Vec<_> = (0..69).map(|i| keys[i % keys.len()]).collect();
        let batch = query::prove_many(&root, &labels, &store)?;
        for (j, item) in batch.iter().enumerate() {
            assert_eq!(item, &singles[j % keys.len()]);
        }
        query::verify_many(&root, &labels, &batch)?;
        let q = query::Request::range(&root, 0, Some(33));
        let answer = query::execute(&q, &store)?;
        let segments = &answer.range.as_ref().unwrap().segments;
        assert_eq!(segments.len(), 33);
        assert_eq!(
            segments[32],
            query::prove(&root, &32u64.to_be_bytes(), &store)?
        );
        query::verify(&q, &answer)?;
    }
    Ok(())
}

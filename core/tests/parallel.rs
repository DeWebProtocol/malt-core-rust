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

use base64::{engine::general_purpose::STANDARD, Engine};
use malt_core::Profile::*;
#[test]
fn go_batch() {
    let corpus: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/vectors/interop.json")).unwrap();
    let cells = vec![b"abc".to_vec(), vec![], b"xyz".to_vec()];
    for (i, p) in [Kzg4096, Ipa256].into_iter().enumerate() {
        let row = &corpus["batches"][i];
        let root = p.commit(&cells).unwrap();
        assert_eq!(
            root,
            STANDARD.decode(row["root"].as_str().unwrap()).unwrap()
        );
        let indices = [2, 1, 0, 2];
        let (values, proof) = p.batch_prove(&root, &cells, &indices).unwrap();
        assert_eq!(
            proof,
            STANDARD.decode(row["proof"].as_str().unwrap()).unwrap()
        );
        assert!(p
            .batch_verify(&root, &[0, 1, 2, 2], &values, &proof)
            .is_err());
        let proof = p.prove(&root, &cells, 1).unwrap();
        assert!(p.verify(&root, 1, b"wrong", &proof).is_err());
        assert!(p.verify(&root, 0, b"", &proof).is_err());
    }
}
#[test]
fn go_kzg() {
    for row in include_str!("../../tests/vectors/go-openings.txt").lines() {
        let mut parts = row.split_whitespace();
        let n = parts.next().unwrap().parse::<usize>().unwrap();
        let i = parts.next().unwrap().parse::<usize>().unwrap();
        let data = hex::decode(parts.next().unwrap()).unwrap();
        let mut cells = vec![vec![]; 4096];
        for j in 0..n {
            cells[(j * 239 + 3) % 4096] = vec![1 + (j % 250) as u8; 32]
        }
        let root = Kzg4096.commit(&cells).unwrap();
        assert_eq!(root, &data[..48]);
        assert_eq!(Kzg4096.prove(&root, &cells, i).unwrap(), &data[48..]);
    }
}

#[test]
fn prepared_and_offload() {
    use malt_core::commitment::{opening_parameters, OpeningComputer};
    struct Device([u8; 48]);
    impl OpeningComputer for Device {
        fn open(&self, v: &[[u8; 32]], i: usize) -> malt_core::Result<[u8; 48]> {
            assert_eq!(v.len(), 4096);
            assert_eq!(i, 1);
            assert_eq!(v[i], [0; 32]);
            Ok(self.0)
        }
    }
    assert_eq!(opening_parameters().unwrap().len(), 4096 * 96);
    let cells = vec![b"item".to_vec(), vec![]];
    for p in [Kzg4096, Ipa256] {
        let root = p.commit(&cells).unwrap();
        let prep = p.prepare(&root, cells.clone().into()).unwrap();
        let proof = prep.open(1).unwrap();
        p.verify_proof(prep.root(), prep.cell(1).unwrap(), &proof)
            .unwrap();
        assert!(prep.open(2).is_err());
        if p == Kzg4096 {
            let dev = Device(proof[..48].try_into().unwrap());
            assert_eq!(prep.prove_with(&dev, 1).unwrap(), proof);
            assert!(prep.prove_with(&Device([0; 48]), 1).is_err())
        }
    }
}

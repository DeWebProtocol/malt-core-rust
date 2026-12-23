use kzg::{eip_4844::*, Fr, G1};
use malt_reference_kzg_native::Sparse;
use rust_kzg_blst::{eip_4844::load_trusted_setup_filename_rust, types::fr::FsFr};
use sha2::{Digest, Sha256};
#[test]
fn matches_go_and_upstream_openings() {
    kzg::msm::thread_pool::da_pool().set_num_threads(4);
    let setup = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/setup/trusted_setup.txt"
    );
    assert_eq!(
        hex::encode(Sha256::digest(std::fs::read(setup).unwrap())),
        "e695ba9905a832de98dc3567febe326b760382bfd77a9a6880ca51b602a7d7ff"
    );
    let s = load_trusted_setup_filename_rust(setup).unwrap();
    assert_eq!(s.precomputation.is_some(), cfg!(feature = "bgmw"));
    let mut expected = include_str!("../../../tests/vectors/go-openings.txt").lines();
    let key = Sparse::new(&s);
    for n in [0, 1, 2, 7, 31, 41, 1024, 2048, 4096] {
        let mut v = vec![FsFr::zero(); 4096];
        for j in 0..n {
            v[(j * 239 + 3) % 4096] =
                FsFr::from_bytes_unchecked(&Sha256::digest([1 + (j % 250) as u8; 32])).unwrap();
        }
        let root = blob_to_kzg_commitment_rust(&v, &s).unwrap().to_bytes();
        for i in [0, 3, 37, 4095] {
            let z = s.fs.brp_roots_of_unity[i];
            let (p, y) = key.open(&s, &v, i);
            let (reference, claim) = compute_kzg_proof_rust(&v, &z, &s).unwrap();
            assert_eq!(reference.to_bytes(), p.to_bytes());
            assert_eq!(claim.to_bytes(), y.to_bytes());
            assert!(
                verify_kzg_proof_raw(root, z.to_bytes(), y.to_bytes(), p.to_bytes(), &s).unwrap()
            );
            let bad = y.add(&FsFr::one());
            assert!(
                !verify_kzg_proof_raw(root, z.to_bytes(), bad.to_bytes(), p.to_bytes(), &s)
                    .unwrap()
            );
            let actual = format!(
                "{} {} {}{}{}{:08x}",
                n,
                i,
                hex::encode(root),
                hex::encode(p.to_bytes()),
                hex::encode(y.to_bytes()),
                i
            );
            assert_eq!(
                expected.next(),
                Some(actual.as_str()),
                "occupancy={n}, index={i}"
            );
        }
    }
    assert_eq!(expected.next(), None);
}

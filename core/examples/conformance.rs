//! Test-only WASM runner with no host imports, buffers or distribution ABI.
use malt_core::{query::*, tree::*, *};
use serde::Deserialize;

#[derive(Deserialize)]
struct Corpus {
    vectors: Vec<Row>,
}
#[derive(Deserialize)]
struct Row {
    verification: Verification,
    valid: bool,
}
#[no_mangle]
pub extern "C" fn corpus() -> usize {
    let vectors: Corpus =
        serde_json::from_slice(include_bytes!("../../tests/vectors/authentication-v1.json"))
            .unwrap();
    for row in &vectors.vectors {
        let q = &row.verification.request;
        let r = &row.verification.result;
        assert_eq!(
            host::verify(&json::encode(q).unwrap(), &json::encode(r).unwrap()).is_ok(),
            row.valid
        );
        if row.valid {
            wire::verify(q, wire::encode(q, r).unwrap().as_slice()).unwrap();
        }
    }
    vectors.vectors.len()
}

#[no_mangle]
pub extern "C" fn writer_roundtrip() -> usize {
    for p in [Profile::Kzg4096, Profile::Ipa256] {
        let mut state = State::new(Descriptor::map(p));
        let target = Cid::raw(b"contents");
        state.insert(b"test", target.clone());
        let candidate: writer::Candidate =
            json::decode(&host::prepare(&json::encode(&state).unwrap()).unwrap()).unwrap();
        let w = candidate.import().unwrap();
        let q = Request::binding(w.root(), b"test");
        let r = execute(&q, w.nodes()).unwrap();
        verify(&q, &r).unwrap();
        assert_eq!(r.binding.unwrap().target, Some(target));
    }
    2
}

/// Exercise the actual compiled WASM backend, including sparse high slots,
/// the direct fallback, and the full table. Check hit and absence openings.
#[cfg(target_family = "wasm")]
#[no_mangle]
pub extern "C" fn kzg_table_roundtrip() -> usize {
    let selected = Execution::new(IpaProfile::Direct, KzgProfile::Precomputed);
    if !cfg!(feature = "wasm-kzg-precompute") {
        assert!(selected.is_err());
        assert_eq!(Execution::default().kzg_profile(), KzgProfile::Direct);
        return 0;
    }
    let table = selected.unwrap();
    assert_eq!(Execution::default().kzg_profile(), KzgProfile::Precomputed);
    let direct = Execution::new(IpaProfile::Direct, KzgProfile::Direct).unwrap();
    let p = Profile::Kzg4096;
    #[cfg(feature = "wasm-kzg-precompute")]
    {
        // Only this test fixture embeds the data. Production loads it over the ABI.
        assert!(!wasm_kzg::installed());
        let cells = vec![vec![1]; 4096];
        assert_eq!(
            table.commit(p, &cells).unwrap(),
            direct.commit(p, &cells).unwrap()
        );
        wasm_kzg::install(include_bytes!(concat!(env!("OUT_DIR"), "/kzg-wasm.bin")).to_vec())
            .unwrap();
        assert!(wasm_kzg::installed());
    }
    let sizes = [0, 23, 24, 25, 127, 128, 129, 4096];
    for n in sizes {
        let mut cells = vec![Vec::new(); 4096];
        for j in 0..n {
            let i = (4095 + 73 * j) % 4096;
            cells[i] = (i as u32).to_be_bytes().to_vec();
        }
        let root = direct.commit(p, &cells).unwrap();
        assert_eq!(table.commit(p, &cells).unwrap(), root);
        for i in [0, 4095] {
            let proof = table.prove_cell(p, &root, &cells, i).unwrap();
            assert_eq!(proof, direct.prove_cell(p, &root, &cells, i).unwrap());
        }
    }
    sizes.len()
}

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

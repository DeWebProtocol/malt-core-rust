//! These execution choices must not enter any authenticated bytes.
use malt_core::{
    query::{self, Request},
    tree::{Nodes, State},
    wire, Cid, Descriptor, Execution, IpaProfile, KzgProfile, Profile, Result,
};
use std::sync::Arc;

fn compare(d: Descriptor, direct: &Execution, other: &Execution) -> Result<()> {
    let mut state = State::new(d);
    for i in 0..83u64 {
        state.insert(i.to_be_bytes(), Cid::raw(&i.to_be_bytes()));
    }
    let mut expected = Nodes::default();
    let mut nodes = Nodes::default();
    let root = direct.build(&state, &mut expected)?;
    assert_eq!(other.build(&state, &mut nodes)?, root);
    assert_eq!(nodes, expected);
    let labels = [4u64, 5, 84, 4].map(u64::to_be_bytes);
    let bindings = other.prove_many(&root, &labels, &nodes)?;
    assert_eq!(bindings, direct.prove_many(&root, &labels, &expected)?);
    query::verify_many(&root, &labels, &bindings)?;
    let request = Request::binding(&root, labels[0]);
    assert_eq!(
        wire::encode(&request, &other.execute(&request, &nodes)?)?,
        wire::encode(&request, &direct.execute(&request, &expected)?)?
    );
    let writer = other.writer(state.clone())?;
    let imported = writer.export().import_with(other)?;
    state.entries[4].target = Cid::raw(b"updated");
    let edited = imported.update(state.clone())?;
    assert_eq!(edited.execution().ipa_profile(), other.ipa_profile());
    assert_eq!(edited.execution().kzg_profile(), other.kzg_profile());
    assert_eq!(edited.export().nodes, direct.writer(state)?.export().nodes);
    Ok(())
}

#[test]
fn execution_profiles_bind_identical_bytes() -> Result<()> {
    let direct = Execution::new(IpaProfile::Direct, KzgProfile::Direct)?;
    let p = Profile::Ipa256;
    let cells = Arc::new(
        (0..256u64)
            .map(|i| i.to_le_bytes().to_vec())
            .collect::<Vec<_>>(),
    );
    let root = direct.commit(p, &cells)?;
    let indices = [0, 4, 5, 255, 5];
    let batch = direct.batch_prove(p, &root, &cells, &indices)?;
    let prepared = direct.prepare(p, &root, cells.clone())?;
    for ipa in [
        IpaProfile::Compact,
        #[cfg(not(target_family = "wasm"))]
        IpaProfile::Fast,
        #[cfg(feature = "ipa-precompute")]
        IpaProfile::Sparse,
    ] {
        let other = Execution::new(ipa, KzgProfile::Direct)?;
        assert_eq!(other.commit(p, &cells)?, root);
        assert_eq!(other.batch_prove(p, &root, &cells, &indices)?, batch);
        let retained = other.clone().prepare(p, &root, cells.clone())?;
        for i in [0, 4, 5, 255] {
            assert_eq!(retained.open(i)?, prepared.open(i)?);
        }
        compare(Descriptor::map(p), &direct, &other)?;
        compare(Descriptor::list(p), &direct, &other)?;
    }
    Ok(())
}

#[test]
fn kzg_selection_is_independent() -> Result<()> {
    let direct = Execution::new(IpaProfile::Direct, KzgProfile::Direct)?;
    let selected = Execution::new(IpaProfile::Direct, KzgProfile::Precomputed);
    if cfg!(any(
        all(feature = "kzg-precompute", not(target_family = "wasm")),
        all(feature = "wasm-kzg-precompute", target_family = "wasm")
    )) {
        assert_eq!(Execution::default().kzg_profile(), KzgProfile::Precomputed);
        let other = selected?;
        assert_eq!(other.ipa_profile(), IpaProfile::Direct);
        compare(Descriptor::map(Profile::Kzg4096), &direct, &other)?;
        compare(Descriptor::list(Profile::Kzg4096), &direct, &other)?;
    } else {
        assert_eq!(Execution::default().kzg_profile(), KzgProfile::Direct);
        assert!(selected.is_err());
    }
    Ok(())
}

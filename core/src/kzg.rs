//! KZG4096 in Go Core's bit-reversed Lagrange order.
use crate::{require, Result};
use ark_bls12_381::Fr;
use ark_ff::{batch_inversion, Field, PrimeField, Zero};
#[cfg_attr(
    all(feature = "native-kzg", not(target_family = "wasm")),
    path = "kzg/native.rs"
)]
#[cfg_attr(
    not(all(feature = "native-kzg", not(target_family = "wasm"))),
    path = "kzg/portable.rs"
)]
mod backend;
pub(crate) use backend::verify;
use backend::{msm, points, G1Affine};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

fn domain() -> &'static [Fr] {
    static Z: OnceLock<Vec<Fr>> = OnceLock::new();
    Z.get_or_init(|| {
        let w = "10238227357739495823651030575849232062558860180284477541189508159991286009131"
            .parse::<Fr>()
            .unwrap()
            .pow([1u64 << 20]);
        let mut z = vec![Fr::ONE; 4096];
        let mut v = Fr::ONE;
        for i in 0..4096u32 {
            z[(i.reverse_bits() >> 20) as usize] = v;
            v *= w
        }
        z
    })
}
pub(crate) fn scalar(cell: &[u8]) -> Fr {
    if cell.is_empty() {
        Fr::zero()
    } else {
        Fr::from_be_bytes_mod_order(&Sha256::digest(cell))
    }
}
pub(crate) fn claim(value: Fr) -> [u8; 32] {
    let mut bytes = [0; 32];
    for (chunk, limb) in bytes
        .chunks_exact_mut(8)
        .zip(value.into_bigint().0.into_iter().rev())
    {
        chunk.copy_from_slice(&limb.to_be_bytes());
    }
    bytes
}

fn check(bytes: &[u8], digest: &str) -> Result<()> {
    require(
        hex::encode(Sha256::digest(bytes)) == digest,
        "incorrect KZG setup digest",
    )
}
fn bases() -> Result<&'static [G1Affine]> {
    static BASES: OnceLock<Result<Vec<G1Affine>>> = OnceLock::new();
    BASES
        .get_or_init(|| {
            points(
                include_bytes!("../parameters/trusted_setup_writer.bin"),
                "f39d3cb84a0b8e5dbba3601ad506e5a6fc89db22b361b59b10207768a82ba623",
            )
        })
        .as_deref()
        .map_err(|e| *e)
}
pub(crate) fn update(root: &[u8], changes: &[(usize, &[u8], &[u8])]) -> Result<Vec<u8>> {
    let bases = bases()?;
    let (points, deltas): (Vec<_>, Vec<_>) = changes
        .iter()
        .map(|&(i, old, new)| (bases[i], scalar(new) - scalar(old)))
        .unzip();
    backend::update(root, &points, &deltas)
}

pub(crate) fn commit<'a>(cells: impl Iterator<Item = &'a Vec<u8>> + Clone) -> Result<Vec<u8>> {
    let base = bases()?;
    let (indices, s): (Vec<_>, Vec<_>) = cells
        .enumerate()
        .filter(|(_, c)| !c.is_empty())
        .map(|(i, c)| (i, scalar(c)))
        .unzip();
    #[cfg(all(
        feature = "native-kzg",
        feature = "prover-precompute",
        not(target_family = "wasm")
    ))]
    if let Some(commitment) = backend::precomputed::warm_commit(base, &indices, &s) {
        return Ok(commitment);
    }
    let b: Vec<_> = indices.into_iter().map(|i| base[i]).collect();
    msm(&b, &s)
}
pub(crate) struct Vector {
    pub(super) values: Vec<Fr>,
    occupied: Vec<usize>,
}
impl Vector {
    pub(super) fn new(cells: &[Vec<u8>]) -> Self {
        let mut occupied = Vec::new();
        let values = cells
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let value = scalar(c);
                if !value.is_zero() {
                    occupied.push(i);
                }
                value
            })
            .collect();
        Self { values, occupied }
    }
}
pub(crate) fn open(vector: &Vector, i: usize, _concurrent: usize) -> Result<Vec<u8>> {
    static UNITS: OnceLock<Result<Vec<G1Affine>>> = OnceLock::new();
    let units = UNITS
        .get_or_init(|| {
            points(
                include_bytes!("../../tests/setup/trusted_setup_openings.bin"),
                "cf2ea2b1c529c63c637047e33d0a792260ecaf8c5ef321b58f53682c14fe6c38",
            )
        })
        .as_ref()
        .map_err(|e| *e)?;
    let base = bases()?;
    let z = domain();
    // Keep the occupied slots in a stable order for all openings of
    // this vector. Only an absent selector needs an extra diagonal slot.
    let values = &vector.values;
    let mut indices = std::borrow::Cow::Borrowed(vector.occupied.as_slice());
    let at = match indices.binary_search(&i) {
        Ok(pos) => pos,
        Err(pos) => {
            indices.to_mut().insert(pos, i);
            pos
        }
    };
    let mut coeff: Vec<_> = indices.iter().map(|&j| z[j] - z[i]).collect();
    // arkworks leaves the zero diagonal unchanged.
    batch_inversion(&mut coeff);
    let mut diagonal = Fr::zero();
    for (&j, a) in indices.iter().zip(&mut coeff) {
        *a *= values[j];
        diagonal -= *a * z[j];
    }
    coeff[at] = diagonal / z[i];
    #[cfg(all(
        feature = "native-kzg",
        feature = "prover-precompute",
        not(target_family = "wasm")
    ))]
    if indices.len() >= backend::precomputed::MIN_TERMS {
        return backend::precomputed::opening(
            base,
            &indices,
            &coeff,
            units[i],
            values[i],
            _concurrent,
        );
    }
    let mut b: Vec<_> = indices.iter().map(|&j| base[j]).collect();
    b.push(units[i]);
    coeff.push(values[i]);
    msm(&b, &coeff)
}
fn verifier_key() -> Result<&'static [u8]> {
    let data = include_bytes!("../../tests/setup/trusted_setup_verifier.bin");
    check(
        data,
        "cb309e7babbbfc398ba780e993f9cdce0a3580ec14b76ce155876a3e249e5c66",
    )?;
    Ok(data)
}
pub(crate) fn parameters() -> Result<&'static [u8]> {
    bases()?;
    Ok(include_bytes!("../parameters/trusted_setup_writer.bin"))
}

#[cfg(all(
    test,
    feature = "native-kzg",
    feature = "prover-precompute",
    not(target_family = "wasm")
))]
#[test]
fn shifted_basis_matches_full_width_msm() -> Result<()> {
    let base = bases()?;
    for n in [24, 64, 257, 1024, 4096] {
        let indices: Vec<_> = (0..n).map(|j| (j * 73) % 4096).collect();
        let mut points: Vec<_> = indices.iter().map(|&j| base[j]).collect();
        let mut values: Vec<_> = indices.iter().map(|j| scalar(&j.to_le_bytes())).collect();
        values[0] = -Fr::ONE;
        values[1] = Fr::zero();
        values[2] = Fr::ONE;
        let unit = base[17];
        let y = -Fr::ONE;
        let proof = backend::precomputed::opening(base, &indices, &values, unit, y, 1)?;
        assert_eq!(
            backend::precomputed::warm_commit(base, &indices, &values),
            Some(msm(&points, &values)?)
        );
        assert_eq!(
            proof,
            backend::precomputed::opening(base, &indices, &values, unit, y, 2)?
        );
        points.push(unit);
        values.push(y);
        assert_eq!(proof, msm(&points, &values)?);
    }
    Ok(())
}

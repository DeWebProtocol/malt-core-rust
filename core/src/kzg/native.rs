//! Use the workspace's pinned BLST implementation with the same setup,
//! field elements and canonical wire encoding as the portable backend.
use super::{check, domain, require, scalar, verifier_key, Fr, OnceLock, Result};
use ::kzg::{Fr as _, G1Affine as _, G1Mul, G2Mul, G1, G2};
use ark_ff::PrimeField;
pub(super) use blst::blst_p1_affine as G1Affine;
use blst::MultiPoint;
use rayon::prelude::*;
use rust_kzg_blst::types::g1::FsG1Affine;
use rust_kzg_blst::{
    kzg_proofs::pairings_verify,
    types::{fr::FsFr, g1::FsG1, g2::FsG2},
};

pub(super) fn points(bytes: &[u8], digest: &str) -> Result<Vec<G1Affine>> {
    check(bytes, digest)?;
    bytes
        .chunks_exact(96)
        .map(|p| {
            FsG1Affine::from_bytes_uncompressed(p.try_into().unwrap())
                .map(|p| p.0)
                .map_err(|_| "invalid KZG setup point")
        })
        .collect()
}

pub(super) fn msm(b: &[G1Affine], s: &[Fr]) -> Result<Vec<u8>> {
    require(b.len() == s.len(), "MSM length")?;
    // Use the serial kernel per chunk to avoid a second thread pool.
    // Avoid scheduling a separate task for each sparse term.
    let chunk = b.len().div_ceil(rayon::current_num_threads()).max(12);
    let result = b
        .par_chunks(chunk)
        .zip(s.par_chunks(chunk))
        .map(|(points, values)| {
            let mut scalars = Vec::with_capacity(values.len() * 32);
            for v in values {
                for limb in v.into_bigint().0 {
                    scalars.extend_from_slice(&limb.to_le_bytes());
                }
            }
            FsG1(points.mult(&scalars, 255))
        })
        .reduce_with(|a, b| a.add_or_dbl(&b))
        .unwrap_or_else(FsG1::zero);
    Ok(result.to_bytes().to_vec())
}

fn decode(bytes: &[u8]) -> Result<FsG1> {
    let p = FsG1::from_bytes(bytes).map_err(|_| "invalid G1")?;
    // BLST uncompression checks the curve. Check subgroup and canonical
    // encoding separately, including the identity for zero commitments.
    require(p.is_valid(), "invalid G1")?;
    require(p.to_bytes() == bytes, "noncanonical G1")?;
    Ok(p)
}
pub(crate) fn verify(root: &[u8], i: usize, cell: &[u8], witness: &[u8]) -> Result<()> {
    static VK: OnceLock<Result<(FsG2, FsG2)>> = OnceLock::new();
    let (g, a) = VK
        .get_or_init(|| {
            let data = verifier_key()?;
            let point = |b: &[u8]| FsG2::from_bytes(b).map_err(|_| "invalid verifier key");
            Ok((point(&data[..96])?, point(&data[96..])?))
        })
        .as_ref()
        .map_err(|e| *e)?;
    let y = FsFr::from_u64_arr(&scalar(cell).into_bigint().0);
    let z = FsFr::from_u64_arr(&domain()[i].into_bigint().0);
    let u = decode(root)?.sub(&FsG1::generator().mul(&y));
    let v = a.sub(&g.mul(&z));
    require(
        pairings_verify(&u, g, &decode(witness)?, &v),
        "invalid KZG opening",
    )
}

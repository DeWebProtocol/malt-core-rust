use super::{check, domain, require, verifier_key, Fr, OnceLock, Result};
pub(super) use ark_bls12_381::G1Affine;
use ark_bls12_381::{Bls12_381, Fq, G1Projective, G2Affine};
use ark_ec::{pairing::Pairing, AffineRepr, CurveGroup, VariableBaseMSM};
use ark_ff::{PrimeField, Zero};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
pub(super) fn points(bytes: &[u8], digest: &str) -> Result<Vec<G1Affine>> {
    check(bytes, digest)?;
    // The pinned assets are validated uncompressed big-endian coordinates.
    Ok(bytes
        .chunks_exact(96)
        .map(|p| {
            G1Affine::new_unchecked(
                Fq::from_be_bytes_mod_order(&p[..48]),
                Fq::from_be_bytes_mod_order(&p[48..]),
            )
        })
        .collect())
}
pub(super) fn msm(b: &[G1Affine], s: &[Fr]) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    G1Projective::msm(b, s)
        .map_err(|_| "MSM length")?
        .into_affine()
        .serialize_compressed(&mut bytes)
        .map_err(|_| "G1 encoding")?;
    Ok(bytes)
}
pub(super) fn update(root: &[u8], b: &[G1Affine], s: &[Fr]) -> Result<Vec<u8>> {
    let next = decode(root)? + G1Projective::msm(b, s).map_err(|_| "MSM length")?;
    let mut bytes = Vec::with_capacity(48);
    next.into_affine()
        .serialize_compressed(&mut bytes)
        .map_err(|_| "G1 encoding")?;
    Ok(bytes)
}
fn decode(bytes: &[u8]) -> Result<G1Affine> {
    let p = G1Affine::deserialize_compressed(bytes).map_err(|_| "invalid G1")?;
    let mut raw = Vec::new();
    p.serialize_compressed(&mut raw)
        .map_err(|_| "G1 encoding")?;
    require(raw == bytes, "noncanonical G1")?;
    Ok(p)
}
pub(crate) fn verify(root: &[u8], i: usize, value: Fr, witness: &[u8]) -> Result<()> {
    static VK: OnceLock<Result<(G2Affine, G2Affine)>> = OnceLock::new();
    let &(g, a) = VK
        .get_or_init(|| {
            let data = verifier_key()?;
            let point =
                |b: &[u8]| G2Affine::deserialize_compressed(b).map_err(|_| "invalid verifier key");
            Ok((point(&data[..96])?, point(&data[96..])?))
        })
        .as_ref()
        .map_err(|e| *e)?;
    let u = (decode(root)? - G1Affine::generator() * value).into_affine();
    let v = (a - g * domain()[i]).into_affine();
    require(
        Bls12_381::multi_pairing([u, decode(witness)?], [-g, v]).is_zero(),
        "invalid KZG opening",
    )
}

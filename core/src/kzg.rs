//! KZG4096 in Go Core's bit-reversed Lagrange order.
use crate::{require, Result};
use ark_bls12_381::{Bls12_381, Fq, Fr, G1Affine, G1Projective, G2Affine};
use ark_ec::{pairing::Pairing, AffineRepr, CurveGroup, VariableBaseMSM};
use ark_ff::{batch_inversion, BigInteger, Field, PrimeField, Zero};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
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
pub(crate) fn claim(cell: &[u8]) -> Vec<u8> {
    scalar(cell).into_bigint().to_bytes_be()
}

fn check(bytes: &[u8], digest: &str) -> Result<()> {
    require(
        hex::encode(Sha256::digest(bytes)) == digest,
        "incorrect KZG setup digest",
    )
}
fn points(bytes: &[u8], digest: &str) -> Result<Vec<G1Affine>> {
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
fn msm(b: &[G1Affine], s: &[Fr]) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    G1Projective::msm(b, s)
        .map_err(|_| "MSM length")?
        .into_affine()
        .serialize_compressed(&mut bytes)
        .map_err(|_| "G1 encoding")?;
    Ok(bytes)
}
pub(crate) fn commit(cells: &[Vec<u8>]) -> Result<Vec<u8>> {
    let base = bases()?;
    let (b, s): (Vec<_>, Vec<_>) = cells
        .iter()
        .enumerate()
        .filter(|(_, c)| !c.is_empty())
        .map(|(i, c)| (base[i], scalar(c)))
        .unzip();
    msm(&b, &s)
}
pub(crate) fn open(values: &[Fr], i: usize) -> Result<Vec<u8>> {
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
    let indices: Vec<_> = (0..values.len())
        .filter(|&j| j != i && !values[j].is_zero())
        .collect();
    let mut coeff: Vec<_> = indices.iter().map(|&j| z[j] - z[i]).collect();
    batch_inversion(&mut coeff);
    let mut b = Vec::new();
    let mut diagonal = Fr::zero();
    for (j, a) in indices.into_iter().zip(&mut coeff) {
        b.push(base[j]);
        *a *= values[j];
        diagonal -= *a * z[j];
    }
    // The queried term uses the precomputed opening of its unit polynomial.
    b.extend([base[i], units[i]]);
    coeff.extend([diagonal / z[i], values[i]]);
    msm(&b, &coeff)
}
fn decode(bytes: &[u8]) -> Result<G1Affine> {
    let p = G1Affine::deserialize_compressed(bytes).map_err(|_| "invalid G1")?;
    let mut raw = Vec::new();
    p.serialize_compressed(&mut raw)
        .map_err(|_| "G1 encoding")?;
    require(raw == bytes, "noncanonical G1")?;
    Ok(p)
}
pub(crate) fn verify(root: &[u8], i: usize, cell: &[u8], witness: &[u8]) -> Result<()> {
    static VK: OnceLock<Result<(G2Affine, G2Affine)>> = OnceLock::new();
    let &(g, a) = VK
        .get_or_init(|| {
            let data = include_bytes!("../../tests/setup/trusted_setup_verifier.bin");
            check(
                data,
                "cb309e7babbbfc398ba780e993f9cdce0a3580ec14b76ce155876a3e249e5c66",
            )?;
            let point =
                |b: &[u8]| G2Affine::deserialize_compressed(b).map_err(|_| "invalid verifier key");
            Ok((point(&data[..96])?, point(&data[96..])?))
        })
        .as_ref()
        .map_err(|e| *e)?;
    let u = (decode(root)? - G1Affine::generator() * scalar(cell)).into_affine();
    let v = (a - g * domain()[i]).into_affine();
    require(
        Bls12_381::multi_pairing([u, decode(witness)?], [-g, v]).is_zero(),
        "invalid KZG opening",
    )
}

pub(crate) fn parameters() -> Result<&'static [u8]> {
    bases()?;
    Ok(include_bytes!("../parameters/trusted_setup_writer.bin"))
}

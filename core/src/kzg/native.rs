//! Use the workspace's pinned BLST implementation with the same setup,
//! field elements and canonical wire encoding as the portable backend.
use super::{check, domain, require, verifier_key, Fr, OnceLock, Result};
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
    Ok(product(b, s)?.to_bytes().to_vec())
}
pub(super) fn update(root: &[u8], b: &[G1Affine], s: &[Fr]) -> Result<Vec<u8>> {
    Ok(decode(root)?
        .add_or_dbl(&product(b, s)?)
        .to_bytes()
        .to_vec())
}
fn product(b: &[G1Affine], s: &[Fr]) -> Result<FsG1> {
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
    Ok(result)
}

fn decode(bytes: &[u8]) -> Result<FsG1> {
    let p = FsG1::from_bytes(bytes).map_err(|_| "invalid G1")?;
    // BLST uncompression checks the curve. Check subgroup and canonical
    // encoding separately, including the identity for zero commitments.
    require(p.is_valid(), "invalid G1")?;
    require(p.to_bytes() == bytes, "noncanonical G1")?;
    Ok(p)
}
pub(crate) fn verify(root: &[u8], i: usize, value: Fr, witness: &[u8]) -> Result<()> {
    static VK: OnceLock<Result<(FsG2, FsG2)>> = OnceLock::new();
    let (g, a) = VK
        .get_or_init(|| {
            let data = verifier_key()?;
            let point = |b: &[u8]| FsG2::from_bytes(b).map_err(|_| "invalid verifier key");
            Ok((point(&data[..96])?, point(&data[96..])?))
        })
        .as_ref()
        .map_err(|e| *e)?;
    let y = FsFr::from_u64_arr(&value.into_bigint().0);
    // This factor depends only on the pinned verifier key and slot.
    static FACTORS: [OnceLock<FsG2>; 4096] = [const { OnceLock::new() }; 4096];
    let root = decode(root)?;
    let (u, v) = rayon::join(
        || root.sub(&FsG1::generator().mul(&y)),
        || {
            FACTORS[i].get_or_init(|| {
                let z = FsFr::from_u64_arr(&domain()[i].into_bigint().0);
                a.sub(&g.mul(&z))
            })
        },
    );
    require(
        pairings_verify(&u, g, &decode(witness)?, v),
        "invalid KZG opening",
    )
}

#[cfg(feature = "prover-precompute")]
pub(super) mod precomputed {
    use super::*;

    const BITS: usize = 9;
    const DIGITS: usize = (Fr::MODULUS_BIT_SIZE as usize).div_ceil(BITS);
    type Row = [G1Affine; DIGITS];

    static ROWS: [OnceLock<Box<Row>>; 4096] = [const { OnceLock::new() }; 4096];
    pub(crate) const MIN_TERMS: usize = 24;

    // Row j stores 2^(BITS*k) times the pinned Lagrange basis point j.
    // Derive rows lazily, independently of the vector or opening position.
    fn row(index: usize, base: G1Affine) -> &'static Row {
        ROWS[index].get_or_init(|| {
            let mut point = FsG1Affine(base).to_proj();
            let mut points = [point; DIGITS];
            for next in &mut points[1..] {
                for _ in 0..BITS {
                    point.dbl_assign();
                }
                *next = point;
            }
            let mut affine = [FsG1Affine::default(); DIGITS];
            FsG1Affine::into_affines_loc(&mut affine, &points);
            Box::new(affine.map(|v| v.0))
        })
    }

    fn append_digits(bytes: &mut Vec<u8>, value: Fr) {
        // BLST consumes each digit as a little-endian two-byte scalar.
        let mut buffer = 0u128;
        let mut available = 0;
        for limb in value.into_bigint().0 {
            buffer |= (limb as u128) << available;
            available += 64;
            while available >= BITS {
                bytes.extend_from_slice(&((buffer as u16) & ((1 << BITS) - 1)).to_le_bytes());
                buffer >>= BITS;
                available -= BITS;
            }
        }
        // The 256-bit representation has four bits left after 28 digits.
        bytes.extend_from_slice(&(buffer as u16).to_le_bytes());
    }

    fn partial(base: &[G1Affine], indices: &[usize], values: &[Fr]) -> FsG1 {
        let len = DIGITS * indices.len();
        // Just below BLST's nine-bit window threshold, a few zero terms
        // cost less than processing the high digit in another pass.
        let capacity = if (3072..4096).contains(&len) {
            // At 4096 points BLST handles all nine bits in its first pass.
            4096
        } else if (1536..2048).contains(&len) {
            2048
        } else {
            len
        };
        // Keep a bounded scratch buffer of public basis multiples per
        // worker. Coefficients stay local to the request. The BLST kernel
        // consumes a contiguous slice and does not schedule Rayon tasks.
        thread_local! {
            static BUFFER:std::cell::RefCell<Vec<G1Affine>>=const{std::cell::RefCell::new(Vec::new())};
        }
        let mut bytes = Vec::with_capacity(2 * capacity);
        for &value in values {
            append_digits(&mut bytes, value);
        }
        debug_assert_eq!(bytes.len(), 2 * len);
        bytes.resize(2 * capacity, 0);
        let run = |points: &mut Vec<G1Affine>| {
            points.truncate(len);
            points.reserve_exact(capacity - points.len());
            for (offset, &index) in indices.iter().enumerate() {
                let start = offset * DIGITS;
                if start >= points.len() {
                    points.extend_from_slice(row(index, base[index]));
                } else if points[start] != base[index] {
                    // The first point uniquely determines the entire row.
                    points[start..start + DIGITS].copy_from_slice(row(index, base[index]));
                }
            }
            points.resize(capacity, points[0]);
            let result = FsG1(points.mult(&bytes, BITS));
            points.truncate(len);
            result
        };
        if capacity > 1024 * DIGITS {
            run(&mut Vec::new())
        } else {
            BUFFER.with_borrow_mut(run)
        }
    }

    fn sum(base: &[G1Affine], indices: &[usize], values: &[Fr], concurrent: usize) -> FsG1 {
        let threads = rayon::current_num_threads();
        // Concurrent openings of the same List vector already share the
        // pool. Use larger chunks when the pool divides evenly between them.
        let workers = if threads.is_multiple_of(concurrent) {
            threads / concurrent
        } else {
            threads
        };
        let chunk = indices.len().div_ceil(workers).max(8);
        indices
            .par_chunks(chunk)
            .zip(values.par_chunks(chunk))
            .map(|(idx, v)| partial(base, idx, v))
            .reduce_with(|a, b| a.add_or_dbl(&b))
            .unwrap_or_else(FsG1::zero)
    }

    // Never build a table just for a commit. A writer with no prior proofs
    // keeps its normal first-build cost and memory footprint.
    pub(crate) fn warm_commit(
        base: &[G1Affine],
        indices: &[usize],
        values: &[Fr],
    ) -> Option<Vec<u8>> {
        if indices.len() < MIN_TERMS || !indices.iter().all(|&i| ROWS[i].get().is_some()) {
            return None;
        }
        Some(sum(base, indices, values, 1).to_bytes().to_vec())
    }

    pub(crate) fn opening(
        base: &[G1Affine],
        indices: &[usize],
        coeff: &[Fr],
        unit: G1Affine,
        y: Fr,
        concurrent: usize,
    ) -> Result<Vec<u8>> {
        require(indices.len() == coeff.len(), "MSM length")?;
        let (terms, unit_term) = rayon::join(
            || sum(base, indices, coeff, concurrent),
            || {
                FsG1Affine(unit)
                    .to_proj()
                    .mul(&FsFr::from_u64_arr(&y.into_bigint().0))
            },
        );
        Ok(terms.add_or_dbl(&unit_term).to_bytes().to_vec())
    }
}

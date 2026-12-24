//! Use the workspace's pinned BLST implementation with the same setup,
//! field elements and canonical wire encoding as the portable backend.
use super::{domain, require, verifier_key, Fr, OnceLock, Result};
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

pub(super) fn point(bytes: &[u8; 96]) -> Result<G1Affine> {
    FsG1Affine::from_bytes_uncompressed(*bytes)
        .map(|p| p.0)
        .map_err(|_| "invalid KZG setup point")
}

pub(super) fn msm(b: &[G1Affine], s: &[Fr], concurrent: usize) -> Result<Vec<u8>> {
    Ok(product(b, s, concurrent)?.to_bytes().to_vec())
}
pub(super) fn update(root: &[u8], b: &[G1Affine], s: &[Fr]) -> Result<Vec<u8>> {
    Ok(decode(root)?
        .add_or_dbl(&product(b, s, 1)?)
        .to_bytes()
        .to_vec())
}

fn scalar_bytes(s: &[Fr]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(s.len() * 32);
    for v in s {
        for limb in v.into_bigint().0 {
            bytes.extend_from_slice(&limb.to_le_bytes());
        }
    }
    bytes
}

// Split the little-endian scalar columns, keeping BLST's full point set
// in each call. Each partial sum has its own positional weight, so fold
// in descending byte order, independently of Rayon scheduling.
fn columns(points: &[G1Affine], scalars: &[Fr], parts: usize) -> FsG1 {
    let bytes = scalar_bytes(scalars);
    let sums = crate::parallel::map(parts, |i| {
        let start = 32 * i / parts;
        let end = 32 * (i + 1) / parts;
        let width = end - start;
        let mut slice = Vec::with_capacity(points.len() * width);
        for scalar in bytes.chunks_exact(32) {
            slice.extend_from_slice(&scalar[start..end]);
        }
        let bits = width * 8 - usize::from(end == 32);
        (FsG1(points.mult(&slice, bits)), width * 8)
    });
    let mut sums = sums.into_iter().rev();
    let (mut total, _) = sums.next().unwrap();
    for (term, shift) in sums {
        for _ in 0..shift {
            total.dbl_assign();
        }
        total.add_or_dbl_assign(&term);
    }
    total
}

fn product(b: &[G1Affine], s: &[Fr], concurrent: usize) -> Result<FsG1> {
    require(b.len() == s.len(), "MSM length")?;
    // Paired List openings and independent batch jobs already share this pool.
    let workers = rayon::current_num_threads().div_ceil(concurrent);
    Ok(direct_product(b, s, workers))
}

fn direct_product(b: &[G1Affine], s: &[Fr], workers: usize) -> FsG1 {
    if b.is_empty() {
        return FsG1::zero();
    }
    if workers == 1 || b.len() < 4 {
        return FsG1(b.mult(&scalar_bytes(s), 255));
    }
    // Use at least four scalar bytes per column. Above eight workers,
    // divide large point sets first to bound the number of serial folds.
    let groups = workers.div_ceil(8);
    let chunk = b.len().div_ceil(groups).max(32);
    if chunk >= b.len() {
        return columns(b, s, workers.min(8));
    }
    b.par_chunks(chunk)
        .zip(s.par_chunks(chunk))
        .map(|(points, values)| columns(points, values, workers / groups))
        .reduce_with(|a, b| a.add_or_dbl(&b))
        .unwrap()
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

#[cfg(feature = "kzg-precompute")]
pub(super) mod precomputed {
    use super::*;

    const BITS: usize = 9;
    const DIGITS: usize = (Fr::MODULUS_BIT_SIZE as usize).div_ceil(BITS);
    pub(crate) const MIN_TERMS: usize = 24;
    const STRIDE: usize = (DIGITS - 1) * 96;
    static SHIFTED: &[u8; 4096 * STRIDE] = include_bytes!(concat!(env!("OUT_DIR"), "/kzg.bin"));

    // Row zero is the checked base. Read the remaining public multiples
    // directly into worker scratch, without a second resident table.
    fn row(index: usize, base: G1Affine) -> [G1Affine; DIGITS] {
        let mut out = [base; DIGITS];
        let bytes = &SHIFTED[index * STRIDE..][..STRIDE];
        for (point, chunk) in out[1..].iter_mut().zip(bytes.chunks_exact(96)) {
            for (limb, raw) in point
                .x
                .l
                .iter_mut()
                .chain(&mut point.y.l)
                .zip(chunk.chunks_exact(8))
            {
                *limb = u64::from_le_bytes(raw.try_into().unwrap());
            }
        }
        out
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
                    points.extend_from_slice(&row(index, base[index]));
                } else if points[start] != base[index] {
                    // The first point uniquely determines the entire row.
                    points[start..start + DIGITS].copy_from_slice(&row(index, base[index]));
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

    pub(crate) fn commit(base: &[G1Affine], indices: &[usize], values: &[Fr]) -> Vec<u8> {
        sum(base, indices, values, 1).to_bytes().to_vec()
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

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ff::{Field, Zero};

    #[test]
    fn direct_matches_unsplit_blst() -> Result<()> {
        let bases = super::super::bases()?;
        let values: Vec<_> = (0..257u32)
            .map(|i| match i % 7 {
                0 => Fr::zero(),
                1 => Fr::ONE,
                2 => -Fr::ONE,
                3 => Fr::from(u64::MAX),
                _ => super::super::scalar(&i.to_le_bytes()),
            })
            .collect();
        for n in [1, 3, 4, 23, 24, 31, 32, 33, 65, 129, 257] {
            let (b, s) = (&bases[..n], &values[..n]);
            let expected = FsG1(b.mult(&scalar_bytes(s), 255));
            for parts in [1, 2, 3, 4, 5, 6, 7, 8, 9, 16, 24] {
                assert_eq!(
                    direct_product(b, s, parts),
                    expected,
                    "{n} terms with {parts} workers"
                );
            }
        }
        assert_eq!(
            direct_product(&bases[..65], &[Fr::zero(); 65], 16),
            FsG1::zero()
        );
        assert_eq!(product(&[], &[], 1)?, FsG1::zero());
        assert!(product(&bases[..1], &[], 1).is_err());
        Ok(())
    }
}

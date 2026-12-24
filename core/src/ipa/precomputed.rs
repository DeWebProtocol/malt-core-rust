//! Native tables of public IPA bases. Only indices and scalar digits
//! vary between calls. No caller data is retained in the table.
use super::*;

static TABLE: &[u8; 256 * 64 * 8 * 64] = include_bytes!(concat!(env!("OUT_DIR"), "/ipa.bin"));

#[inline]
pub(super) fn point(i: usize, window: usize, magnitude: usize) -> Point {
    let offset = ((i * 64 + window) * 8 + magnitude - 1) * 64;
    let bytes = &TABLE[offset..][..64];
    let coordinate = |start: usize| {
        Fq::new_unchecked(ark_ff::BigInt(std::array::from_fn(|k| {
            let pos = start + k * 8;
            u64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap())
        })))
    };
    Point::new_unchecked(coordinate(0), coordinate(32))
}

fn digits(s: Fr) -> [i8; 64] {
    let limbs = s.into_bigint().0;
    let mut carry = 0;
    std::array::from_fn(|k| {
        let d = ((limbs[k / 16] >> (4 * (k % 16))) & 15) as i8 + carry;
        carry = i8::from(d >= 8);
        d - 16 * carry
    })
}

fn mul(i: usize, digits: &[i8; 64]) -> Group {
    let mut result = Group::zero();
    for (k, &d) in digits.iter().enumerate() {
        if d != 0 {
            let p = point(i, k, d.unsigned_abs() as usize);
            result += if d > 0 { p } else { -p };
        }
    }
    result
}

pub(super) fn fold(left: &[Point], inv: Fr, first: Fr) -> Vec<Group> {
    let d = digits(inv);
    match left.len() {
        128 => parallel::map(128, |i| left[i] + mul(i + 128, &d)),
        64 => {
            let product = digits(first * inv);
            parallel::map(64, |i| left[i] + mul(i + 64, &d) + mul(i + 192, &product))
        }
        _ => unreachable!(),
    }
}

// The same table includes 256^k times each basis. Signed byte digits
// need 128 buckets, independent of the number of populated slots.
fn partial(terms: &[(usize, Fr)]) -> Group {
    if terms.len() < 16 {
        return terms.iter().map(|&(i, s)| mul(i, &digits(s))).sum();
    }
    let mut buckets = [Group::zero(); 128];
    for &(i, s) in terms {
        let mut carry = 0i16;
        for (j, limb) in s.into_bigint().0.into_iter().enumerate() {
            for (k, byte) in limb.to_le_bytes().into_iter().enumerate() {
                let digit = i16::from(byte) + carry;
                carry = i16::from(digit >= 128);
                let signed = digit - 256 * carry;
                if signed != 0 {
                    let p = point(i, 2 * (j * 8 + k), 1);
                    buckets[signed.unsigned_abs() as usize - 1] += if signed > 0 { p } else { -p };
                }
            }
        }
        debug_assert_eq!(carry, 0);
    }
    let mut total = Group::zero();
    let mut running = Group::zero();
    for bucket in buckets.into_iter().rev() {
        running += bucket;
        total += running;
    }
    total
}

pub(super) fn sum(terms: &[(usize, Fr)]) -> Group {
    use rayon::prelude::*;
    let chunk = terms.len().div_ceil(rayon::current_num_threads()).max(4);
    if terms.len() <= chunk {
        partial(terms)
    } else {
        terms.par_chunks(chunk).map(partial).sum()
    }
}

#[test]
fn public_sums_match_arkworks() -> Result<()> {
    let bases = bases()?;
    assert_eq!(bases, parameters::generate());
    for n in [1, 2, 15, 16, 17, 63, 128, 256] {
        let terms: Vec<_> = (0..n)
            .map(|j| {
                (
                    (255 - j * 73 % 256),
                    match j {
                        0 => -Fr::ONE,
                        1 => Fr::zero(),
                        2 => Fr::ONE,
                        _ => scalar(&[j as u8]),
                    },
                )
            })
            .collect();
        let (points, scalars): (Vec<_>, Vec<_>) = terms.iter().map(|&(i, s)| (bases[i], s)).unzip();
        let expected = msm(&points, &scalars).into_affine();
        assert_eq!(encode(partial(&terms).into_affine()), encode(expected));
        assert_eq!(encode(sum(&terms).into_affine()), encode(expected));
    }
    Ok(())
}

//! Fixed-base tables of public IPA bases. Only indices and scalar digits
//! vary between calls. No caller data is retained in the table.
use super::*;

use ark_ff::AdditiveGroup;
use std::sync::Arc;

#[cfg(all(feature = "ipa-compact", not(target_family = "wasm")))]
fn decode_point(bytes: &[u8]) -> Point {
    let coordinate = |start: usize| {
        Fq::new_unchecked(ark_ff::BigInt(std::array::from_fn(|k| {
            let pos = start + k * 8;
            u64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap())
        })))
    };
    Point::new_unchecked(coordinate(0), coordinate(32))
}

#[cfg(all(feature = "ipa-compact", not(target_family = "wasm")))]
pub(super) fn original() -> Vec<Point> {
    // Keep the checked bases contiguous. Direct, Fast, and verification
    // need not fault in any pages of the embedded table.
    static BASES: &[u8; 256 * 64] = include_bytes!(concat!(env!("OUT_DIR"), "/ipa-bases.bin"));
    BASES.chunks_exact(64).map(decode_point).collect()
}

#[cfg(all(feature = "ipa-compact", not(target_family = "wasm")))]
#[inline]
fn point(i: usize, window: usize, magnitude: usize) -> Point {
    static TABLE: &[u8; 256 * 64 * 8 * 64] = include_bytes!(concat!(env!("OUT_DIR"), "/ipa.bin"));
    let offset = ((i * 64 + window) * 8 + magnitude - 1) * 64;
    decode_point(&TABLE[offset..][..64])
}

pub(crate) struct Row {
    bits: usize,
    points: Vec<Point>,
}

impl Row {
    fn new(base: Point, bits: usize) -> Self {
        let width = 1usize << (bits - 1);
        let mut points = Vec::with_capacity(256 / bits * width);
        // Bound projective scratch even for the first five large rows.
        let mut scratch = Vec::with_capacity(4096);
        let mut shifted = Group::from(base);
        for _ in 0..256 / bits {
            let mut p = shifted;
            for j in 0..width {
                scratch.push(p);
                if scratch.len() == 4096 {
                    points.extend(Group::normalize_batch(&scratch));
                    scratch.clear();
                }
                if j + 1 < width {
                    p += shifted;
                }
            }
            shifted = p.double();
        }
        if !scratch.is_empty() {
            points.extend(Group::normalize_batch(&scratch));
        }
        Self { bits, points }
    }
    fn add(&self, scalar: Fr, out: &mut Group) {
        // Signed digits with carry. The scalar field leaves enough high
        // bits for the carry out of the penultimate window.
        let radix = 1usize << self.bits;
        let half = radix / 2;
        let mut carry = 0;
        let mut offset = 0;
        for limb in scalar.into_bigint().0 {
            for shift in (0..64).step_by(self.bits) {
                let d = ((limb >> shift) as usize & (radix - 1)) + carry;
                carry = usize::from(d > half);
                if carry == 0 {
                    if d != 0 {
                        *out += self.points[offset + d - 1];
                    }
                } else if d != radix {
                    *out -= self.points[offset + radix - d - 1];
                }
                offset += half;
            }
        }
        debug_assert_eq!(carry, 0);
    }
}

#[derive(Clone)]
pub(crate) enum Table {
    #[cfg(all(feature = "ipa-compact", not(target_family = "wasm")))]
    Embedded,
    Owned(Arc<Vec<Row>>),
}
impl Table {
    pub(crate) fn compact() -> Result<Self> {
        #[cfg(all(feature = "ipa-compact", not(target_family = "wasm")))]
        {
            Ok(Self::Embedded)
        }
        #[cfg(not(all(feature = "ipa-compact", not(target_family = "wasm"))))]
        {
            Self::generate(false)
        }
    }
    pub(crate) fn fast() -> Result<Self> {
        Self::generate(true)
    }
    fn generate(fast: bool) -> Result<Self> {
        let b = bases()?;
        let rows = parallel::map(b.len(), |i| {
            let bits = if !fast {
                4
            } else if i < 5 {
                16
            } else {
                8
            };
            Row::new(b[i], bits)
        });
        Ok(Self::Owned(Arc::new(rows)))
    }
    pub(super) fn sum(&self, terms: &[(usize, Fr)]) -> Group {
        let chunk = terms.len().div_ceil(parallel::workers()).max(4);
        let partial = |slice: &[(usize, Fr)]| match self {
            #[cfg(all(feature = "ipa-compact", not(target_family = "wasm")))]
            Self::Embedded => compact_sum(slice),
            Self::Owned(rows) => {
                let mut sum = Group::zero();
                for &(i, s) in slice {
                    rows[i].add(s, &mut sum);
                }
                sum
            }
        };
        if terms.len() <= chunk {
            return partial(terms);
        }
        parallel::map(terms.len().div_ceil(chunk), |i| {
            let start = i * chunk;
            partial(&terms[start..(start + chunk).min(terms.len())])
        })
        .into_iter()
        .sum()
    }
    pub(super) fn fold(&self, left: &[Point], inv: Fr, first: Fr) -> Vec<Group> {
        match self {
            #[cfg(all(feature = "ipa-compact", not(target_family = "wasm")))]
            Self::Embedded => compact_fold(left, inv, first),
            Self::Owned(rows) => {
                let n = left.len();
                let product = first * inv;
                parallel::map(n, |i| {
                    let mut p = Group::from(left[i]);
                    rows[i + n].add(inv, &mut p);
                    if n == 64 {
                        rows[i + 192].add(product, &mut p);
                    }
                    p
                })
            }
        }
    }
}

#[cfg(all(feature = "ipa-compact", not(target_family = "wasm")))]
fn digits(s: Fr) -> [i8; 64] {
    let limbs = s.into_bigint().0;
    let mut carry = 0;
    std::array::from_fn(|k| {
        let d = ((limbs[k / 16] >> (4 * (k % 16))) & 15) as i8 + carry;
        carry = i8::from(d >= 8);
        d - 16 * carry
    })
}

#[cfg(all(feature = "ipa-compact", not(target_family = "wasm")))]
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

#[cfg(all(feature = "ipa-compact", not(target_family = "wasm")))]
fn compact_fold(left: &[Point], inv: Fr, first: Fr) -> Vec<Group> {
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
#[cfg(all(feature = "ipa-compact", not(target_family = "wasm")))]
fn compact_sum(terms: &[(usize, Fr)]) -> Group {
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

#[test]
fn public_sums_match_arkworks() -> Result<()> {
    let bases = bases()?;
    assert_eq!(bases, parameters::generate());
    let table = Table::compact()?;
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

        assert_eq!(encode(table.sum(&terms).into_affine()), encode(expected));
    }
    Ok(())
}

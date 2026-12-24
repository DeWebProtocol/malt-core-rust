//! Single-threaded WASM KZG using shifted public bases and signed buckets.
use super::super::window::{BITS, EXTRA};
use super::*;
use ark_ff::AdditiveGroup;

pub(crate) const MIN_TERMS: usize = 24;

const STRIDE: usize = EXTRA * 96;
// One immutable table per WASM instance. Retained writers consult it on
// each operation, so installing a table never invalidates their handles.
static TABLE: OnceLock<Vec<u8>> = OnceLock::new();
pub const TABLE_BYTES: usize = 4096 * STRIDE;
pub const TABLE_SHA256: &str = env!("MALT_KZG_SHA256");

pub fn installed() -> bool {
    TABLE.get().is_some()
}

pub fn install(bytes: Vec<u8>) -> Result<()> {
    use sha2::{Digest, Sha256};
    require(!installed(), "KZG table already installed")?;
    require(bytes.len() == TABLE_BYTES, "incorrect KZG table length")?;
    require(
        hex::encode(Sha256::digest(&bytes)) == TABLE_SHA256,
        "incorrect KZG table digest",
    )?;
    TABLE.set(bytes).map_err(|_| "KZG table already installed")
}

fn shifted(table: &[u8], index: usize, column: usize) -> G1Affine {
    let at = index * STRIDE + (column - 1) * 96;
    let field = |offset: usize| {
        Fq::new_unchecked(ark_ff::BigInt(std::array::from_fn(|i| {
            let start = at + offset + i * 8;
            u64::from_le_bytes(table[start..start + 8].try_into().unwrap())
        })))
    };
    G1Affine::new_unchecked(field(0), field(48))
}

fn sum(base: &[G1Affine], indices: &[usize], values: &[Fr]) -> G1Projective {
    assert_eq!(indices.len(), values.len());
    // For sparse vectors, two six-bit passes over the same table cost
    // fewer additions than collapsing 2048 mostly empty buckets.
    if indices.len() < 128 {
        window_sum::<6>(base, indices, values)
    } else {
        window_sum::<BITS>(base, indices, values)
    }
}

fn window_sum<const WIDTH: usize>(
    base: &[G1Affine],
    indices: &[usize],
    values: &[Fr],
) -> G1Projective {
    const { assert!(BITS.is_multiple_of(WIDTH)) };
    let table = TABLE.get().expect("installed KZG table");
    let radix = 1usize << WIDTH;
    let mut buckets = vec![G1Projective::zero(); BITS / WIDTH * (radix / 2)];
    for (&index, value) in indices.iter().zip(values) {
        let mut limbs = value.into_bigint().0.into_iter();
        let mut buffer = 0u128;
        let mut available = 0;
        let mut carry = 0;
        for column in 0..=EXTRA {
            if available < BITS {
                buffer |= (limbs.next().unwrap_or_default() as u128) << available;
                available += 64;
            }
            let point = if column == 0 {
                base[index]
            } else {
                shifted(table, index, column)
            };
            for group in buckets.chunks_exact_mut(radix / 2) {
                let digit = (buffer as usize & (radix - 1)) + carry;
                available -= WIDTH;
                buffer >>= WIDTH;
                carry = usize::from(digit > radix / 2);
                if digit == 0 || digit == radix {
                    continue;
                }
                if carry == 0 {
                    group[digit - 1] += point;
                } else {
                    group[radix - digit - 1] -= point;
                }
            }
        }
        debug_assert_eq!(carry, 0);
    }
    // Fold buckets from the most significant subwindow to the least.
    let mut total = G1Projective::zero();
    for (i, group) in buckets.chunks_exact(radix / 2).rev().enumerate() {
        if i != 0 {
            for _ in 0..WIDTH {
                total.double_in_place();
            }
        }
        let mut running = G1Projective::zero();
        for bucket in group.iter().rev() {
            running += bucket;
            total += running;
        }
    }
    total
}

fn encode(p: G1Projective) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(48);
    p.into_affine()
        .serialize_compressed(&mut bytes)
        .expect("serialize G1 to Vec");
    bytes
}

pub(crate) fn commit(base: &[G1Affine], indices: &[usize], values: &[Fr]) -> Vec<u8> {
    encode(sum(base, indices, values))
}

pub(crate) fn opening(
    base: &[G1Affine],
    indices: &[usize],
    coeff: &[Fr],
    unit: G1Affine,
    y: Fr,
    _concurrent: usize,
) -> Result<Vec<u8>> {
    Ok(encode(sum(base, indices, coeff) + unit * y))
}

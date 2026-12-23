//! Test-only ABI for a single-threaded instance with one request at a time.
#![cfg(target_arch = "wasm32")]

use ark_bls12_381::{Bls12_381, Fr, G1Affine, G2Affine};
use ark_ec::{pairing::Pairing, AffineRepr, CurveGroup};
use ark_ff::{Field, PrimeField, Zero};
use ark_serialize::CanonicalDeserialize;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;
struct Key {
    g: G2Affine,
    a: G2Affine,
    z: Vec<Fr>,
}
static VK: OnceLock<Key> = OnceLock::new();
static mut INPUT: [u8; 168 * 128] = [0; 168 * 128];
#[no_mangle]
pub extern "C" fn init() -> *mut u8 {
    VK.get_or_init(|| {
        let data = include_bytes!("../../../tests/setup/trusted_setup_verifier.bin");
        let w = "10238227357739495823651030575849232062558860180284477541189508159991286009131"
            .parse::<Fr>()
            .unwrap()
            .pow([1u64 << 20]);
        let mut z = vec![Fr::ONE; 4096];
        let mut v = Fr::ONE;
        for i in 0..4096u32 {
            z[(i.reverse_bits() >> 20) as usize] = v;
            v *= w;
        }
        Key {
            g: G2Affine::deserialize_compressed(&data[..96]).unwrap(),
            a: G2Affine::deserialize_compressed(&data[96..]).unwrap(),
            z,
        }
    });
    std::ptr::addr_of_mut!(INPUT).cast()
}
struct Opening {
    c: [u8; 48],
    p: [u8; 48],
    i: usize,
    y: Fr,
}
struct Decoded {
    checks: Vec<Opening>,
    target: [u8; 57],
}
const ROOT: [u8; 9] = [1, 130, 130, 192, 1, 0, 50, 1, 48];
fn read<'a>(r: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let v = r.get(..n)?;
    *r = &r[n..];
    Some(v)
}
fn decode(q: &[u8], mut b: &[u8]) -> Option<Decoded> {
    if !matches!(q.len(), 73 | 89 | 105 | 121) || !q.starts_with(&ROOT) || read(&mut b, 1)? != [0] {
        return None;
    }
    let mut c: [u8; 48] = q[9..57].try_into().ok()?;
    let mut checks = Vec::with_capacity(8);
    let mut answer = [0u8; 57];
    for (step, l) in q[57..].chunks_exact(16).enumerate() {
        let last = 57 + (step + 1) * 16 == q.len();
        let is_raw = last && b.starts_with(&[1, 85, 18, 32]);
        let target = read(&mut b, if is_raw { 36 } else { 57 })?;
        if last {
            if !is_raw && !target.starts_with(&ROOT) {
                return None;
            }
            answer[..target.len()].copy_from_slice(target)
        } else if !target.starts_with(&ROOT) {
            return None;
        }
        let h = read(&mut b, 1)?[0];
        if h != 1 && h != 2 {
            return None;
        }
        let key = Sha256::new()
            .chain_update(b"malt:coordinate:sha256:0\x00\x10")
            .chain_update(l)
            .finalize();
        for d in 0..h {
            let i = if d == 0 {
                ((key[0] as usize) << 4) | (key[1] as usize >> 4)
            } else {
                ((key[1] as usize & 15) << 8) | key[2] as usize
            };
            let (hash, next) = if d + 1 < h {
                let child = read(&mut b, 48)?;
                (
                    Sha256::new()
                        .chain_update([2u8])
                        .chain_update(child)
                        .finalize(),
                    child,
                )
            } else {
                (
                    Sha256::new()
                        .chain_update([1u8, 16])
                        .chain_update(l)
                        .chain_update(target)
                        .finalize(),
                    target,
                )
            };
            let p = read(&mut b, 48)?.try_into().ok()?;
            checks.push(Opening {
                c,
                p,
                i,
                y: Fr::from_be_bytes_mod_order(&hash),
            });
            if next.len() >= 48 {
                c.copy_from_slice(&next[next.len() - 48..])
            }
        }
    }
    if !b.is_empty() {
        return None;
    }
    Some(Decoded {
        checks,
        target: answer,
    })
}
fn single(o: &Opening, k: &Key) -> bool {
    let Ok(c) = G1Affine::deserialize_compressed(o.c.as_slice()) else {
        return false;
    };
    let Ok(p) = G1Affine::deserialize_compressed(o.p.as_slice()) else {
        return false;
    };
    let u = (c - G1Affine::generator() * o.y).into_affine();
    let v = (k.a - k.g * k.z[o.i]).into_affine();
    Bls12_381::multi_pairing([u, p], [-k.g, v]).is_zero()
}
thread_local! {static JOB:std::cell::RefCell<Option<Decoded>>=const{std::cell::RefCell::new(None)};}
#[no_mangle]
pub extern "C" fn parse(q_len: usize, n: usize) -> bool {
    JOB.with(|s| s.take());
    if q_len > 128 || n > 1024 {
        return false;
    }
    let buf =
        unsafe { std::slice::from_raw_parts(std::ptr::addr_of!(INPUT).cast::<u8>(), 128 + n) };
    let result = decode(&buf[..q_len], &buf[128..]);
    let ok = result.is_some();
    JOB.with(|s| s.replace(result));
    ok
}
#[no_mangle]
pub extern "C" fn finish() -> bool {
    let Some(job) = JOB.with(|s| s.take()) else {
        return false;
    };
    let key = VK.get().unwrap();
    if !job.checks.iter().all(|o| single(o, key)) {
        return false;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(
            job.target.as_ptr(),
            std::ptr::addr_of_mut!(INPUT).cast::<u8>().add(1200),
            57,
        );
    }
    true
}

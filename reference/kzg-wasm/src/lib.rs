//! Test-only ABI for a single-threaded instance with one request at a time.
#![cfg(target_arch = "wasm32")]

use ark_bls12_381::{Bls12_381, Fr, G1Affine, G2Affine};
use ark_ec::{pairing::Pairing, AffineRepr, CurveGroup};
use ark_ff::{BigInteger, Field, PrimeField, Zero};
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
fn single(b: &[u8], k: &Key) -> bool {
    let i = u32::from_be_bytes(b[132..136].try_into().unwrap()) as usize;
    if i >= 4096 || b[128..132] != b[132..136] {
        return false;
    }
    let y = Fr::from_be_bytes_mod_order(&Sha256::digest(&b[136..168]));
    if y.into_bigint().to_bytes_be() != b[96..128] {
        return false;
    }
    let Ok(c) = G1Affine::deserialize_compressed(&b[..48]) else {
        return false;
    };
    let Ok(p) = G1Affine::deserialize_compressed(&b[48..96]) else {
        return false;
    };
    let u = (c - G1Affine::generator() * y).into_affine();
    let v = (k.a - k.g * k.z[i]).into_affine();
    Bls12_381::multi_pairing([u, p], [-k.g, v]).is_zero()
}
#[no_mangle]
pub extern "C" fn verify(len: usize) -> bool {
    if len == 0 || len > 128 * 168 || len % 168 != 0 {
        return false;
    }
    let b = unsafe { std::slice::from_raw_parts(std::ptr::addr_of!(INPUT).cast::<u8>(), len) };
    let k = VK.get().unwrap();
    b.chunks_exact(168).all(|x| single(x, k))
}

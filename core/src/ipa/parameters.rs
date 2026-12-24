use ark_ec::twisted_edwards::TECurveConfig;
use ark_ed_on_bls12_381_bandersnatch::{EdwardsAffine as Point, EdwardsConfig as Config, Fq};
use ark_ff::{Field, PrimeField};
use sha2::{Digest, Sha256};
pub(super) fn from_x(x: Fq) -> Option<Point> {
    let num = Fq::ONE - Config::COEFF_A * x.square();
    if !num.legendre().is_qr() {
        return None;
    }
    let y = (num * (Fq::ONE - Config::COEFF_D * x.square()).inverse()?).sqrt()?;
    Some(Point::new_unchecked(x, y.max(-y)))
}
#[allow(dead_code)] // The native runtime reads these from the build output.
pub(super) fn generate() -> Vec<Point> {
    (0..u64::MAX)
        .filter_map(|i| {
            let h = Sha256::new()
                .chain_update(b"eth_verkle_oct_2021")
                .chain_update(i.to_be_bytes())
                .finalize();
            from_x(Fq::from_be_bytes_mod_order(&h))
        })
        .take(256)
        .collect()
}

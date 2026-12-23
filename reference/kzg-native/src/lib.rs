//! Experimental single-index openings for the fixed MALT KZG4096 setup.
//! Callers supply valid inputs and the same settings to both methods.

use kzg::msm::tiling_parallel_pippenger::tiling_parallel_pippenger;
use kzg::{Fr, G1Affine, G1LinComb, G1Mul, G1};
use rust_kzg_blst::types::{
    fp::FsFp,
    fr::FsFr,
    g1::{FsG1, FsG1Affine},
    kzg_settings::FsKZGSettings,
};
use sha2::{Digest, Sha256};
const WIDTH: usize = 4096;
pub struct Sparse {
    basis: Vec<FsG1Affine>,
    unit: Vec<FsG1Affine>,
}
impl Sparse {
    pub fn new(s: &FsKZGSettings) -> Self {
        let raw = include_bytes!("../../../tests/setup/trusted_setup_openings.bin");
        assert_eq!(
            hex::encode(Sha256::digest(raw)),
            "cf2ea2b1c529c63c637047e33d0a792260ecaf8c5ef321b58f53682c14fe6c38"
        );
        assert_eq!(raw.len(), WIDTH * 96);
        let unit = raw
            .chunks_exact(96)
            .map(|p| FsG1Affine::from_bytes_uncompressed(p.try_into().unwrap()).unwrap())
            .collect();
        let basis = if cfg!(feature = "bgmw") {
            Vec::new()
        } else {
            s.g1_values_lagrange_brp
                .iter()
                .map(FsG1Affine::into_affine)
                .collect()
        };
        Self { basis, unit }
    }

    // Same sparse opening as MALT. Exclude the requested index from the
    // batch so every factor in the one shared inversion is nonzero.
    pub fn open(&self, s: &FsKZGSettings, v: &[FsFr], i: usize) -> (FsG1, FsFr) {
        assert_eq!(v.len(), WIDTH);
        let w = &s.fs.brp_roots_of_unity;
        let z = w[i];
        let y = v[i];
        let mut terms = Vec::with_capacity(128);
        let mut product = FsFr::one();
        for (j, p) in v.iter().enumerate() {
            if j != i && !p.is_zero() {
                let den = w[j].sub(&z);
                terms.push((j, den, product));
                product = product.mul(&den);
            }
        }
        let mut inv = product.eucl_inverse();
        let mut diagonal = FsFr::zero();
        for (j, den, a) in terms.iter_mut().rev() {
            *a = v[*j].mul(&a.mul(&inv));
            inv = inv.mul(den);
            diagonal = diagonal.sub(&a.mul(&w[*j]));
        }
        diagonal = diagonal.mul(&z.eucl_inverse());
        let p = if cfg!(feature = "bgmw") {
            // The BGMW table is indexed by the original Lagrange basis.
            // Never pass a compacted index list to this fixed-base MSM.
            let mut scalars = vec![FsFr::zero(); WIDTH];
            for (j, _, a) in terms {
                scalars[j] = a
            }
            scalars[i] = diagonal;
            let base = FsG1::g1_lincomb(
                &s.g1_values_lagrange_brp,
                &scalars,
                WIDTH,
                Some(s.precomputation.as_deref().unwrap()),
            );
            base.add_or_dbl(&self.unit[i].to_proj().mul(&y))
        } else {
            let mut points = Vec::with_capacity(terms.len() + 2);
            let mut scalars = Vec::with_capacity(terms.len() + 2);
            for (j, _, a) in terms {
                points.push(self.basis[j]);
                scalars.push(a.to_scalar())
            }
            points.extend([self.basis[i], self.unit[i]]);
            scalars.extend([diagonal.to_scalar(), y.to_scalar()]);
            tiling_parallel_pippenger::<FsG1, FsFp, FsG1Affine>(&points, &scalars)
        };
        (p, y)
    }
}

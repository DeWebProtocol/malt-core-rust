//! Generate immutable public multiples in OUT_DIR. Store the pinned
//! libraries' Montgomery limbs explicitly, never a native struct layout.
#![forbid(unsafe_code)]
#[cfg(feature = "prover-precompute")]
#[path = "src/ipa/parameters.rs"]
mod parameters;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/ipa/parameters.rs");
    println!("cargo:rerun-if-changed=parameters/trusted_setup_writer.bin");
    #[cfg(feature = "prover-precompute")]
    if std::env::var("CARGO_CFG_TARGET_FAMILY").unwrap() != "wasm" {
        generate::ipa();
        #[cfg(feature = "native-kzg")]
        generate::kzg();
    }
}

#[cfg(feature = "prover-precompute")]
mod generate {
    use ark_ec::CurveGroup;
    use ark_ed_on_bls12_381_bandersnatch::EdwardsProjective;
    use ark_ff::AdditiveGroup;
    use std::{
        fs::File,
        io::{BufWriter, Write},
        path::PathBuf,
    };

    fn output(name: &str) -> BufWriter<File> {
        let dir = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
        BufWriter::new(File::create(dir.join(name)).unwrap())
    }
    pub(super) fn ipa() {
        let mut out = output("ipa.bin");
        for base in super::parameters::generate() {
            let mut shifted = EdwardsProjective::from(base);
            let mut rows = Vec::with_capacity(512);
            // Signed radix 16, nonzero magnitudes 1..=8.
            for _ in 0..64 {
                let mut p = shifted;
                for _ in 1..8 {
                    rows.push(p);
                    p += shifted;
                }
                rows.push(p);
                shifted = p.double();
            }
            for p in EdwardsProjective::normalize_batch(&rows) {
                for limb in p.x.0.as_ref().iter().chain(p.y.0.as_ref()) {
                    out.write_all(&limb.to_le_bytes()).unwrap();
                }
            }
        }
        out.flush().unwrap();
    }

    #[cfg(feature = "native-kzg")]
    pub(super) fn kzg() {
        use ::kzg::{G1Affine, G1};
        use rust_kzg_blst::types::g1::FsG1Affine;
        let mut out = output("kzg.bin");
        for bytes in include_bytes!("parameters/trusted_setup_writer.bin").chunks_exact(96) {
            let mut p = FsG1Affine::from_bytes_uncompressed(bytes.try_into().unwrap())
                .unwrap()
                .to_proj();
            let mut row = [p; 28];
            for element in &mut row {
                for _ in 0..9 {
                    p.dbl_assign();
                }
                *element = p;
            }
            let mut points = [FsG1Affine::default(); 28];
            FsG1Affine::into_affines_loc(&mut points, &row);
            for p in points {
                for limb in p.0.x.l.into_iter().chain(p.0.y.l) {
                    out.write_all(&limb.to_le_bytes()).unwrap();
                }
            }
        }
        out.flush().unwrap();
    }
}

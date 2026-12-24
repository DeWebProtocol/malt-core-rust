//! Assemble the same hash-pinned device arithmetic as the Go CUDA module.
use cudarc::nvrtc::{compile_ptx_with_opts, CompileOptions, Ptx};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, path::Path};

fn remove(text: &mut String, marker: &str) -> Result<(), String> {
    let start = text.find(marker).ok_or("missing host helper")?;
    let brace = start + text[start..].find('{').ok_or("missing function body")?;
    let mut depth = 0;
    for (i, b) in text.bytes().enumerate().skip(brace) {
        match b {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    text.replace_range(start..=i, "");
                    return Ok(());
                }
            }
            _ => (),
        }
    }
    Err("unterminated host helper".into())
}

fn source(include: &Path) -> Result<String, String> {
    let hashes: BTreeMap<String, String> =
        serde_json::from_str(include_str!("../worker/headers.json")).map_err(|e| e.to_string())?;
    let mut out = String::from(include_str!("../worker/preamble.cuh"));
    for name in [
        "fields/storage.cuh",
        "fields/ptx.cuh",
        "fields/host_math.cuh",
        "fields/params_gen.cuh",
        "fields/field.cuh",
        "fields/snark_fields/bls12_381_base.cuh",
        "fields/snark_fields/bls12_381_scalar.cuh",
        "curves/affine.cuh",
        "curves/projective.cuh",
    ] {
        let raw =
            std::fs::read_to_string(include.join(name)).map_err(|e| format!("{name}: {e}"))?;
        if hex::encode(Sha256::digest(raw.as_bytes())) != hashes[name] {
            return Err(format!("ICICLE header mismatch: {name}"));
        }
        let mut text = raw
            .lines()
            .filter(|line| {
                let directive = line.trim().strip_prefix('#').unwrap_or("").trim();
                !directive.starts_with("include") && directive != "pragma once"
            })
            .collect::<Vec<_>>()
            .join("\n");
        match name {
            "fields/host_math.cuh" => text = text.replace("__host__", "__device__"),
            "fields/field.cuh" => {
                for marker in [
                    "  static HOST_INLINE Field rand_host()",
                    "  static void rand_host_many",
                    "  friend std::ostream& operator<<",
                ] {
                    remove(&mut text, marker)?
                }
                let a = text
                    .find("template <class CONFIG>\nstruct std::hash")
                    .ok_or("missing host hash")?;
                let b = text
                    .find("template <class CONFIG>\nstruct SharedMemory")
                    .ok_or("missing shared memory")?;
                text.replace_range(a..b, "");
            }
            "curves/affine.cuh" => remove(&mut text, "  friend HOST_INLINE std::ostream&")?,
            "curves/projective.cuh" => {
                for marker in [
                    "  friend HOST_INLINE std::ostream&",
                    "  static HOST_INLINE Projective rand_host()",
                    "  static void rand_host_many(",
                    "  static void rand_host_many_affine(",
                ] {
                    remove(&mut text, marker)?
                }
            }
            _ => (),
        }
        out.push_str(&text);
        out.push('\n');
    }
    out.push_str(include_str!("../worker/types.cuh"));
    out.push_str(include_str!("../worker/kzg.cu"));
    Ok(out)
}

pub(super) fn compile(include: &Path, cap: (i32, i32)) -> Result<Ptx, String> {
    let src = source(include)?;
    // Load only the operator-installed NVRTC library through cudarc.
    if !unsafe { cudarc::nvrtc::sys::is_culib_present() } {
        return Err("NVRTC unavailable".into());
    }
    let options = vec![
        "--std=c++17".into(),
        "--device-as-default-execution-space".into(),
        format!("--gpu-architecture=compute_{}{}", cap.0, cap.1),
    ];
    compile_ptx_with_opts(
        src,
        CompileOptions {
            options,
            ..Default::default()
        },
    )
    .map_err(|e| format!("{e:?}"))
}

#[test]
#[ignore = "requires pinned ICICLE headers and CUDA NVRTC, no GPU"]
fn compile_kernel() {
    let path = std::env::var("MALT_CUDA_ICICLE_INCLUDE").unwrap();
    let ptx = compile(Path::new(&path), (8, 6)).unwrap().to_src();
    for name in [
        "precompute",
        "quotient",
        "quotient_diagonal",
        "buckets",
        "reduce",
        "normalize",
    ] {
        assert!(ptx.contains(&format!(".entry kzg_{name}(")));
    }
}

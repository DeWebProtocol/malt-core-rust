//! Portable MALT authentication. Roots and queries are supplied independently by the verifier.
#![forbid(unsafe_code)]
pub type Result<T> = std::result::Result<T, &'static str>;
pub const MAX_BYTES: usize = 96 << 20;

fn require(ok: bool, why: &'static str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(why)
    }
}

mod execution;
pub use execution::{Execution, IpaProfile, KzgProfile};
mod identity;
pub use identity::*;
pub mod commitment;
pub mod encoded;
pub mod host;
pub mod hybrid;
mod ipa;
pub mod json;
mod kzg;
/// Optional WASM acceleration data, pinned to this module's build.
#[cfg(all(target_family = "wasm", kzg_table))]
pub mod wasm_kzg {
    pub use crate::kzg::{install, installed, TABLE_BYTES, TABLE_SHA256};
}
pub mod object;
mod parallel;
pub mod query;
pub mod tree;
pub mod wire;
pub mod writer;

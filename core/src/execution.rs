//! Resource choices local to one caller. These never enter a descriptor,
//! root, candidate, or proof. Verification needs no execution settings.
use crate::{ipa, require, Result};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IpaProfile {
    /// Ordinary variable-base MSM, without a fixed-base table.
    Direct,
    /// Uniform signed four-bit windows, with an 8 MiB affine table.
    Compact,
    /// Native only. Signed 16-bit windows at slots 0..5, eight bits elsewhere.
    Fast,
    /// Optional lazy acceleration for vectors of at most eight populated cells.
    #[cfg(feature = "ipa-precompute")]
    Sparse,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KzgProfile {
    Direct,
    /// Requires the native kzg-precompute feature.
    Precomputed,
}

/// An immutable execution configuration. Clones share runtime tables.
/// Create once and reuse, particularly for IPA Fast.
#[derive(Clone)]
pub struct Execution {
    ipa: IpaProfile,
    kzg: KzgProfile,
    pub(crate) table: Option<ipa::Table>,
}
impl std::fmt::Debug for Execution {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Execution")
            .field("ipa", &self.ipa)
            .field("kzg", &self.kzg)
            .finish()
    }
}

impl Execution {
    /// Construct public tables before returning. Unsupported profiles fail
    /// explicitly. No global setting or worker-local state is changed.
    pub fn new(ipa: IpaProfile, kzg: KzgProfile) -> Result<Self> {
        require(
            kzg == KzgProfile::Direct
                || cfg!(all(feature = "kzg-precompute", not(target_family = "wasm"))),
            "KZG precomputation unavailable",
        )?;
        let table = match ipa {
            IpaProfile::Direct => None,
            IpaProfile::Compact => Some(ipa::Table::compact()?),
            IpaProfile::Fast => {
                require(
                    !cfg!(target_family = "wasm"),
                    "IPA Fast requires a native target",
                )?;
                Some(ipa::Table::fast()?)
            }
            #[cfg(feature = "ipa-precompute")]
            IpaProfile::Sparse => None,
        };
        Ok(Self { ipa, kzg, table })
    }
    pub fn ipa_profile(&self) -> IpaProfile {
        self.ipa
    }
    pub fn kzg_profile(&self) -> KzgProfile {
        self.kzg
    }
}
impl Default for Execution {
    fn default() -> Self {
        let ipa = if cfg!(all(feature = "ipa-compact", not(target_family = "wasm"))) {
            IpaProfile::Compact
        } else {
            #[cfg(feature = "ipa-precompute")]
            {
                IpaProfile::Sparse
            }
            #[cfg(not(feature = "ipa-precompute"))]
            {
                IpaProfile::Direct
            }
        };
        let kzg = if cfg!(all(feature = "kzg-precompute", not(target_family = "wasm"))) {
            KzgProfile::Precomputed
        } else {
            KzgProfile::Direct
        };
        Self::new(ipa, kzg).expect("compiled default profiles")
    }
}

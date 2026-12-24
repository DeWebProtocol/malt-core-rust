// Shared by the build host and WASM reader. Include room for the
// signed carry beyond the most significant bit of a 255-bit scalar.
pub(super) const BITS: usize = 12;
pub(super) const EXTRA: usize = 255 / BITS;

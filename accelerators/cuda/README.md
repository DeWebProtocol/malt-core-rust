# Optional KZG4096 CUDA backend

This crate implements `malt_core::commitment::OpeningComputer` on a CUDA
driver stream. The main Rust library and the WASM build have no CUDA dependency.
Initialization checks the ICICLE headers and the built-in KZG writer table,
compiles six kernels using NVRTC, and keeps the precomputed device table on
one stream. Each computer serializes calls. It has no automatic fallback,
multi-stream scheduler or service queue. Device workspace for a request is
allocated on demand. Use `Prepared::prove_with` for local proof verification.

The kernel and header manifest in `worker/` come from the Go Core CUDA
module at `58e537695e8c009793f77a2d66f6c15156f6b7d6`. The preamble and
type declarations are from its source assembler. The external arithmetic
is [ICICLE v2.8.0](https://github.com/ingonyama-zk/icicle/tree/aacec3f72f14f53dd96d835698d2c87cde3a68b8).
See [the license notice](THIRD_PARTY_NOTICES.md).

## Validation

Run from the Rust workspace root. The CPU test checks domain tables and
point encoding. The second command needs NVRTC 12.8 and its builtins on
the library search path. It compiles for compute_86 without using a GPU.
The final command requires a supported NVIDIA driver and a CUDA device.
Use a trusted installation for all dynamically loaded libraries.

```sh
cargo test --locked --release -p malt-cuda
export MALT_CUDA_ICICLE_INCLUDE=/absolute/path/to/icicle/icicle/include
cargo test --locked --release -p malt-cuda compile_kernel -- --ignored
cargo test --locked --release -p malt-cuda device_smoke -- --ignored
```

Device qualification remains pending. The device test compares CPU and
GPU openings byte for byte for empty, sparse and dense input, with independent
local verification. A successful PTX build alone cannot establish that result.

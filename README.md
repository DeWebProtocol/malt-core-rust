# MALT Core Rust

This workspace preserves the KZG4096 and Map proof experiments used to start
the Rust port. These are test-only references. Keep production verification
and publication on the existing Core implementation until the full protocol
has conformance coverage.

| Directory | What it exercises |
| --- | --- |
| [kzg-native](reference/kzg-native) | Sparse single-index openings with rust-kzg and blst. The integration test also commits and verifies. |
| [kzg-wasm](reference/kzg-wasm) | Independent KZG opening checks with arkworks, up to 128 records per call. |
| [prooflist-wasm](reference/prooflist-wasm) | Parsing and verifying successful Map paths, including an intermediate collision. |
| [tests](tests) | Public setup parameters, synthetic Go vectors and a Node.js WASM test. |

## Reproduce the checks

Use Rust 1.92.0, Git, a native C toolchain and Node.js 24. Run from the
repository root with the default Cargo output directory. The initial fetch
needs access to GitHub and crates.io. No Go checkout or npm install is needed.

```sh
rustup target add wasm32-unknown-unknown
export CARGO_BUILD_JOBS=4 RAYON_NUM_THREADS=4
cargo test --locked --release
cargo test --locked --release --features bgmw
cargo build --locked --release --target wasm32-unknown-unknown \
  -p malt-reference-kzg-wasm -p malt-reference-prooflist-wasm
node --test tests/wasm.mjs
```

The default workspace member is the native crate. Each native run compares
36 cases with Go output and the upstream prover. The Node tests load the two
freshly built modules and check 128 openings and 48 paths, both whole and
layer by layer. See [migration notes](docs/migration.md) for scope, provenance
and the missing protocol cases.

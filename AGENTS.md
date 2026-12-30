# MALT Core Rust

## Ownership and compatibility

- Work from this Cargo workspace. Check the branch, working tree and remote
  before editing. Use the local workspace guide when present. This repository
  uses Git SHA-256. Preserve full object IDs and check the object format
  before comparing revisions across repositories.
- `core/` implements authenticated Maps, Lists, object graphs, queries,
  writers and verification. `DeWebProtocol/malt-core` owns the protocol.
  Use the exact Go revision in `docs/migration.md` for interoperability.
  A newer Go branch tip does not automatically change this target.
- Treat `core/schemas/`, `core/parameters/` and `tests/vectors/` as versioned
  inputs. Reproduce a mismatch before changing fixtures. For an intentional
  target update, record the source revision, regeneration steps and provenance
  together. Preserve positive responses, exact encodings and rejection cases.
- `bindings/` owns the native and WASM host ABI. Check `bindings/include/malt.h`
  and `bindings/README.md` for operation numbers, buffer lifetimes and handle
  ownership. Check both call status and the verification verdict.
- Keep optional CUDA work in `accelerators/cuda/` and reference experiments
  in `reference/`. Distinguish CPU fallback coverage from tests run on a GPU.
- Browser Workers, npm packaging and distributed WASM assets belong to
  `DeWebProtocol/malt-ts`. The hosted Gateway and browser SDK lock their
  Rust Core inputs separately. Keep their lock changes in those repositories.

## Verification

Use the toolchain and environment in `.github/workflows/core.yml`. Bound
Cargo jobs, Rayon threads and test threads to the available CPU budget.
Run the following from the repository root for Rust changes.

```sh
cargo fmt -p malt-core -p malt-host -p malt-cuda --check
cargo clippy --locked -p malt-core -p malt-host -p malt-cuda --all-targets --all-features -- -D warnings
cargo test --locked --release
```

- The default workspace tests omit some members. For accelerator changes run
  `cargo test --locked --release -p malt-cuda`. For profile changes include
  the workflow's feature combinations and conformance tests.
- For WASM changes install `wasm32-unknown-unknown` and use Node 24. Follow
  the workflow's build and test order for `tests/core-wasm.mjs` and the
  precomputed variant. Pair a generated table with the build that emitted it.
- On Linux run `bindings/tests/run.sh` for native and WASM ABI changes, then
  `GOWORK=off go run -p=6 ./bindings/tests/consumer.go`. Use the exact
  `MALT_TS_REV` in CI for the Chrome writer check. Report any untested targets.

## Delivery

Check documentation paths and commands for guide-only edits. Run
`git diff --check` and review the staged diff. Keep changes on a focused
branch and submit a PR to `main`. Keep releases and consumer upgrades separate.

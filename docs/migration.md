# Migration notes

## Rust SDK interoperability target

The library targets Go Core commit
`58e537695e8c009793f77a2d66f6c15156f6b7d6`. The Go checkout owns the
protocol. The ten files in `core/schemas`, the authentication corpus in
`tests/vectors` and the KZG writer key in `core/parameters` come from
that exact revision. The SHA-256 checks for all three KZG tables are in
`core/src/kzg.rs`. The IPA implementation reproduces the fixed Banderwagon
parameter generation, encoding, transcript and ordered multiproof of the
Go Core go-ipa fork using arkworks. Its generated SRS and Q are checked
against the profile fingerprint. See `core/LICENSE` and `core/LICENSE-goipa`.

The conformance tests reconstruct the original states for both profiles,
compare complete typed responses for every positive case and reject the
negative cases. They compare compact ProofList bytes against Go, exercise
stream verification and check the 48 original browser paths. Additional Go
fixtures cover repeated batch indices, normalized candidate batch digests,
paged openings, whole pages, whole Lists and anchored pages. Native tests
also cover sparse 64-bit geometry, object history, immutable edits, exact
candidate import, receipt validation and scoped ArcSet carriers.

To regenerate the extra interop file from sibling checkouts, run these
commands in Go Core at the pinned revision with its declared dependencies.
The generator is test tooling only.

```sh
test "$(git rev-parse HEAD)" = 58e537695e8c009793f77a2d66f6c15156f6b7d6
GOWORK=off go run ../malt-core-rust/tests/generate.go > /tmp/malt-interop.json
cmp /tmp/malt-interop.json ../malt-core-rust/tests/vectors/interop.json
cmp conformance/authentication-v1.json ../malt-core-rust/tests/vectors/authentication-v1.json
diff -r protocol/schemas ../malt-core-rust/core/schemas
```

## Native CPU execution

The native KZG backend uses the pinned rust-kzg BLST types for setup points,
group operations and pairings. It checks the subgroup and compressed encoding
of each untrusted G1 point. BLST receives little-endian scalars for its
multi-scalar multiplication. The SDK enables BLST's `no-threads` feature
so Rayon owns the CPU budget. Cargo feature unification can also disable
BLST's internal pool for other users of that version in the same build.
Disable `native-kzg` with `--no-default-features -p malt-core` to run the
arkworks KZG backend on a native target. Native IPA still uses Rayon.

The default `ipa-compact` and `kzg-precompute` features independently
embed read-only public tables on native targets. The latter enables
`native-kzg`. Cargo generates them under `OUT_DIR` from the same
pinned parameters and libraries used at runtime. Entries contain explicit
little-endian Montgomery limbs, independent of native struct padding.
The tables increase build time and binary size. They contain no caller
data and are shared across trees.

* The native default is `KzgProfile::Precomputed` when `kzg-precompute` is
  enabled. Constructing the default execution does not build or copy the
  table. Account for the binary size, resident pages, and worker scratch
  separately. The first commit also validates and loads the original setup
  for both KZG modes.
* On native targets with `KzgProfile::Precomputed`, commitments and openings with at least 24 terms use
  shifted bases. The original Lagrange basis supplies the first digit.
  The table supplies 28 further multiples per slot (10.5 MiB). Smaller
  vectors follow the Direct path. The unit opening file is checked
  once and each selected point is decoded on demand. Concurrent openings
  share the caller's Rayon pool. Each worker may retain a contiguous
  scratch buffer of public points for up to 1,024 rows (about 2.72 MiB).
  Larger buffers and scalar bytes are temporary. Native BLST verification
  lazily stores up to 4,096 public slot factors from the checked verifier key.
* WASM defaults to `KzgProfile::Direct`. Enabling `wasm-kzg-precompute` on
  `malt-core` or `malt-host` builds a single-threaded arkworks table and
  enables deferred table installation. The original basis supplies
  the low digit. Each of 4,096 slots has 21 additional points of 96 bytes
  at 12-bit intervals, stored in a separate 7.875 MiB file. The WASM
  instance validates its length and pinned SHA-256 before publishing
  the immutable table. Precomputed executions (including retained ones)
  use Direct until installation. Explicit Direct stays Direct. Fewer than 24
  terms use Direct. For 24 through 127 terms the implementation splits each
  12-bit window into two 6-bit groups to reduce the number of buckets.
  This option leaves native builds, verification and proof formats unchanged.
* Native KZG Direct uses the existing BLST kernels without shifted bases. Parallel
  calls split scalar bytes into ordered columns and combine partial results
  in positional order. Concurrent openings share the Rayon worker budget.
  The one-worker path keeps a single full-width call.
* Embedded IPA Compact uses 256 × 64 × 8 public multiples (8 MiB) for commitments, the
  first pair of proof sums and the first two basis folds. The original
  bases occupy a separate contiguous 16 KiB block and are checked against
  the parameter digest.
  Sparse sums use signed four-bit digits. Dense sums reuse alternate
  windows for signed byte digits with 128 temporary buckets per worker.
  Later rounds and verification use ordinary variable-base operations.
  Explicit Compact without the embedded table constructs four-bit rows
  in memory. Direct skips the fixed-base paths.
* IPA Fast matches the Go window selection. Slots 0 through 4 use
  16-bit windows and slots 5 through 255 use eight-bit windows. Rust
  stores 3,649,536 affine points at 64 bytes each (222.75 MiB), plus
  allocation and initialization overhead. The constructor uses the
  caller's Rayon pool and normalizes points in chunks. Cloned executions,
  retained writers and prepared openings share these rows. The last owner
  releases the allocation. WASM Workers can opt into Fast when device memory permits.
* Rust callers select profiles with `Execution::new`. Methods for tree
  construction, stored edits, retained writers, primitive commitments,
  queries, ranges and hybrid proofs all accept the selection through the
  execution object. Use `Candidate::import_with` or `Execution::recover`
  to choose a new local policy when restoring state. The generic host continues
  to use build defaults. WASM also exposes `malt_new_ipa` for explicit profile selection.
* Use `cargo test --release --locked -p malt-core --no-default-features
  --features native-kzg` to test BLST without the prover tables.
  WebAssembly always skips the native prover tables.

Full builds split work at the root and stage up to 32 child branches at
a time. The caller
receives writes in depth-first slot order, including repeated pages.
Proof generation reads the requested path on the caller thread before
opening its vectors. Verification checks the route and then authenticates
the requested openings, including List bounds. Parallel scheduling leaves
the IPA transcript and the serialized opening order unchanged.

The Rust `query::prove_many` helper shares prepared vectors and openings
only within one call, including the List metadata proof. Batch and range
generation plan up to 32 labels at a time on the caller thread. Independent
openings run on the worker pool and results retain input order. It accepts one
root and one lookup snapshot. Each result is an ordinary `Binding` with
its own evidence. Repeated results are charged individually against the
expanded proof budget. The helper introduces no wire format or host
operation. The caller must still verify every binding against the
requested root and label. Use `query::verify_many` to verify all results
in label order. Batch and range checks reuse exact verified openings with
a bounded cache of up to 256 entries per call or range verifier. Cells
larger than 1 KiB bypass the cache. Proof budgets include cache hits.
The cache does not carry over to an unrelated request.

## Consumer boundaries

* The [native and WebAssembly host](../bindings/README.md) has one byte
  interface. The default implementation runs on CPU. The optional
  `ipa-precompute` feature also exposes `IpaProfile::Sparse`. This mode
  lazily caches per-slot tables for commitments of up to eight populated
  cells. It becomes the default only when enabled without an embedded IPA
  table. Explicit Direct always bypasses sparse tables.
  These choices leave profile identifiers unchanged.
* The [CUDA crate](../accelerators/cuda/README.md) implements the optional
  KZG opening interface. Its single stream does not replicate the Go
  microbatch scheduler. Device correctness and throughput need hardware tests.
* For an existing Root backed by on-demand storage, use `tree::apply`
  with the same `writer::Delta` used for a retained writer. The List helpers
  accept typed targets, truncation counts and payloads. Every fetched vector
  is checked against its reference. Only reachable edits are emitted, children
  first, after the input checks pass. The caller owns atomic persistence and
  decides whether to accept the resulting candidate Root. These operations
  use the Rust SDK's storage traits directly. The byte host keeps its
  retained-writer interface.
* Writers retain persistent ordered bindings and a reference-counted index
  of immutable vectors. Updates copy affected 32-slot blocks along
  changed paths and share the others. Lookup materializes a flat view
  on demand, which can remain resident alongside a retained vector.
  Both commitment backends apply scalar differences to an existing
  validated commitment for up to eight changed slots. They also do so for
  nine to 32 changes when at least four times as many slots remain
  populated. Other edits use a full commitment. Storage edits still recompute
  and check every loaded source commitment before deriving a candidate.
  Truncation visits removed bindings. Height changes move List metadata
  between root levels. Complete state replacement still compares all
  bindings. The first state projection materializes the entries. Host
  export writes sorted vectors one at a time into the JSON buffer. Native
  callers can stream the same data to a sink with `Writer::write_candidate`. Import
  compares candidate cells directly with indexed blocks. Typed
  `Writer::export` still constructs a complete candidate.
* Writer JSON has no fixed input or output byte quota. The host scans cell
  arrays sequentially and stores only non-null slots and their positions.
  Receipt digests reproduce the full normalized sequence, including explicit
  empty byte strings. The input bytes, decoded state and occupied cells
  remain in memory. The application controls concurrency, request
  sizes and retained handles. `Session::default` has no application quota.
  `Session::new` allows explicit retention limits, charging shared
  subtrees by logical occurrence. Wire schema constraints still apply.
* Scoped Workers check the selected backend for computation, including
  full batch validation. Receipt checks bind a batch digest independently
  of the active Worker. Descriptors must identify a supported profile.
* Object references use graph-local IDs and explicit tagged fields. Use one
  graph per snapshot history. The object layer reserves the payload label.
  Primitive Map labels remain opaque. Storage implementations should use
  separate execution scopes and keep untrusted data behind Lookup.
* Use `json::decode` or the host methods at untrusted JSON boundaries. The
  preflight pass limits arrays before typed allocation. ProofList and
  hybrid readers require exact EOF and enforce both wire and expanded limits.
* The conformance example and the Node Worker adapter are test fixtures.
  Package releases, independent cryptographic review, performance
  qualification, production Worker integration and Gateway/runtime
  cutovers remain separate. Passing this corpus establishes compatibility
  for the tested inputs.

## Native reference

[Sparse::open](../reference/kzg-native/src/lib.rs) uses the KZG4096
bit-reversed Lagrange order. It skips zero entries and the queried index,
uses a batch inversion for the remaining coefficients and accounts for
the queried position with a diagonal correction and a unit opening.

The default path compacts nonzero terms and uses parallel Pippenger with
cached affine bases. The optional `bgmw` feature keeps the original 4096
indices for the fixed-base table and adds the unit opening separately.
The native code assumes valid settings, width and index. It uses assertions
and can panic on misuse. It exposes a single opening at a time.

The [native test](../reference/kzg-native/tests/interop.rs) calls upstream
commit and verify, checks the proof and claim against the upstream prover,
and rejects a changed claim. It compares each result to one frozen Go record.
The nine occupancies are 0, 1, 2, 7, 31, 41, 1024, 2048 and 4096. Queries
are at positions 0, 3, 37 and 4095. The test contains the input construction.
Each text row stores occupancy, position and hex encoding of a 48-byte
commitment followed by the 84-byte Go proof record.

## Browser reference

Each arkworks module uses one input buffer per single-threaded WASM instance.
Call `init()` before writing to it. Only one job may be active per instance.
The opening verifier checks each record independently. A buffer of records
does not represent a cryptographically aggregated proof.

The Map experiment separates `parse` from `finish` for measurement. It
buffers the entire response. Parse success alone authenticates nothing.
Consume the returned CID only after successful verification. The fixtures
use 16-byte labels, a fixed root profile and raw terminal CIDs. The
[test driver](../tests/wasm.mjs) shows the exact buffer offsets and how
to bind each layer to its parent. It tests the layers sequentially.
The browser Worker pool and release assets live in malt-ts.

## Fixture provenance

* Native vectors and the 4096-point unit opening table come from Go Core
  `5fba012bd30b549e16b11846a94b7a8874039539`. The table is
  `auth/commitment/kzg/trusted_setup_openings.bin`.
* The unmodified [trusted setup](https://github.com/grandinetech/rust-kzg/blob/e0260b236eb451311adc4fb55b4b3c9779900cf3/kzg-bench/src/trusted_setup.txt)
  comes from the same rust-kzg revision as the Cargo dependency. Its
  [upstream license](../tests/setup/LICENSE-rust-kzg) is included. The native
  checks verify both setup digests.
* Browser fixtures and `auth/commitment/kzg/trusted_setup_verifier.bin`
  come from Go Core `58e537695e8c009793f77a2d66f6c15156f6b7d6`.
  The verifier setup SHA-256 is
  `cb309e7babbbfc398ba780e993f9cdce0a3580ec14b76ce155876a3e249e5c66`.
  Each 168-byte record in `openings.bin` contains a commitment, a proof
  record, a big-endian four-byte query index and a 32-byte cell.
* In `map-paths.json`, Go encoded byte slices as base64. Each depth (3 or
  4) has 12 paths with one opening per layer and 12 with an additional
  opening in the second layer. Each Map has 1024 occupied root slots.
  The driver checks returned CIDs, changed labels and proofs, truncation,
  trailing bytes, spliced paths and stale pending requests.

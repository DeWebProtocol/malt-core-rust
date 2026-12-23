# Migration notes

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

## Before production use

Keep Go Core as the source of protocol semantics. Pin a common target
revision before claiming compatibility across backends. Extend the corpus
to general CID and label forms, absence, List and range proofs, malformed
input, streaming and writer operations. Retain an explicit batch proving
API when porting the native prover. Verify bounded decoding and error
handling before accepting untrusted inputs. Keep Gateway hosting, policy
and storage separate from the reusable Rust implementation.

# MALT Core Rust

The [malt-core crate](core) builds and verifies authenticated Maps, sparse
Lists and object graphs on native Rust and wasm32. The current interoperability
target is [Go Core at 58e5376](https://github.com/DeWebProtocol/malt-core/tree/58e537695e8c009793f77a2d66f6c15156f6b7d6).
The crate is unpublished. Keep production deployments on their existing pins
pending independent review and consumer testing.

## First query

Run `cargo run --locked --release -p malt-core --example basic` from this
workspace. The [example](core/examples/basic.rs) commits one document, proves
its binding and verifies the compact response against the original request.
For local development in another Rust crate, point the dependency at the
`core` directory of this checkout.

```toml
[dependencies]
malt-core = { path = "../malt-core-rust/core" }
```

| Task | Rust API |
| --- | --- |
| Select V=0 Root, derivation and VC profile | `Descriptor::{map,direct_map,list}`, `Profile::{Kzg4096,Ipa256}`, `Cid`, `NodeRef` |
| Commit and open vectors | `Profile::{commit,replace,prepare,prove,verify,batch_prove,batch_verify}` |
| Build, load and recover one tree | `tree::{State,Lookup,Updater,Nodes,snapshot}`, `encoded::Encoded` |
| Edit Maps and Lists directly from a Root and a node store | `tree::{apply,append,truncate,set_payload}` |
| Resolve paths, prove presence, absence and ranges | `query::{Request,prove,prove_many,verify_many,execute,execute_with_roots,verify,read_metadata,RangeVerifier}` |
| Transfer and verify evidence | `wire::{encode,decode,verify}`, `hybrid::{Policy,prove,verify}` |
| Retain branches, export and import candidates | `writer::{Writer,Session,Delta,Candidate,Batch,Receipt}` |
| Commit objects and collect changes in dependency order | `object::{Graph,GraphDelta}` |
| Integrate native and WASM hosts | `host::Computer`, `host::{prepare,update,execute,verify,validate_batch,validate_receipt}`, `json::SCHEMAS` |

The caller chooses a trusted Root and exact query independently. Treat
materialized vectors, prepared openings and decoded results as untrusted.
Call `query::verify` or `wire::verify` before using an answer. A verified
absence can stop an explicit path early. A missing physical node is an error.
Use `Writer::encode` to serialize directly from a retained writer, or
`Candidate::encode` for an existing candidate. The host emits one node at
a time into the result buffer. Writer JSON has no application byte quota.
Apply request limits at the service boundary before buffering input.
For native streaming, pass a buffered sink to `Writer::write_candidate`.
The caller controls the sink's byte limit and handles partial writes on error.
Sessions default to caller-managed retention. Release unused handles
promptly, or use `Session::new` to set application-specific quotas.
`Receipt::validate` binds the acknowledgement to the structural batch digest.
Call `Batch::validate` separately to check every materialization. Authorization, durable
transactions, publication and acceptance of a new Root stay with the host.

## Editing from storage

Pass a selected Root, a `writer::Delta`, a `tree::Lookup` and a separate
`tree::Updater` to `tree::apply`. For example, to replace one Map binding
with a checked previous target:

```rust
use malt_core::{tree, writer::{Change, Delta}, Cid, Result};

fn replace_report(root: &Cid, old: &Cid, new: &Cid,
                  source: &dyn tree::Lookup, out: &mut dyn tree::Updater) -> Result<Cid> {
    let delta = Delta {
        changes: vec![Change {
            label: b"report.txt".to_vec(),
            before: Some(old.to_string()),
            after: Some(new.to_string()),
        }],
        ..Delta::default()
    };
    tree::apply(root, &delta, source, out)
}
```

A lookup returns complete vectors on affected paths. Unchanged subtrees
remain referenced in the base store. Keep that store available alongside
the output. A List tail deletion or truncation can also read the rightmost
surviving path. See the [partial storage tests](core/tests/partial.rs).
Use `Writer::recover` when a complete retained writer is needed.
For a store that can fetch a complete node by prefix, implement
`encoded::ArcLookup::get_node_arcs` to return the width and populated
slots from one snapshot. The default calls `batch_get` for all slots.
Both paths check the exact node prefix, canonical slot numbers and values.
Writes produce only the width and nonempty slots.

CIDv1 text defaults to lowercase unpadded Base32. CIDv0 retains its
`Qm` representation. Input parsing accepts the multibase encodings
supported by the target Go Core revision. Canonical Root fields still
require their exact text representation.

## Reading several labels

For independent proofs against the same root, pass up to 65,536 labels
from a single storage snapshot to `query::prove_many`. The batch must be
nonempty. Results preserve order, duplicates and absences. A failed lookup
or an invalid label fails the whole call. The batch uses the same node
and expanded evidence budgets as a range query. For a contiguous List
interval, `Request::range` already shares work across the interval.

```rust
let labels = [b"report.txt".as_slice(), b"index.txt".as_slice()];
let bindings = query::prove_many(writer.root(), &labels, writer.nodes())?;
query::verify_many(writer.root(), &labels, &bindings)?;
```

Use your independently selected root and labels when verifying remote
answers. A batch can reuse an already verified opening only for the same
node, slot, cell and proof bytes. Every binding still undergoes its own
routing, shape, presence and target checks.

## Integration

The [native and WASM bindings](bindings/README.md) expose the same byte
operations to C, Go and JavaScript callers. Use an isolated context per
session. The [optional CUDA crate](accelerators/cuda/README.md) requires
separate hardware qualification. On WebAssembly, enable `ipa-precompute`
to try lazy fixed-base tables for sparse IPA commitments.

### CPU settings

Native builds use Rayon for independent subtrees, path openings and IPA
operations. Set `RAYON_NUM_THREADS` before the first call to limit the
global worker pool. Rust callers can also use `rayon::ThreadPool::install`.
Storage callbacks run on the calling thread in traversal order. WebAssembly
uses the single-threaded implementation.

The default `native-kzg` feature uses BLST on native targets. Use
`default-features = false` on the `malt-core` dependency for the arkworks
KZG implementation used on WebAssembly. Both paths use the same parameters
and proof encoding.

### Runtime execution profiles

Use `Execution` to select IPA and KZG independently. These are local
resource choices. The descriptor, root, and proof bytes remain identical.
The convenience APIs use `Execution::default()`. An explicit execution
can be shared between requests and between threads.

```rust
use malt_core::{tree::Nodes, Cid, Descriptor, Execution, IpaProfile,
                KzgProfile, Profile, Result, tree::State};

fn example() -> Result<()> {
    let exec = Execution::new(IpaProfile::Compact, KzgProfile::Direct)?;
    let mut state = State::new(Descriptor::list(Profile::Ipa256));
    let key = 0u64.to_be_bytes();
    state.insert(key, Cid::raw(b"entry"));
    let mut nodes = Nodes::default();
    let root = exec.build(&state, &mut nodes)?;
    exec.prove(&root, &key, &nodes)?.verify(&root, &key)?;
    Ok(())
}
```

| Choice | Fixed-base table | When allocated |
|---|---:|---|
| `IpaProfile::Direct` | None | Uses ordinary MSM |
| `IpaProfile::Compact` | 8 MiB | Embedded by default on native builds, otherwise generated at construction |
| `IpaProfile::Fast` | 222.75 MiB | Constructed on request on native and WASM targets |
| `KzgProfile::Direct` | None | Uses the original basis |
| `KzgProfile::Precomputed` | 10.5 MiB native, 7.875 MiB WASM | Native `kzg-precompute` or opt-in `wasm-kzg-precompute` |

The default native build selects Compact and Precomputed. WebAssembly
defaults to Direct for both. With `--features wasm-kzg-precompute`, the
[WASM host](bindings/README.md) starts in Direct and uses Precomputed
after the matching external table is installed. Native builds embed
the table at compile time. First use touches the required pages and can
allocate worker scratch space.
See the [memory details](docs/migration.md) when sizing worker pools.
Clone an execution to share its tables.
Create Fast once per service and measure its initialization cost and
resident memory before deploying it. Use `exec.writer(state)` for retained
edits and `exec.prove_many(...)` or `exec.execute(...)` for queries.
A retained writer exposes its selection through `writer.execution()`.

Cargo features `ipa-compact` and `kzg-precompute` independently embed
the two tables on native targets. Runtime selection cannot shrink a
binary. Set `default-features = false, features = ["native-kzg"]` to
retain BLST without either embedded table. See the
[migration notes](docs/migration.md) for further configuration details.

For a deployment restricted to the build CPU, enable the optional
`native-asm` feature on `malt-core` or `malt-host`. It enables the
arkworks assembly feature. On x86-64, the accelerated Montgomery path
requires BMI2 and ADX at compile time. For example, run the following
on the target machine.

```sh
RUSTFLAGS="-C target-cpu=native" cargo build --release --locked -p malt-core --features native-asm
```

Keep the default CPU target for binaries distributed across machines.
The example enables all CPU instructions detected on the build host.

## Checks

Use Rust 1.92.0, Git, a native C toolchain and Node.js 24. The initial fetch
needs GitHub and crates.io. Run from the repository root with the default
Cargo output directory. The frozen checks require no Go checkout or npm install.

```sh
rustup target add wasm32-unknown-unknown
export CARGO_BUILD_JOBS=4 RAYON_NUM_THREADS=4 RUST_TEST_THREADS=4
cargo fmt -p malt-core -p malt-host -p malt-cuda --check
cargo clippy --locked -p malt-core -p malt-host -p malt-cuda --all-targets --all-features -- -D warnings
cargo test --locked --release
cargo test --locked --release -p malt-core --no-default-features --test conformance --test parallel
cargo build --locked --release --target wasm32-unknown-unknown -p malt-core --example conformance
node --test tests/core-wasm.mjs
bindings/tests/run.sh
```

The default members are the SDK, the byte host and the original native reference.
The WASM example runs the Go authentication corpus and a writer round trip
inside Node. It exports only test functions. Browser Workers and release
artifacts belong in malt-ts.

## Original experiments

The [native reference](reference/kzg-native) compares 36 openings against
Go and rust-kzg. The [opening](reference/kzg-wasm) and
[path](reference/prooflist-wasm) experiments cover 128 openings and 48 paths.
To check the optional fixed-base profile and browser references separately, run

```sh
cargo test --locked --release -p malt-reference-kzg-native --features bgmw
cargo build --locked --release --target wasm32-unknown-unknown \
  -p malt-reference-kzg-wasm -p malt-reference-prooflist-wasm
node --test tests/wasm.mjs
```

See [migration notes](docs/migration.md) for compatibility evidence,
fixture provenance, integration limits and reproduction instructions.

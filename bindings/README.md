# Native and WebAssembly host

Build `malt-host` with the locked workspace dependencies. The same byte
interface runs in a Linux shared library and on wasm32. All operation
numbers, argument types and ownership rules are in [malt.h](include/malt.h).
This is the first ABI revision. Check `malt_abi() == 1` at startup and pin
the exact library build while the interface is under review.

```sh
cargo build --release --locked -p malt-host
cargo build --release --locked -p malt-host --target wasm32-unknown-unknown
bindings/tests/run.sh
```

The default WASM artifact uses KZG Direct. To build an alternative writer
with optional runtime KZG acceleration, run

```sh
cargo build --release --locked -p malt-host --target wasm32-unknown-unknown --features wasm-kzg-precompute
```

Both builds write `target/wasm32-unknown-unknown/release/malt_host.wasm`.
The feature build emits a separate 7.875 MiB `kzg-wasm.bin` in the Core
build script's `OUT_DIR`. Use the matching Cargo build output and the
malt-ts development builder to copy the pair. Only the expected digest is
embedded in the module.

For an IPA-only Worker, call `malt_new_ipa(profile)` with 0 (Direct), 1
(Compact), or 2 (Fast). Unknown profiles return null. Each context builds
its tables once and shares them with retained writers. Fast needs about
223 MiB for its table alone. Choose it only on capable devices.

For a KZG-only Worker use `malt_new_kzg()` in the feature build. Operation
16 takes no inputs and returns JSON with `format` (`malt.kzg4096.shifted-12`),
`length`, `sha256` (lowercase hex) and `installed`. Operation 17 takes only
the raw file in slot 0. Rust checks length and SHA-256 against the build
and retains the input allocation on success. A failed check leaves Direct
available. Installation is once per instance, across contexts. Retained
handles stay valid. Explicit Direct executions and verification are unaffected.
A new instance starts without a table. The two operations and KZG-specific
constructor are optional extensions to ABI 1.

The test script runs [a C caller](tests/native.c) and [a Node caller](tests/abi.mjs).
Load `target/release/libmalt_host.so` in a trusted native process. Instantiate
`target/wasm32-unknown-unknown/release/malt_host.wasm` with an empty import
object in a Worker. The module owns and exports its linear memory. Contexts retain handles
until discard, clear or free. Applications should bound concurrent input
and release unused handles. Set transport limits before buffering a request.
Writer JSON has no fixed byte quota. Schema and proof rules still apply.

1. Allocate one context with `malt_new` per independent session. Serialize
   calls on a context. Keep the pointer private to the host.
2. For each argument, call `malt_input(ctx, slot, length)` and fill exactly
   that many bytes. ABI 1 lengths are unsigned 32-bit values. Each buffer must
   fit a Rust slice and available memory. A failed input allocation
   cancels both inputs. In JavaScript, acquire a new view of `memory.buffer`
   after each allocation. Convert wasm32 pointer results to unsigned offsets with `>>> 0`. In Go, copy into the returned native allocation.
3. Call `malt_call(ctx, operation)`. Read `malt_size(ctx)` bytes starting at
   `malt_output(ctx)` before mutating the context again. Treat a nonzero
   status as a failure. On a successful MALT_VERIFY call, also require
   the verdict's `valid` field to be true.
4. Release the context exactly once with `malt_free`. Never free an input
   or output independently. Never reuse a handle across contexts.

MALT_QUERY and MALT_PROVE bind the supplied request to the retained
writer's Root and use only its local vector set. For traversal across
independent materializations, use Rust's `query::execute_with_roots`.
MALT_VERIFY_PROOF checks the exact binary evidence against a caller-selected
request. Batch validation checks all candidate materializations. Receipt
validation acknowledges the structurally valid batch digest. A KZG Worker
can check an IPA receipt as well. Unknown profile identifiers are rejected.

## Consumer checks

Run these optional checks from the workspace after the build. Use a
trusted source checkout for the JavaScript check.

```sh
GOWORK=off go run -p=6 ./bindings/tests/consumer.go
node bindings/tests/consumer.mjs /absolute/path/to/malt-ts
```

The Go example uses cgo and the local shared library. The JavaScript check
loads the checkout's verifier, coordinate client, writer router and Worker
controller. A test adapter in Node worker threads maps the RPC to the Rust
module. The release Worker, package assets, dependency locks and distribution
remain with malt-ts.

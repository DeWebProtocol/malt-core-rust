import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

const path = new URL("../target/wasm32-unknown-unknown/release/examples/conformance.wasm", import.meta.url);
const { instance } = await WebAssembly.instantiate(await readFile(path));
test("verify Go JSON and ProofList evidence inside Rust WASM", () => {
  assert.equal(instance.exports.corpus(), 36);
});
test("prepare, import, prove and verify both profiles inside Rust WASM", () => {
  assert.equal(instance.exports.writer_roundtrip(), 2);
});

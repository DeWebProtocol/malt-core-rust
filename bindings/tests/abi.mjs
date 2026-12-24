import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'

const bytes = await readFile(new URL('../../target/wasm32-unknown-unknown/release/malt_host.wasm', import.meta.url))
const { instance } = await WebAssembly.instantiate(bytes)
const api = instance.exports
assert.equal(api.malt_abi(), 1)
const ctx = api.malt_new()
const text = s => new TextEncoder().encode(s)
const json = v => text(JSON.stringify(v))
const decode = b => new TextDecoder('utf-8', { fatal: true }).decode(b)
function call(op, ...args) {
  for (const [i, bytes] of args.entries()) {
    const p = api.malt_input(ctx, i, bytes.length)
    assert(p)
    new Uint8Array(api.memory.buffer, p, bytes.length).set(bytes)
  }
  const status = api.malt_call(ctx, op)
  const out = new Uint8Array(api.memory.buffer, api.malt_output(ctx), api.malt_size(ctx)).slice()
  if (status) throw Error(decode(out))
  return out
}
const value = (op, ...args) => JSON.parse(decode(call(op, ...args)))
try {
  const { vectors } = JSON.parse(await readFile(new URL('../../tests/vectors/authentication-v1.json', import.meta.url)))
  for (const v of vectors) assert.equal(value(11, json(v.verification)).valid, v.valid, v.id)
  assert.equal(value(11, text('{}')).valid, false)
  assert.equal(value(12, Uint8Array.of(1), new Uint8Array(8).fill(255)).index, '18446744073709551615')
  assert.throws(() => call(12, Uint8Array.of(0), text('x')))
  assert.throws(() => call(1, text('{}'), text('{}')))
  for (const vc_profile of [1, 2]) {
    const state = { descriptor: { layout: 1, derivation_profile: 2, vc_profile }, entries: [] }
    const base = value(1, json(state))
    const first = value(3, json(state))
    const id = text(first.handle)
    const label = 'eA==', target = 'bafkqaaa'
    const delta = { profile: 'malt.authentication-delta/2', changes: [{ label, after: target }] }
    const next = value(5, id, json(delta))
    const second = text(next.handle)
    const candidate = value(6, second)
    state.entries.push({ label, target: { '/': target } })
    assert.deepEqual(candidate, value(2, json(base), json(state)))
    assert.equal(value(4, json(candidate)).root, candidate.root)
    const request = { profile: 'malt.authentication/5', root: next.root, steps: [], operation: 'binding', label }
    const result = value(13, second, json(request))
    assert(value(11, json({ request, result })).valid)
    assert.throws(() => call(13, id, json(request)))
    const proof = call(14, second, json(request))
    call(15, json(request), proof)
    proof[proof.length - 1] ^= 1
    assert.throws(() => call(15, json(request), proof))
    const batch = { profile: 'malt.authentication-batch/3', base: first.root, transaction_id: 'abi', root: next.root, candidates: [base, candidate] }
    const digest = decode(call(9, json(batch)))
    const receipt = { profile: 'malt.authentication-receipt/3', transaction_id: 'abi', base: first.root, root: next.root, digest, durable_boundary: 'test' }
    assert.equal(decode(call(10, json(batch), json(receipt))), next.root)
    assert.throws(() => call(10, json(batch), json({ ...receipt, digest: '' })))
    call(7, id)
    assert.throws(() => call(6, id))
    call(8)
    assert.throws(() => call(6, second))
  }
  console.log('WASM ABI passed all 15 operations and %d verification cases', vectors.length)
} finally {
  api.malt_free(ctx)
}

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
const call = (op, ...args) => invoke(ctx, op, ...args)
function invoke(ctx, op, ...args) {
  for (const [i, bytes] of args.entries()) {
    const p = api.malt_input(ctx, i, bytes.length) >>> 0
    assert(p)
    new Uint8Array(api.memory.buffer, p, bytes.length).set(bytes)
  }
  const status = api.malt_call(ctx, op)
  const out = new Uint8Array(api.memory.buffer, api.malt_output(ctx) >>> 0, api.malt_size(ctx)).slice()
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

assert.equal(api.malt_new_ipa(3), 0)
const ipa = { descriptor: { layout: 1, derivation_profile: 2, vc_profile: 2 },
  entries: [{ label: 'eA==', target: { '/': 'bafkqaaa' } }] }
let expected, expectedProof
for (const profile of [0, 1, 2]) {
  const writer = api.malt_new_ipa(profile)
  assert(writer)
  try {
    const run = (op, ...args) => invoke(writer, op, ...args)
    assert.throws(() => run(3, json({ ...ipa, descriptor: { ...ipa.descriptor, vc_profile: 1 } })), /backend/)
    const candidate = run(1, json(ipa))
    expected ??= candidate
    assert.deepEqual(candidate, expected)
    const { handle, root } = JSON.parse(decode(run(4, candidate)))
    assert.deepEqual(run(6, text(handle)), expected)
    const request = { profile: 'malt.authentication/5', root, steps: [], operation: 'binding', label: 'eA==' }
    const result = JSON.parse(decode(run(13, text(handle), json(request))))
    assert(JSON.parse(decode(run(11, json({ request, result })))).valid)
    const proof = run(14, text(handle), json(request))
    expectedProof ??= proof
    assert.deepEqual(proof, expectedProof)
    run(15, json(request), proof)
  } finally {
    api.malt_free(writer)
  }
}
console.log('WASM IPA Direct, Compact and Fast writer parity passed')

// Exercise the production module, with a handle and proof created before install.
if (process.env.MALT_TEST_WASM_PRECOMPUTE === '1') {
  assert(bytes.length < 4 * 1024 * 1024, 'the writer must not embed the table')
  const { glob } = await import('node:fs/promises')
  const { createHash } = await import('node:crypto')
  const writer = api.malt_new_kzg()
  const run = (op, ...args) => invoke(writer, op, ...args)
  const info = () => JSON.parse(decode(run(16)))
  try {
    const meta = info()
    assert.equal(meta.format, 'malt.kzg4096.shifted-12')
    assert.equal(meta.length, 4096 * 21 * 96)
    assert.equal(meta.installed, false)
    let table
    for await (const name of glob('target/wasm32-unknown-unknown/release/build/malt-core-*/out/kzg-wasm.bin')) {
      const data = await readFile(name)
      if (createHash('sha256').update(data).digest('hex') === meta.sha256) {
        table = data
        break
      }
    }
    assert(table)
    const entries = Array.from({ length: 64 }, (_, n) => ({
      label: Buffer.from([n]).toString('base64'), target: { '/': 'bafkqaaa' }
    }))
    const state = { descriptor: { layout: 1, derivation_profile: 2, vc_profile: 1 }, entries }
    assert.throws(() => run(3, json({ ...state, descriptor: { ...state.descriptor, vc_profile: 2 } })), /backend/)
    const { handle, root } = JSON.parse(decode(run(3, json(state))))
    const q = json({ profile: 'malt.authentication/5', root, steps: [], operation: 'binding', label: entries[0].label })
    const proof = run(14, text(handle), q)
    assert.throws(() => run(17, table.subarray(1)), /length/)
    table[0] ^= 1
    assert.throws(() => run(17, table), /digest/)
    assert.equal(info().installed, false)
    table[0] ^= 1
    run(17, table)
    assert.equal(info().installed, true)
    assert.throws(() => run(17, table), /already/)
    assert.deepEqual(run(14, text(handle), q), proof)
    run(15, q, proof)
    assert.equal(JSON.parse(decode(run(3, json(state)))).root, root)
    console.log('WASM table integrity, retained handle and proof parity passed')

    // Two distinct labels under each first-level slot create 640 sparse
    // children. The old estimated work limit rejected our own output.
    const sparse = { descriptor: { layout: 1, derivation_profile: 1, vc_profile: 1 }, entries: [] }
    for (let slot = 0; slot < 640; slot++) {
      for (const digit of [0, 1]) {
        const label = Buffer.alloc(32)
        label.writeUIntBE((slot << 12) + digit, 0, 3)
        sparse.entries.push({ label: label.toString('base64'), target: { '/': 'bafkqaaa' } })
      }
    }
    const input = json(sparse)
    const encoded = run(1, input)
    const candidate = JSON.parse(decode(encoded))
    assert.equal(candidate.nodes.length, 641)
    assert.equal(JSON.parse(decode(run(2, encoded, input))).root, candidate.root)
    const imported = JSON.parse(decode(run(4, encoded)))
    assert(Buffer.from(run(6, text(imported.handle))).equals(encoded))
    run(7, text(imported.handle))
    const batch = json({ profile: 'malt.authentication-batch/3', base: candidate.root,
      root: candidate.root, transaction_id: 'review', candidates: [candidate] })
    // Digest from the Go v0.0.13 Writer.
    assert.equal(decode(run(9, batch)), 'fb66a9c8591ef07bd23b8b8cb69d7bd2983124fb108f4f646348585726ed8973')
    console.log('WASM sparse Map update, round trip and Go batch digest passed')
  } finally {
    api.malt_free(writer)
  }
}

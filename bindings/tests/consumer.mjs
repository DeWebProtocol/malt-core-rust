// Run after bindings/tests/run.sh with an explicit, trusted malt-ts source directory.
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { Worker } from 'node:worker_threads'

assert(process.argv[2], 'expected malt-ts checkout')
const load = path => import(pathToFileURL(resolve(process.argv[2], path)))
const { createBrowserMaltWriter } = await load('src/writer.mjs')
const { createMaltWriterWorker } = await load('assets/writer/malt-writer-workers.mjs')
const { verifyAuthenticationLocally } = await load('src/verifier.mjs')
const { deriveCoordinate, encodeIndexLabel } = await load('src/coordinate.mjs')
const module = await WebAssembly.compile(await readFile(new URL('../../target/wasm32-unknown-unknown/release/malt_host.wasm', import.meta.url)))
const text = s => new TextEncoder().encode(s)
const json = v => text(JSON.stringify(v))
const api = new WebAssembly.Instance(module).exports
assert.equal(api.malt_abi(), 1)
const ctx = api.malt_new()
function call(op, ...args) {
  args.forEach((arg, i) => {
    const p = api.malt_input(ctx, i, arg.length) >>> 0
    assert(p)
    new Uint8Array(api.memory.buffer, p, arg.length).set(arg)
  })
  assert.equal(api.malt_call(ctx, op), 0)
  return new TextDecoder().decode(new Uint8Array(api.memory.buffer, api.malt_output(ctx) >>> 0, api.malt_size(ctx)))
}
const provider = {
  authentication: s => call(11, text(s)),
  derive(s) {
    const { profile, label } = JSON.parse(s)
    return call(12, Uint8Array.of(profile), Buffer.from(label, 'base64'))
  }
}
function workerFactory() {
  const worker = new Worker(new URL('./consumer-worker.mjs', import.meta.url))
  return {
    addEventListener: (name, fn) => worker.on(name, v => fn(name === 'message' ? { data: v } : { error: v })),
    postMessage: msg => worker.postMessage(msg),
    terminate: () => worker.terminate()
  }
}
const writer = await createBrowserMaltWriter({
  browserOrigin: 'https://malt.test', ipaPreference: 'direct',
  importController: async () => ({
    createMaltWriterWorker: options => createMaltWriterWorker({ ...options, module, workerFactory })
  })
})
try {
  const { vectors } = JSON.parse(await readFile(new URL('../../tests/vectors/authentication-v1.json', import.meta.url)))
  for (const { verification, valid, id } of vectors) {
    const answer = await verifyAuthenticationLocally({ ...verification, provider })
    assert.equal(answer.valid, valid, id)
  }
  const x = await deriveCoordinate({ profile: 1, label: new Uint8Array(8).fill(255), provider })
  assert.equal(x.index, 18446744073709551615n)
  const y = await deriveCoordinate({ profile: 2, label: text('@payload'), provider })
  assert.equal(Buffer.from(y.key).toString('base64'), 'WG2RKG7FVDG1oDI45hXWKHCvy9y+sUC28l0lMcxB8kc=')
  for (const [backend, vc_profile] of [['kzg', 1], ['ipa', 2]]) {
    const state = { descriptor: { layout: 2, derivation_profile: 1, vc_profile }, entries: [] }
    const base = JSON.parse(await writer.prepareAuthentication(backend, json(state)))
    const start = JSON.parse(await writer.createAuthentication(backend, json(state)))
    assert.equal(start.root, base.root)
    const label = encodeIndexLabel(4096n)
    const after = 'bafkqaaa'
    const delta = { profile: 'malt.authentication-delta/2', changes: [{ label, after }] }
    const branch = JSON.parse(await writer.applyAuthentication(backend, text(start.handle), json(delta)))
    state.entries.push({ label, target: { '/': after } })
    const next = JSON.parse(await writer.exportAuthentication(backend, text(branch.handle)))
    assert.deepEqual(next, JSON.parse(await writer.updateAuthentication(backend, json(base), json(state))))
    assert.equal(next.root, branch.root)
    const imported = JSON.parse(await writer.importAuthentication(backend, json(next)))
    assert.equal(imported.root, next.root)
    const batch = { profile: 'malt.authentication-batch/3', transaction_id: 'test', base: base.root, root: next.root, candidates: [base, next] }
    const digest = await writer.validateAuthenticationBatch(backend, json(batch))
    const receipt = { profile: 'malt.authentication-receipt/3', transaction_id: 'test', base: base.root, root: next.root, digest, durable_boundary: 'local' }
    assert.equal(await writer.validateAuthenticationReceipt(backend, json(batch), json(receipt)), next.root)
    await assert.rejects(writer.validateAuthenticationReceipt(backend, json(batch), json({ ...receipt, digest: '' })))
    await assert.rejects(writer.whenReady(backend === 'ipa' ? 'kzg' : 'ipa'), /session is active/)
    await writer.discardAuthentication(backend, text(start.handle))
    await assert.rejects(writer.exportAuthentication(backend, text(start.handle)), /expired/)
    await writer.closeAuthentication(backend)
    await assert.rejects(writer.exportAuthentication(backend, text(imported.handle)))
  }
  console.log('malt-ts source integration passed for verifier, derivation and both writer Workers')
} finally {
  writer.terminate()
  api.malt_free(ctx)
}

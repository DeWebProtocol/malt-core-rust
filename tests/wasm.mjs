import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import { test } from 'node:test'

const fixture = name => readFile(new URL('./vectors/' + name, import.meta.url))
const target = resolve(process.env.CARGO_TARGET_DIR || 'target', 'wasm32-unknown-unknown/release')

async function load(name) {
  const bytes = await readFile(resolve(target, 'malt_reference_' + name + '_wasm.wasm'))
  const { instance } = await WebAssembly.instantiate(bytes)
  const api = instance.exports
  const start = api.init()
  return { api, memory: () => Buffer.from(api.memory.buffer, start, 168 * 128) }
}

test('128 independent KZG openings from Go Core', async () => {
  const { api, memory } = await load('kzg')
  const records = await fixture('openings.bin')
  assert.equal(records.length, 128 * 168)
  memory().set(records)
  assert.equal(api.verify(records.length), 1)
  assert.equal(api.verify(records.length - 1), 0)
  assert.equal(api.verify(0), 0)
  // Alter one field at a time, then check rejection of a mixed batch.
  for (const offset of [0, 48, 96, 128, 132, 136]) {
    memory().set(records)
    memory()[offset] ^= 1
    assert.equal(api.verify(168), 0)
  }
  memory().set(records)
  memory()[168 + 96] ^= 1
  assert.equal(api.verify(336), 0)
})

test('three- and four-level Map paths bind the query to the expected CID', async () => {
  const { api, memory } = await load('prooflist')
  const paths = JSON.parse(await fixture('map-paths.json'))
  const decode = value => Buffer.from(value, 'base64')
  const counts = {}
  function parse(query, wire) {
    assert.ok(query.length <= 128 && wire.length <= 1024)
    memory().set(query)
    memory().set(wire, 128)
    return api.parse(query.length, wire.length)
  }
  function check(query, wire, expected) {
    assert.equal(parse(query, wire), 1)
    assert.equal(api.finish(), 1)
    assert.deepEqual(memory().subarray(1200, 1200 + expected.length), expected)
  }
  for (const path of paths) {
    const { D: depth } = path
    const group = depth + '+' + path.Extra
    counts[group] = (counts[group] || 0) + 1
    const root = decode(path.Root)
    const labels = decode(path.Labels)
    const query = Buffer.concat([root, labels])
    const wire = decode(path.Wire)
    const target = decode(path.Target)
    assert.equal(root.length, 57)
    assert.equal(labels.length, depth * 16)
    assert.equal(target.length, 36)
    check(query, wire, target)

    // A collision in the second layer adds a child point and its proof.
    // Keep both openings together when verifying that layer separately.
    let offset = 1
    let parent = root
    const proofEnds = []
    for (let layer = 0; layer < depth; layer++) {
      const width = layer + 1 === depth ? 36 : 57
      const child = wire.subarray(offset, offset + width)
      const openings = wire[offset + width]
      assert.equal(openings, layer === 1 ? 1 + path.Extra : 1)
      const end = offset + width + 1 + 48 + (openings - 1) * 96
      proofEnds.push(end)
      const label = labels.subarray(layer * 16, (layer + 1) * 16)
      const segment = Buffer.concat([Buffer.of(0), wire.subarray(offset, end)])
      check(Buffer.concat([parent, label]), segment, child)
      parent = child
      offset = end
    }
    assert.equal(offset, wire.length)
    assert.deepEqual(parent, target)
    assert.equal(parse(query, wire.subarray(0, -1)), 0)
    assert.equal(parse(query, Buffer.concat([wire, Buffer.of(0)])), 0)
    assert.equal(parse(query, wire), 1)
    assert.equal(api.parse(129, wire.length), 0)
    assert.equal(api.finish(), 0)
    for (const end of proofEnds) {
      const changed = Buffer.from(wire)
      changed[end - 1] ^= 1
      assert.equal(parse(query, changed) && api.finish(), 0)
    }
    const other = paths.find(p => p.D === depth && p.Extra === path.Extra && p.Labels !== path.Labels)
    const cut = proofEnds[0]
    const splice = Buffer.concat([wire.subarray(0, cut), decode(other.Wire).subarray(cut)])
    assert.equal(parse(query, splice) && api.finish(), 0)
    query[57] ^= 1
    assert.equal(parse(query, wire) && api.finish(), 0)
  }
  assert.deepEqual(counts, { '3+0': 12, '3+1': 12, '4+0': 12, '4+1': 12 })
})

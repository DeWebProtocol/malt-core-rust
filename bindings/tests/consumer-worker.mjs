// Test-only adapter for the malt-ts writer controller. The compiled module
// comes from the test process. No release asset or network lookup is used.
import { parentPort } from 'node:worker_threads'

const operations = new Map([
  ['prepareAuthentication', 1], ['updateAuthentication', 2],
  ['createAuthentication', 3], ['importAuthentication', 4],
  ['applyAuthentication', 5], ['exportAuthentication', 6],
  ['discardAuthentication', 7], ['closeAuthentication', 8],
  ['validateAuthenticationBatch', 9], ['validateAuthenticationReceipt', 10]
])
let api, ctx, target
const decode = new TextDecoder('utf-8', { fatal: true })
parentPort.on('message', message => {
  const { backend, profile, id, method, args, type } = message
  if (type === 'initialize' && !api) {
    api = new WebAssembly.Instance(message.module).exports
    if (api.malt_abi() !== 1) throw Error('wrong ABI')
    ctx = api.malt_new()
    target = { backend, profile }
    return parentPort.postMessage({ type: 'ready', ...target })
  }
  if (!api || type !== 'request' || backend !== target.backend || profile !== target.profile ||
      !operations.has(method) || !Array.isArray(args) || !args.every(v => v instanceof Uint8Array)) {
    throw Error('invalid test Worker request')
  }
  for (const [slot, value] of args.entries()) {
    const p = api.malt_input(ctx, slot, value.length) >>> 0
    if (!p) throw Error('input rejected')
    new Uint8Array(api.memory.buffer, p, value.length).set(value)
  }
  const status = api.malt_call(ctx, operations.get(method))
  const result = decode.decode(new Uint8Array(api.memory.buffer, api.malt_output(ctx) >>> 0, api.malt_size(ctx)))
  parentPort.postMessage({ type: 'response', ...target, id, [status ? 'error' : 'result']: result })
})

import assert from 'node:assert/strict'
import test from 'node:test'
import { overlay, changes, batchPatch, deviceWrite, sameVersion } from '../src/lib/configChanges.ts'

test('stage only selected fields, retain inherited deletion markers and replace arrays', () => {
  const original = { log: { timestamp: true }, dns: { servers: ['original'] }, untouched: 7 }
  const version = { base_version: 42, patch_version: 2, patch: original, agent_settings: { android: { mode: 'managed' } }, etag: 'v1' }
  const delta = batchPatch('{"log":{"level":"error","timestamp":null},"dns":{"servers":["new"]}}')
  const patch = overlay(original, delta)
  assert.deepEqual(patch, { log: { timestamp: null, level: 'error' }, dns: { servers: ['new'] }, untouched: 7 })
  assert.equal(original.log.timestamp, true)
  assert.deepEqual(deviceWrite(version, patch), { base_version: 42, patch_version: 2, patch, agent_settings: version.agent_settings })
  for (const change of [{ patch_version: 3 }, { base_version: 43 }, { etag: 'v2' }])
    assert.equal(sameVersion(version, { ...version, ...change }), false)
})

test('reject unrelated overrides and prototype keys and mask sensitive values in summaries', () => {
  for (const input of ['[]','{}','{"route":true}','{"outbounds":[]}', '{"route":{"__proto__":{"polluted":true}}}'])
    assert.throws(() => overlay({}, batchPatch(input)))
  assert.equal({}.polluted, undefined)
  const summary = changes({ patch: { log: { level: 'warn' }, secret: 'do-not-show' } },
                          { patch: { log: { level: 'info' }, secret: 'secret2' } })
  assert.equal(summary[0].before, 'warn')
  assert.deepEqual(summary[1], { path: 'patch.secret', kind: 'edit', before: '•••', after: '•••' })
})

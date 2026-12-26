import test from 'node:test'
import assert from 'node:assert/strict'
import { bytes, graphPoints, rates, telemetryMethod } from '../src/lib/dashboard.js'
import { validParams, validResult, type RuntimeSnapshot } from '../src/lib/protocol.js'

const snapshot: RuntimeSnapshot = { running: true, core_pid: 123, sample_ms: 1000, etag: 'revision-1', upload_total: 1024, download_total: 2048, connection_count: 0, connections: [], nodes: [] }
test('runtime snapshots accept real counters and reject malformed connections or invented fields', () => {
  assert.equal(validResult('runtime.snapshot', snapshot), true)
  assert.equal(validResult('runtime.snapshot', { ...snapshot, upload_total: -1 }), false)
  assert.equal(validResult('runtime.snapshot', { ...snapshot, connections: [{ host: 'missing required fields' }] }), false)
  assert.equal(validResult('runtime.snapshot', { ...snapshot, core_pid: '123' }), false)
  assert.equal(validParams('runtime.snapshot', { path: '/arbitrary-endpoint' }), false)
})
test('summary requests only accept counters and runtime identity', () => {
  const { connections, nodes, ...summary } = snapshot
  assert.equal(validParams('runtime.summary', {}), true)
  assert.equal(validParams('runtime.summary', { path: '/other' }), false)
  assert.equal(validResult('runtime.summary', summary), true)
  assert.equal(validResult('runtime.summary', snapshot), false)
  assert.equal(validResult('runtime.summary', { ...summary, connection_count: -1 }), false)
  assert.equal(validResult('runtime.snapshot', summary), false)
})
test('config inspection keeps candidate and active versions distinct', () => {
  const catalog = { etag: 'revision-1', final: 'Tokyo', node_count: 1, rule_count: 0, nodes: [{ tag: 'Tokyo', type: 'trojan', selected: '', members: [], member_count: 0 }], inbounds: [], rules: [] }
  assert.equal(validResult('config.inspect', { active: null, candidate: catalog }), true)
  assert.equal(validResult('config.inspect', { active: catalog, candidate: { ...catalog, etag: 'revision-2' } }), true)
  assert.equal(validResult('config.inspect', { active: null, candidate: { ...catalog, nodes: [{ ...catalog.nodes[0], members: ['bad\0tag'] }] } }), false)
})
test('rates use actual sample times and require two measurements', () => {
  assert.equal(rates(null, snapshot), null)
  assert.deepEqual(rates(snapshot, { ...snapshot, sample_ms: 3000, upload_total: 2048, download_total: 4096 }), { up: 512, down: 1024 })
})
test('restarts, changed configs, counter reset and long pauses never produce misleading rates', () => {
  for (const changed of [{ core_pid: 456 }, { etag: 'revision-2' }, { upload_total: 0 }, { sample_ms: 15000 }, { running: false }]) {
    assert.equal(rates(snapshot, { ...snapshot, sample_ms: 3000, ...changed }), null)
  }
})
test('unknown traffic renders an em dash instead of fabricated zero', () => {
  assert.equal(bytes(null), '—'); assert.equal(bytes(undefined), '—'); assert.equal(bytes(0), '0 B'); assert.equal(bytes(1024), '1.0 KB')
})
test('only active views request telemetry and older services fall back to snapshots', () => {
  const methods = ['runtime.summary', 'runtime.snapshot']
  assert.equal(telemetryMethod('overview', 'active', methods), 'runtime.summary')
  assert.equal(telemetryMethod('overview', 'candidate', ['runtime.snapshot']), 'runtime.snapshot')
  assert.equal(telemetryMethod('overview', 'active', []), null)
  assert.equal(telemetryMethod('proxies', 'active', methods), 'runtime.snapshot')
  assert.equal(telemetryMethod('proxies', 'candidate', methods), null)
  for (const page of ['connections', 'rules', 'logs', 'activity', 'settings', 'profiles']) {
    assert.equal(telemetryMethod(page, 'active', methods), null)
  }
})
test('traffic charts span the available history and stay finite when idle', () => {
  assert.equal(graphPoints([0, 4, 8], 8), '0.0,110.0 300.0,65.0 600.0,20.0')
  assert.equal(graphPoints([0], 0), '0.0,110.0')
})

import { comparisonUrl, quality, qualityText, siteResult } from '../src/lib/health.js'

test('site comparison keeps credentials and private parameters out of candidate probes', () => {
  assert.equal(comparisonUrl('https://example.test/path?token=private#secret'), 'https://example.test/path')
  for (const url of ['https://user:pass@example.test', 'https://@example.test', 'http://example.test', 'invalid'])
    assert.equal(comparisonUrl(url), '')
  const valid = { group: 'gpt', target: 'A', url: 'https://example.test/path', timeout_ms: 5000 }
  assert.ok(validParams('routing.probe', valid))
  for (const patch of [{ group: '' }, { target: '' }, { url: 'https://test.invalid/?secret' }, { target: undefined }, { credential: 'no' }])
    assert.equal(validParams('routing.probe', { ...valid, ...patch }), false)
  assert.match(siteResult({ http_status: 403, error_code: 'PROBE_HTTP_STATUS' }), /限制访问/)
  assert.match(siteResult({ http_status: 405, error_code: 'PROBE_HTTP_STATUS' }), /不支持 HEAD/)
  assert.match(siteResult({ http_status: 301, error_code: '' }), /未跟随/)
})

test('quality weighs success, latency and spread for at most the latest ten completed probes', () => {
  assert.deepEqual(quality([]), { score: null, count: 0, success: 0 })
  assert.match(qualityText([100]), /单次/)
  assert.equal(quality([null]).score, 0)
  assert.equal(quality([100, 100, null]).score, 66)
  assert.equal(quality([100, 1100]).score, 78)
  assert.equal(quality([100, 100]).score, 99)
  assert.deepEqual(quality([null, ...Array(10).fill(100)]), { score: 99, count: 10, success: 10 })
})

import { choiceKey, nodeChoices } from '../src/lib/nodeChoices.js'

test('compact and standard choices respect local groups and non-editable policies', () => {
  const nodes = [{ tag: 'server', type: 'socks', label: 'My exit', source: 'Home' }]
  const base = { server: 'A', editable: true, allowDefault: true, nodes }
  const choices = nodeChoices(base)
  assert.deepEqual(choices.map(choice => choice.key), ['server', 'default', 'node:server'])
  assert.equal(choices[2].key, choiceKey('node', 'server'))
  assert.equal(choices[2].source, 'Home')
  assert.equal(choices[2].type, 'SOCKS')
  assert.deepEqual(nodeChoices({ ...base, editable: false }).map(choice => choice.key), ['server'])
  assert.deepEqual(nodeChoices({ ...base, allowDefault: false, allowServer: false }).map(choice => choice.key), ['node:server'])
  assert.deepEqual(nodeChoices({ ...base, editable: false, allowServer: false }), [])
})

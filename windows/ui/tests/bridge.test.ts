import assert from 'node:assert/strict'
import { test } from 'node:test'
import { BridgeError, findLocalTransport, NativeBridge, type HostMessage, type RpcTransport } from '../src/lib/bridge.js'
import { validParams, validResult } from '../src/lib/protocol.js'
import { diagnosticWindow } from '../src/lib/diagnosticWindow.js'
import { configStage } from '../src/lib/config.js'
import { connectionActions, runtimeDetail } from '../src/lib/connection.js'
import { probeAdvice, subscriptionNotices } from '../src/lib/health.js'

test('portable synchronization binds each action to a login and keeps the slot and envelope native', () => {
  const session_id = 'e'.repeat(64)
  const start = { session_id, action: 'start', direction: 'send', password: 'cross-device-fixture', groups: false }
  const receive = { session_id, action: 'start', direction: 'receive', password: start.password, auto_add: false }
  const poll = { action: 'poll', session_id }
  const confirm = { action: 'confirm', session_id, revision: 5 }
  for (const password of ['测试中文', 'a'.repeat(1024)]) {
    assert.equal(validParams('preferences.sync', { ...start, password }), true)
  }
  for (const password of ['三个字', 'a'.repeat(1025), 'a'.repeat(12) + '\0', '汉'.repeat(342)]) {
    assert.equal(validParams('preferences.sync', { ...receive, password }), false)
  }
  for (const request of [start, receive, poll, confirm, { action: 'stop', session_id }]) {
    assert.equal(validParams('preferences.sync', request), true)
    assert.equal(validParams('preferences.sync', { ...request, slot: 'windows-personal' }), false)
  }
  for (const request of [{ ...start, direction: 'receive' }, { ...receive, auto_add: 1 }, { ...start, password: 'short' },
      { ...confirm, revision: 0 }, { ...poll, password: start.password }, { ...poll, session_id: 'other' }, { ...confirm, envelope: {} }]) {
    assert.equal(validParams('preferences.sync', request), false)
  }
})

test('portable sync only accepts bounded previews and credential-free status replies', () => {
  const preview = { state: 'preview', revision: 3, first: false, subscriptions: [], groups: ['Group'] }
  const overwrite = { state: 'overwrite', revision: 4, remote_subscriptions: 2, remote_groups: 0, deleted: false, subscriptions: ['A'], groups: [] }
  for (const reply of [preview, overwrite, { state: 'waiting', revision: 0 }, { state: 'sent', revision: 3 }, { state: 'applied', revision: 2 }]) {
    assert.equal(validResult('preferences.sync', reply), true)
    assert.equal(validResult('preferences.sync', { ...reply, password: 'private' }), false)
  }
  for (const reply of [{ ...preview, groups: [] }, { ...preview, subscriptions: [1] }, { ...overwrite, remote_groups: 33 },
      { ...overwrite, deleted: 'yes' }, { ...preview, revision: 0 }, { state: 'sent', revision: 0 }]) {
    assert.equal(validResult('preferences.sync', reply), false)
  }
})

test('diagnostics distinguish a network failure from an HTTP refusal', () => {
  assert.match(probeAdvice('PROBE_DNS_FAILED'), /域名解析/)
  assert.match(probeAdvice('PROBE_TLS_FAILED'), /证书/)
  assert.match(probeAdvice('PROBE_HTTP_STATUS', 403), /收到网站响应/)
  assert.match(probeAdvice('PROBE_HTTP_STATUS', 429), /频率/)
  assert.equal(probeAdvice('unknown'), '')
})

test('subscription warnings respect unknown quotas, unlimited plans and expiry seconds', () => {
  const source = { id: 'a', name: '测试订阅', tags: [] }
  const metadata = { available: true, header_present: true }
  const now = 1800000000
  assert.deepEqual(subscriptionNotices([source, { ...source, metadata: { ...metadata, expires_at: 0, total_bytes: 0, remaining_bytes: 0 } }], now), [])
  assert.deepEqual(subscriptionNotices([{ ...source, metadata: { ...metadata, expires_at: now + 259201, total_bytes: 100 } }], now), [])
  assert.deepEqual(subscriptionNotices([{ ...source, metadata: { ...metadata, expires_at: now + 259200, total_bytes: 100, remaining_bytes: 10 } }], now), ['测试订阅 · 将在 3 天内到期，流量仅剩 10% 或更少'])
  assert.deepEqual(subscriptionNotices([{ ...source, metadata: { ...metadata, expires_at: now, total_bytes: 100, remaining_bytes: 0 } }], now), ['测试订阅 · 已到期，流量已用完'])
})

test('update actions require a direct HTTPS manifest and the previously verified release identity', () => {
  assert.equal(validParams('updates.check', { manifest_url: 'https://downloads.test/windows/release.json' }), true)
  for (const url of ['http://downloads.test/release.json', 'https://user@downloads.test/release.json', 'https://downloads.test/release.json?key=x', 'https://downloads.test/../release.json', 'https://downloads.test']) assert.equal(validParams('updates.check', { manifest_url: url }), false)
  assert.equal(validParams('updates.install', { release_id: 'a'.repeat(64) }), true)
  assert.equal(validParams('updates.install', { release_id: 'a'.repeat(64), path: 'C:\\attacker.msi' }), false)
  assert.equal(validParams('updates.download', { release_id: 'package.msi' }), false)
  const status = { supported: true, installed_service: true, publisher_configured: true, current_version: '0.6.9', current_core_version: '1.14.3', phase: 'downloading', busy: true, cancellable: true, received_bytes: 4096, release: { id: 'b'.repeat(64), version: '0.7.0', core_version: '1.14.4', channel: 'stable', bytes: 8192, rollout_percent: 30 } }
  assert.equal(validResult('updates.status', status), true)
  assert.equal(validResult('updates.status', { ...status, received_bytes: -1 }), false)
  assert.equal(validResult('updates.status', { ...status, phase: 'verified-by-browser' }), false)
  assert.equal(validResult('updates.status', { ...status, release: { ...status.release, bytes: 536870913 } }), false)
  assert.equal(validParams('updates.recover', {}), true)
  assert.equal(validParams('updates.recover', { force: true }), false)
})

test('panel login requires explicit HTTP consent for that session only', () => {
  const credentials = { username: 'alice', password: 'account-password' }
  const http = { server: 'http://192.0.2.1:51821/panel', ...credentials }
  const https = { server: 'https://panel.test', ...credentials }
  assert.equal(validParams('preferences.cloud.login', https), true)
  assert.equal(validParams('preferences.cloud.login', { ...https, allow_http: true }), false)
  assert.equal(validParams('preferences.cloud.login', http), false)
  for (const allow_http of [false, 1, 'true', null]) {
    assert.equal(validParams('preferences.cloud.login', { ...http, allow_http }), false)
  }
  for (const server of [http.server, 'http://[2001:db8::1]:51821', 'HTTP://my-panel.test:80/']) {
    assert.equal(validParams('preferences.cloud.login', { ...http, server, allow_http: true }), true)
  }
  for (const server of ['http://user@panel.test', 'http://@panel.test', 'http://host?', 'http://host/#private',
    'http:///host', 'http://host\\path', 'http://bad host', 'ftp://host', 'http://host:70000']) {
    assert.equal(validParams('preferences.cloud.login', { ...http, server, allow_http: true }), false)
  }
  const session_id = 'a'.repeat(64)
  assert.equal(validParams('preferences.cloud.mfa', { session_id, code: '123456', allow_http: true }), false)
  assert.equal(validParams('preferences.cloud.get', { session_id, server: http.server }), false)
})

test('encrypted preference operations require bounded archives, passwords and window capabilities', () => {
  const envelope = { format: 'sb-easy.preferences', version: 1, kdf: 'pbkdf2-sha256', iterations: 600000, salt: 'AAECAwQFBgcICQoLDA0ODw==', nonce: 'EBESExQVFhcYGRob', ciphertext: 'AAAAAAAAAAAAAAAAAAAAAAA=' }
  const session = 'a'.repeat(64)
  assert.equal(validParams('preferences.export', { password: 'long-archive-password' }), true)
  assert.equal(validParams('preferences.export', { password: 'short' }), false)
  for (const transfer of ['groups', 'subscriptions']) {
    assert.equal(validParams('preferences.export', { password: 'long-archive-password', transfer }), true)
  }
  assert.equal(validParams('preferences.export', { password: 'long-archive-password', transfer: 'device' }), false)
  const portable = { preview_id: session, expires_in_seconds: 300, subscription_names: ['Shared'], node_count: 1,
    routing_count: 1, added_groups: ['Example'], existing_subscriptions: 0, device_settings_preserved: true }
  assert.equal(validResult('preferences.preview', portable), true)
  assert.equal(validResult('preferences.preview', { ...portable, existing_subscriptions: 2 }), false)
  assert.equal(validResult('preferences.preview', { ...portable, added_groups: [1] }), false)
  assert.equal(validParams('preferences.preview', { password: 'long-archive-password', envelope }), true)
  assert.equal(validParams('preferences.preview', { password: 'long-archive-password', envelope: { ...envelope, iterations: 1 } }), false)
  assert.equal(validParams('preferences.preview', { password: 'long-archive-password', envelope: { ...envelope, nonce: 'EBESExQVFhcYGRob=' } }), false)
  assert.equal(validParams('preferences.apply', { preview_id: session }), true)
  assert.equal(validParams('preferences.apply', { preview_id: session, overwrite: true }), false)
  assert.equal(validParams('preferences.cloud.get', { session_id: session }), true)
  assert.equal(validParams('preferences.cloud.get', {}), false)
  assert.equal(validParams('preferences.cloud.put', { session_id: session, revision: 2, password: 'long-archive-password' }), true)
  assert.equal(validParams('preferences.cloud.put', { session_id: session, revision: -1, password: 'long-archive-password' }), false)
  assert.equal(validResult('preferences.export', { envelope }), true)
  assert.equal(validResult('preferences.cloud.get', { connected: true, mfa_required: false, server: 'https://panel.test', username: 'alice', session_id: session, revision_known: true, revision: 2, envelope, updated_at: 1780000000, deleted: false }), true)
})

test('health policy bounds and explicit candidate lists are validated before native dispatch', () => {
  const policy = { enabled: true, probe_url: 'https://www.gstatic.com/generate_204', interval_seconds: 180, timeout_millis: 5000, tolerance_millis: 100, selection: 'failover' }
  assert.equal(validParams('routing.health.set', policy), true)
  assert.equal(validParams('routing.health.set', { ...policy, group_probe_urls: { gpt: 'https://example.test/gpt', 'custom-work': 'https://work.test/' } }), true)
  for (const urls of [null, [], { gpt: 'http://example.test' }, { gpt: 'https://user@example.test' },
    { gpt: 'https://example.test/#fragment' }, { 'gpt\0': 'https://example.test' }, { gpt: 'https://example.test/' + '中'.repeat(700) },
    Object.fromEntries(Array.from({length: 65}, (_, i) => [String(i), 'https://example.test']))]) {
    assert.equal(validParams('routing.health.set', { ...policy, group_probe_urls: urls }), false)
  }
  for (const url of ['http://example.test', 'https://user@example.test', 'https://@example.test', 'https://example.test/#fragment']) assert.equal(validParams('routing.health.set', { ...policy, probe_url: url }), false)
  assert.equal(validParams('routing.health.set', { ...policy, timeout_millis: 30001 }), false)
  assert.equal(validParams('routing.health.set', { ...policy, interval_seconds: 29 }), false)
  assert.equal(validParams('routing.health.set', { ...policy, tolerance_millis: 10001 }), false)
  assert.equal(validParams('routing.health.check', {}), true)
  assert.equal(validParams('routing.health.check', { force: true }), false)
  assert.equal(validParams('routing.automatic.set', { group: 'default', candidates: ['a', 'b'] }), true)
  assert.equal(validParams('routing.automatic.set', { group: 'default', candidates: [] }), false)
  assert.equal(validParams('routing.automatic.set', { group: 'default', candidates: ['a', 'a'] }), false)
  assert.equal(validParams('routing.automatic.set', { group: 'default', candidates: ['a'], fallback: 'direct' }), false)
})

test('HTTP debug certificates and browser launch cannot accept arbitrary files or URLs', () => {
  for (const method of ['httpdebug.open','httpdebug.trust','httpdebug.untrust','httpdebug.export'] as const) {
    assert.equal(validParams(method, {}), true)
    assert.equal(validParams(method, { url: 'file:///private', der: '00' }), false)
  }
  assert.equal(validParams('httpdebug.attach', { domains: ['example.com'] }), true)
  assert.equal(validParams('httpdebug.attach', { domains: [] }), false)
  assert.equal(validParams('httpdebug.attach', { domains: ['https://example.com'] }), false)
  assert.equal(validParams('extensions.install', { id: 'http-debug' }), true)
  assert.equal(validResult('httpdebug.snapshot', { phase: 'failed', attached: true, url: '', error: 'Engine stopped' }), true)
})

test('extension commands require known identities and explicit lifecycle actions', () => {
  assert.equal(validParams('extensions.catalog_update', { envelope: '{"payload":"signed","signature":"bytes"}' }), true)
  assert.equal(validParams('extensions.catalog_update', { envelope: 'x'.repeat(900 * 1024 + 1) }), false)
  assert.equal(validParams('extensions.catalog_update', { envelope: '{}', public_key: 'caller-key' }), false)
  assert.equal(validParams('extensions.rollback', { id: 'capture' }), true)
  assert.equal(validParams('extensions.rollback', { id: 'capture', build: 1 }), false)
  assert.equal(validResult('extensions.progress', { id: 'capture', phase: 'ready', received: 100, total: 100, error: '' }), true)
  assert.equal(validResult('extensions.progress', { id: '', phase: 'idle', received: 0, total: 846176, error: '' }), true)
  assert.equal(validResult('extensions.progress', { id: 'statistics', phase: 'complete', received: 846176, total: 846176, error: '' }), true)
  for (const id of ['capture','statistics','network-tools']) {
    assert.equal(validParams('extensions.install', { id }), true)
    assert.equal(validParams('extensions.change', { id, action: 'disable' }), true)
  }
  assert.equal(validResult('extensions.progress', { id: '../unknown', phase: 'downloading', received: 0, total: 100, error: '' }), false)
  assert.equal(validParams('extensions.install', { id: '../capture' }), false)
  assert.equal(validParams('extensions.install', { id: 'capture', url: 'https://evil.invalid/package' }), false)
  assert.equal(validParams('extensions.install', { id: 'capture', hash: 'attacker-controlled' }), false)
  assert.equal(validResult('extensions.progress', { id: 'network-tools', phase: 'failed', received: 3, total: 10, error: 'STORE_INTEGRITY' }), true)
  assert.equal(validResult('extensions.progress', { id: 'statistics', phase: 'complete', received: -1, total: 10, error: '' }), false)
  assert.equal(validParams('extensions.change', { id: 'capture', action: 'enable' }), true)
  assert.equal(validParams('extensions.change', { id: '../unknown', action: 'enable' }), false)
  assert.equal(validParams('extensions.change', { id: 'capture', action: 'install', url: 'https://example.invalid' }), false)
  assert.equal(validParams('extensions.list', {}), true)
  const item = { id: 'capture', name: 'Capture', version: '1.0.0', installed: true, enabled: false, running: false, failed: false }
  assert.equal(validResult('extensions.list', { extensions: [item] }), true)
  assert.equal(validResult('extensions.list', { extensions: [{ ...item, version: '', installed: false }] }), true)
  assert.equal(validResult('extensions.list', { extensions: [{ ...item, enabled: 'yes' }] }), false)
  assert.equal(validResult('extensions.rollback', { extensions: [{ ...item, revoked: true, verified: false, rollback_available: true, build: 4 }] }), true)
  assert.equal(validResult('extensions.list', { extensions: [{ ...item, verified: 'yes' }] }), false)
  const catalogItem = { ...item, publisher: 'sb-easy', description: 'Capture', permissions: 'Read tunnel packets', size: 100, installed_version: '1.0.0', available_build: 5, install_available: true }
  assert.equal(validResult('extensions.catalog_update', { items: [catalogItem], trust_configured: true, catalog_fresh: true, sequence: 8 }), true)
  assert.equal(validResult('extensions.catalog_update', { items: [catalogItem], sequence: -1 }), false)
  assert.equal(validResult('extensions.catalog', { items: [{ ...catalogItem, revoked: 'no' }] }), false)
})

class TestTransport implements RpcTransport {
  messages: Array<{ id: string; version: number; method: string; params: object }> = []
  listeners = new Set<(event: HostMessage) => void>()
  failSend = false

  postMessage(message: unknown): void {
    if (this.failSend) throw new Error('host disconnected')
    this.messages.push(message as typeof this.messages[number])
  }

  addEventListener(_type: 'message', listener: (event: HostMessage) => void): void {
    this.listeners.add(listener)
  }

  removeEventListener(_type: 'message', listener: (event: HostMessage) => void): void {
    this.listeners.delete(listener)
  }

  respond(data: unknown): void {
    for (const listener of this.listeners) listener({ data })
  }
}

const hello = { protocol_version: 1, service_version: '0.1.0', supported_methods: ['protocol.hello', 'status.get', 'enrollment.status'] }
const status = { phase: 'UNENROLLED', enrolled: false, core_running: false, connection_available: false }
test('unified service switching constrains group identity and mode', () => {
  for (const group of ['default', 'claude', 'gpt', 'service-0123abcd']) {
    assert.equal(validParams('routing.set', { group, mode: 'node', node: 'Tokyo 1' }), true)
    assert.equal(validParams('routing.set', { group, mode: 'server' }), true)
  }
  assert.equal(validParams('routing.set', { group: 'claude', mode: 'default' }), true)
  assert.equal(validParams('routing.set', { group: 'default', mode: 'default' }), false)
  assert.equal(validParams('routing.set', { group: '../configs', mode: 'server' }), false)
  assert.equal(validParams('routing.set', { group: 'claude', mode: 'node', node: 'bad\nnode' }), false)
  assert.equal(validParams('routing.set', { group: 'claude', mode: 'server', node: 'extra' }), false)
})
test('IPv6 evidence remains optional for older services and rejects misleading values', () => {
  assert.equal(validResult('status.get', status), true)
  const ipv6 = { checked: true, global_address: false, native_route: false, tun_route: true, node_support: 'untested' }
  assert.equal(validResult('status.get', { ...status, ipv6 }), true)
  assert.equal(validResult('status.get', { ...status, ipv6: { ...ipv6, tun_route: 'yes' } }), false)
  assert.equal(validResult('status.get', { ...status, ipv6: { ...ipv6, node_support: 'supported' } }), false)
})
const codeIs = (code: string) => (error: unknown) => error instanceof BridgeError && error.code === code

test('a page without a local session has no fabricated service response', async () => {
  assert.equal(findLocalTransport(), undefined)
  const bridge = new NativeBridge(undefined)
  assert.equal(bridge.available, false)
  await assert.rejects(bridge.request('protocol.hello'), codeIs('host_unavailable'))
  bridge.dispose()
})

test('requests use protocol v1 and correlate out-of-order responses', async () => {
  const transport = new TestTransport()
  const bridge = new NativeBridge(transport)
  const first = bridge.request('protocol.hello')
  const second = bridge.request('status.get')
  assert.deepEqual(transport.messages.map(({ version, method, params }) => ({ version, method, params })), [
    { version: 1, method: 'protocol.hello', params: {} },
    { version: 1, method: 'status.get', params: {} },
  ])
  assert.notEqual(transport.messages[0].id, transport.messages[1].id)
  assert.ok(transport.messages.every(message => message.id.length > 0 && message.id.length <= 128))
  transport.respond({ id: transport.messages[1].id, version: 1, ok: true, result: status })
  transport.respond({ id: transport.messages[0].id, version: 1, ok: true, result: hello })
  assert.deepEqual(await first, hello)
  assert.deepEqual(await second, status)
  bridge.dispose()
})

test('ignores unrelated notifications and accepts response without optional version', async () => {
  const transport = new TestTransport()
  const bridge = new NativeBridge(transport)
  const pending = bridge.request('enrollment.status')
  transport.respond(null)
  transport.respond('invalid json')
  transport.respond({ id: 'different-request', ok: true, result: status })
  transport.respond({ id: transport.messages[0].id, ok: true, result: { enrolled: false, phase: 'UNENROLLED', future_field: 'allowed' } })
  assert.equal((await pending).enrolled, false)
  bridge.dispose()
})

test('propagates service error without claiming a successful connection', async () => {
  const transport = new TestTransport()
  const bridge = new NativeBridge(transport)
  const pending = bridge.request('status.get')
  const rejected = assert.rejects(pending, codeIs('service_unavailable'))
  transport.respond({ id: transport.messages[0].id, ok: false, error: { code: 'service_unavailable', message: 'Service is not running' } })
  await rejected
  bridge.dispose()
})

test('rejects incompatible envelope and malformed result fields', async () => {
  for (const response of [
    { version: 2, ok: true, result: status },
    { version: 1, ok: true, result: { ...status, core_running: 'false' } },
    { ok: true, result: {} },
    { ok: false, error: { code: 'error', message: {} } },
    { ok: 'true', result: status },
  ]) {
    const transport = new TestTransport()
    const bridge = new NativeBridge(transport)
    const pending = bridge.request('status.get')
    const rejected = assert.rejects(pending, codeIs(response.version === 2 ? 'protocol_mismatch' : 'invalid_response'))
    transport.respond({ id: transport.messages[0].id, ...response })
    await rejected
    bridge.dispose()
  }
})

test('rejects unsupported hello version and absent capability list', async () => {
  for (const result of [{ ...hello, protocol_version: 2 }, { protocol_version: 1, service_version: '0.1' }]) {
    const transport = new TestTransport()
    const bridge = new NativeBridge(transport)
    const rejected = assert.rejects(bridge.request('protocol.hello'), codeIs('invalid_response'))
    transport.respond({ id: transport.messages[0].id, ok: true, result })
    await rejected
    bridge.dispose()
  }
})

test('times out a request and ignores its late reply', async () => {
  const transport = new TestTransport()
  const bridge = new NativeBridge(transport, 10)
  await assert.rejects(bridge.request('status.get'), codeIs('timeout'))
  transport.respond({ id: transport.messages[0].id, ok: true, result: status })
  const pending = bridge.request('status.get')
  transport.respond({ id: transport.messages[1].id, ok: true, result: status })
  assert.deepEqual(await pending, status)
  bridge.dispose()
})

test('send failure rejects immediately; disposal rejects pending requests and removes listener', async () => {
  const transport = new TestTransport()
  const bridge = new NativeBridge(transport)
  transport.failSend = true
  await assert.rejects(bridge.request('status.get'), codeIs('send_failed'))
  transport.failSend = false
  const rejected = assert.rejects(bridge.request('status.get'), codeIs('bridge_closed'))
  bridge.dispose()
  await rejected
  assert.equal(transport.listeners.size, 0)
  await assert.rejects(bridge.request('status.get'), codeIs('bridge_closed'))
  bridge.dispose()
})

test('bounds outstanding native requests', async () => {
  const transport = new TestTransport()
  const bridge = new NativeBridge(transport)
  const pending = Array.from({ length: 32 }, () => assert.rejects(bridge.request('status.get'), codeIs('bridge_closed')))
  await assert.rejects(bridge.request('status.get'), codeIs('too_many_requests'))
  assert.equal(transport.messages.length, 32)
  bridge.dispose()
  await Promise.all(pending)
})

const profile = { id: 'profile-1', name: 'Managed profile' }
const candidate = {
  candidate_available: true, downloaded_etag: 'config-v2', active_etag: null,
  rule_source: 'quickjs', profile, counts: { inbounds: 1, outbounds: 5, rules: 12 },
}
const enrolled = {
  enrolled: true, phase: 'STOPPED', host_name: 'Test device', server_origin: 'https://example.test/control', profile,
  config: { candidate_available: false, downloaded_etag: null, active_etag: null, rule_source: null },
}

test('enrollment transmits explicit URI once and supports a longer per-request deadline', async () => {
  const transport = new TestTransport()
  const bridge = new NativeBridge(transport, 1)
  const uri = `sbeasy://enroll?server=https%3A%2F%2Fexample.test&code=${'a'.repeat(64)}`
  const pending = bridge.request('enrollment.apply', { uri }, { timeoutMs: 45_000 })
  await new Promise(resolve => setTimeout(resolve, 8))
  assert.equal(transport.messages.length, 1)
  assert.deepEqual(transport.messages[0].params, { uri })
  transport.respond({ id: transport.messages[0].id, ok: true, result: enrolled })
  assert.equal((await pending).server_origin, 'https://example.test/control')
  bridge.dispose()
})

test('enrollment timeout does not retry a one-time code', async () => {
  const transport = new TestTransport()
  const bridge = new NativeBridge(transport)
  await assert.rejects(bridge.request('enrollment.apply', { uri: 'sbeasy://enroll?test' }, { timeoutMs: 5 }), codeIs('timeout'))
  await new Promise(resolve => setTimeout(resolve, 8))
  assert.equal(transport.messages.length, 1)
  bridge.dispose()
})

test('request parameters are constrained by method and timeout is bounded', async () => {
  assert.equal(validParams('enrollment.apply', {}), false)
  assert.equal(validParams('enrollment.apply', { uri: 42 }), false)
  assert.equal(validParams('enrollment.apply', { uri: 'x', token: 'secret' }), false)
  assert.equal(validParams('enrollment.apply', { uri: 'x'.repeat(16_385) }), false)
  assert.equal(validParams('config.refresh', { force: true }), false)
  assert.equal(validParams('config.validate', {}), true)
  assert.equal(validParams('config.validate', { activate: true }), false)
  assert.equal(validParams('connection.start', {}), true)
  assert.equal(validParams('connection.stop', {}), true)
  assert.equal(validParams('connection.start', { uri: 'https://example.test' }), false)
  assert.equal(validParams('connection.stop', { force: true }), false)
  assert.equal(validParams('enrollment.forget', {}), true)
  const transport = new TestTransport()
  const bridge = new NativeBridge(transport)
  await assert.rejects(bridge.request('enrollment.apply', { uri: '' }), codeIs('invalid_params'))
  await assert.rejects(bridge.request('status.get', {}, { timeoutMs: 45_001 }), codeIs('invalid_timeout'))
  assert.equal(transport.messages.length, 0)
  bridge.dispose()
})

test('config download returns candidate metadata without marking it active', async () => {
  const transport = new TestTransport()
  const bridge = new NativeBridge(transport)
  const pending = bridge.request('config.refresh', {}, { timeoutMs: 45_000 })
  transport.respond({ id: transport.messages[0].id, version: 1, ok: true, result: candidate })
  const result = await pending
  assert.equal(result.candidate_available, true)
  assert.equal(result.active_etag, null)
  assert.equal(result.counts.rules, 12)
  assert.equal('config' in result, false)
  bridge.dispose()
})

test('accepts unregistered and registered metadata while rejecting malformed additions', () => {
  assert.equal(validResult('enrollment.apply', enrolled), true)
  assert.equal(validResult('enrollment.forget', { enrolled: false, phase: 'UNENROLLED', profile: null, server_origin: null }), true)
  assert.equal(validResult('status.get', { ...status, ...enrolled }), true)
  for (const extra of [
    { host_name: 4 }, { server_origin: {} }, { profile: { id: 'p', name: 8 } },
    { config: { candidate_available: 'true' } },
  ]) assert.equal(validResult('enrollment.status', { ...enrolled, ...extra }), false)
})

test('validates candidate counts, null ETags and metadata types', () => {
  assert.equal(validResult('config.summary', candidate), true)
  assert.equal(validResult('config.summary', {
    candidate_available: false, downloaded_etag: null, active_etag: null,
    rule_source: null, profile: null, counts: { inbounds: 0, outbounds: 0, rules: 0 },
  }), true)
  for (const result of [
    { ...candidate, counts: { inbounds: -1, outbounds: 5, rules: 12 } },
    { ...candidate, counts: { inbounds: 1, outbounds: 5, rules: '12' } },
    { ...candidate, counts: { inbounds: 1.5, outbounds: 5, rules: 12 } },
    { ...candidate, downloaded_etag: 3 }, { ...candidate, rule_source: {} },
    { ...candidate, profile: [] }, { ...candidate, candidate_available: 1 },
  ]) assert.equal(validResult('config.refresh', result), false)
})

test('preserves a storage failure in a successful status envelope instead of treating it as fresh enrollment', async () => {
  const transport = new TestTransport()
  const bridge = new NativeBridge(transport)
  const pending = bridge.request('status.get')
  const failure = { code: 'STORAGE_CORRUPT', message: 'Stored device state is unavailable; it was left unchanged.' }
  transport.respond({ id: transport.messages[0].id, version: 1, ok: true, result: { ...status, phase: 'ERROR', error: failure } })
  const result = await pending
  assert.equal(result.phase, 'ERROR')
  assert.equal(result.enrolled, false)
  assert.deepEqual(result.error, failure)
  assert.equal(validResult('enrollment.status', { enrolled: false, phase: 'ERROR', error: failure }), true)
  assert.equal(validResult('status.get', { ...status, error: { code: 1, message: 'invalid' } }), false)
  assert.equal(validResult('status.get', { ...status, error: { code: 'error', message: {} } }), false)
  bridge.dispose()
})

test('validation accepts an exact candidate without activating a VPN', async () => {
  const transport = new TestTransport()
  const bridge = new NativeBridge(transport)
  const pending = bridge.request('config.validate', {}, { timeoutMs: 45_000 })
  assert.deepEqual(transport.messages[0].params, {})
  assert.equal(transport.messages[0].method, 'config.validate')
  transport.respond({ id: transport.messages[0].id, version: 1, ok: true, result: {
    ...candidate, validation: { state: 'valid', checked_etag: candidate.downloaded_etag, core_version: '1.13.12' },
  } })
  const result = await pending
  assert.equal(result.active_etag, null)
  assert.equal('core_running' in result, false)
  assert.equal(configStage(result).label, '已校验 · 未激活')
  assert.match(configStage(result).detail, /VPN 未启动/)
  assert.equal(configStage({ ...result, downloaded_etag: 'a-new-candidate' }).state, 'not_checked')
  assert.equal(configStage({ ...result, downloaded_etag: null }).state, 'not_checked')
  assert.equal(configStage({ ...result, candidate_available: false }).canValidate, false)
  bridge.dispose()
})

test('validation state is optional for old services but malformed additions are rejected', () => {
  const validation = { state: 'not_checked', checked_etag: null, core_version: '1.13.12' }
  assert.equal(validResult('config.summary', candidate), true)
  assert.equal(configStage(candidate).state, 'unknown')
  assert.equal(configStage(candidate).canValidate, false)
  assert.equal(validResult('config.summary', { ...candidate, validation }), true)
  for (const invalid of [
    null, {}, { ...validation, state: 'running' }, { ...validation, state: ['valid'] },
    { ...validation, checked_etag: 4 }, { ...validation, core_version: '' },
    { ...validation, error: { code: 'CHECK_FAILED', message: {} } },
  ]) assert.equal(validResult('config.validate', { ...candidate, validation: invalid }), false)
  const unavailable = configStage({ ...candidate, validation: { ...validation, state: 'unavailable' } })
  assert.equal(unavailable.canValidate, false)
  assert.match(unavailable.detail, /内核/)
})

test('failed validation is not retried; refreshed summary retains the failure', async () => {
  const transport = new TestTransport()
  const bridge = new NativeBridge(transport)
  const error = { code: 'CHECK_FAILED', message: 'Candidate configuration was rejected.' }
  const pending = assert.rejects(bridge.request('config.validate', {}, { timeoutMs: 45_000 }), codeIs('CHECK_FAILED'))
  transport.respond({ id: transport.messages[0].id, version: 1, ok: false, error })
  await pending
  assert.equal(transport.messages.length, 1)
  const summary = bridge.request('config.summary')
  transport.respond({ id: transport.messages[1].id, version: 1, ok: true, result: {
    ...candidate, validation: { state: 'invalid', checked_etag: candidate.downloaded_etag, core_version: '1.13.12', error },
  } })
  const result = await summary
  assert.equal(configStage(result).state, 'invalid')
  assert.equal(result.active_etag, null)
  assert.deepEqual(result.validation?.error, error)
  bridge.dispose()
})

test('start and stop use real status replies and never infer internet health', async () => {
  const transport = new TestTransport()
  const bridge = new NativeBridge(transport)
  const running = { ...status, enrolled: true, phase: 'RUNNING', core_running: true, connection_available: true,
    tun_active: false, config: { ...candidate, active_etag: candidate.downloaded_etag, last_good_etag: candidate.downloaded_etag } }
  const start = bridge.request('connection.start', {}, { timeoutMs: 95_000 })
  assert.equal(transport.messages[0].method, 'connection.start')
  assert.deepEqual(transport.messages[0].params, {})
  transport.respond({ id: transport.messages[0].id, ok: true, result: running })
  const active = await start
  assert.equal(active.config?.active_etag, candidate.downloaded_etag)
  assert.match(runtimeDetail(active), /未启用 TUN/)
  assert.match(runtimeDetail(active), /尚未验证互联网连通性/)
  assert.match(runtimeDetail({ ...active, tun_active: true }), /TUN 已启用/)
  const stop = bridge.request('connection.stop', {}, { timeoutMs: 45_000 })
  transport.respond({ id: transport.messages[1].id, ok: true, result: {
    ...running, phase: 'STOPPED', core_running: false, tun_active: false, config: { ...running.config, active_etag: null },
  } })
  const stopped = await stop
  assert.equal(stopped.core_running, false)
  assert.equal(stopped.config?.active_etag, null)
  assert.equal(stopped.config?.last_good_etag, candidate.downloaded_etag)
  bridge.dispose()
})

test('optional connection fields support old services and reject malformed metadata', () => {
  assert.equal(validResult('status.get', status), true)
  for (const extra of [
    { tun_active: 'false' }, { runtime_error: { code: 3, message: 'failed' } },
    { runtime_error: { code: 'FAILED', message: [] } },
    { config: { ...candidate, last_good_etag: 17 } },
  ]) assert.equal(validResult('connection.start', { ...status, ...extra }), false)
  const rolledBack = { ...status, runtime_error: { code: 'ROLLED_BACK', message: 'Previous configuration restored.' } }
  assert.equal(validResult('status.get', rolledBack), true)
  assert.equal('error' in rolledBack, false)
  assert.equal(connectionActions(status, candidate).canStart, false)
})

test('connection controls require eligible phases and a different candidate while running', () => {
  const stopped = { ...status, enrolled: true, phase: 'STOPPED', connection_available: true }
  assert.equal(connectionActions(stopped, candidate).canStart, true)
  assert.equal(connectionActions(stopped, candidate).canForget, true)
  assert.equal(connectionActions(stopped, null).canStart, false)
  for (const phase of ['STARTING', 'ROLLING_BACK', 'STOPPING'])
    assert.equal(connectionActions({ ...stopped, phase }, candidate).canStart, false)
  const running = { ...stopped, phase: 'RUNNING', core_running: true }
  assert.equal(connectionActions(running, { ...candidate, active_etag: candidate.downloaded_etag }).canStart, false)
  assert.equal(connectionActions(running, { ...candidate, active_etag: 'previous-version' }).canStart, true)
  assert.equal(connectionActions(running, candidate).startLabel, '应用新配置')
  assert.equal(connectionActions(running, candidate).canStop, true)
  assert.equal(connectionActions(running, candidate).canForget, false)
  assert.equal(connectionActions({ ...stopped, phase: 'DEGRADED' }, candidate).canStart, true)
  assert.equal(connectionActions({ ...stopped, phase: 'DEGRADED', connection_available: false }, candidate).canStop, true)
})

test('new candidate failures and rollback do not erase the old running configuration', async () => {
  const running = { ...status, enrolled: true, phase: 'RUNNING', core_running: true, connection_available: true,
    config: { ...candidate, active_etag: 'previous-version', last_good_etag: 'previous-version' },
    runtime_error: { code: 'ROLLED_BACK', message: 'Previous configuration restored.' } }
  const pending = configStage({ ...running.config,
    validation: { state: 'not_checked', checked_etag: null, core_version: '1.13.12' },
  }, running)
  assert.match(pending.label, /新候选待校验/)
  assert.match(pending.detail, /当前仍使用先前激活的配置/)
  assert.doesNotMatch(pending.detail, /VPN 未启动/)
  const failed = configStage({ ...running.config,
    validation: { state: 'invalid', checked_etag: candidate.downloaded_etag, core_version: '1.13.12' },
  }, running)
  assert.match(failed.label, /新候选校验失败/)
  assert.doesNotMatch(failed.detail, /VPN 未启动/)
  const transport = new TestTransport()
  const bridge = new NativeBridge(transport)
  const rejected = assert.rejects(bridge.request('connection.start', {}, { timeoutMs: 45_000 }), codeIs('ROLLED_BACK'))
  transport.respond({ id: transport.messages[0].id, ok: false, error: running.runtime_error })
  await rejected
  assert.equal(transport.messages.length, 1)
  const refresh = bridge.request('status.get')
  transport.respond({ id: transport.messages[1].id, ok: true, result: running })
  const latest = await refresh
  assert.equal(latest.phase, 'RUNNING')
  assert.equal(latest.config?.active_etag, 'previous-version')
  assert.equal(latest.error, undefined)
  assert.equal(latest.runtime_error?.code, 'ROLLED_BACK')
  bridge.dispose()
})

test('timed out start does not automatically retry or claim activation', async () => {
  const transport = new TestTransport()
  const bridge = new NativeBridge(transport)
  await assert.rejects(bridge.request('connection.start', {}, { timeoutMs: 5 }), codeIs('timeout'))
  await new Promise(resolve => setTimeout(resolve, 8))
  assert.equal(transport.messages.length, 1)
  bridge.dispose()
})

test('GPT routing RPCs validate empty params and local preference results', () => {
  const summary = { candidate_available: true, downloaded_etag: 'r1', active_etag: null, rule_source: 'profile', profile: null, counts: { inbounds: 0, outbounds: 1, rules: 1 }, gpt_use_default: true }
  for (const method of ['routing.gpt_default', 'routing.gpt_server'] as const) {
    assert.equal(validParams(method, {}), true)
    assert.equal(validParams(method, { outbound: 'untrusted' }), false)
    assert.equal(validResult(method, summary), true)
    assert.equal(validResult(method, { ...summary, gpt_use_default: 'true' }), false)
  }
})

test('capture boundary rejects traversal, extra fields and invalid chunks', () => {
  const digest='a'.repeat(64)
  assert.equal(validParams('capture.read',{digest,offset:0}),true)
  assert.equal(validParams('capture.read',{digest:'../state.dat',offset:0}),false)
  assert.equal(validParams('capture.upload',{digest,path:'C:/secret'}),false)
  assert.equal(validParams('capture.read',{digest,offset:-1}),false)
  assert.equal(validResult('capture.read',{data:'AA==',offset:0,next:1,total:1}),true)
  assert.equal(validResult('capture.read',{data:'AA==',offset:0,next:65537,total:65537}),false)
  assert.equal(validResult('capture.read',{data:'AA==',offset:0,next:1,total:786433}),false)
})


test('service authorization works without a live backend and preserves UAC cancellation', async () => {
  const transport = new TestTransport()
  const bridge = new NativeBridge(transport)
  assert.equal(validParams('service.start', { binary: 'anything.exe' }), false)
  assert.equal(validResult('service.start', { ready: false }), false)
  const cancelled = bridge.request('service.start', {}, { timeoutMs: 300_000 })
  const rejected = assert.rejects(cancelled, codeIs('UAC_CANCELLED'))
  transport.respond({ id: transport.messages[0].id, version: 1, ok: false,
    error: { code: 'UAC_CANCELLED', message: '用户取消授权' } })
  await rejected
  const retry = bridge.request('service.start', {}, { timeoutMs: 300_000 })
  transport.respond({ id: transport.messages[1].id, version: 1, ok: true, result: { ready: true } })
  assert.deepEqual(await retry, { ready: true })
  assert.equal(transport.messages.length, 2)
  bridge.dispose()
})


test('local GPT node parameters require one nonempty bounded tag', () => {
  assert.equal(validParams('routing.gpt_node', { outbound: '🇯🇵 Tokyo 1' }), true)
  assert.equal(validParams('routing.gpt_node', {}), false)
  assert.equal(validParams('routing.gpt_node', { outbound: '' }), false)
  assert.equal(validParams('routing.gpt_node', { outbound: 'x', extra: true }), false)
  assert.equal(validParams('routing.gpt_node', { outbound: 'x\u0000y' }), false)
  assert.equal(validParams('routing.gpt_node', { outbound: '界'.repeat(200) }), false)
})

test('busy reads retry and preserve the original deadline', async () => {
  const transport = new TestTransport()
  const bridge = new NativeBridge(transport, 2000)
  const request = bridge.request('extensions.list')
  const id = transport.messages[0].id
  transport.respond({ id, ok: false, error: { code: 'BUSY', message: 'busy' } })
  await new Promise(resolve => setTimeout(resolve, 220))
  assert.equal(transport.messages.length, 2)
  transport.respond({ id, ok: true, result: { extensions: [] } })
  assert.deepEqual(await request, { extensions: [] })
  bridge.dispose()
})

test('busy mutation is never replayed', async () => {
  const transport = new TestTransport()
  const bridge = new NativeBridge(transport)
  const request = bridge.request('connection.stop')
  transport.respond({ id: transport.messages[0].id, ok: false, error: { code: 'BUSY', message: 'busy' } })
  await assert.rejects(request, codeIs('BUSY'))
  await new Promise(resolve => setTimeout(resolve, 220))
  assert.equal(transport.messages.length, 1)
  bridge.dispose()
})

test('busy retry timers stop on timeout and disposal', async () => {
  for (const dispose of [false, true]) {
    const transport = new TestTransport()
    const bridge = new NativeBridge(transport, 40)
    const request = bridge.request('extensions.list')
    transport.respond({ id: transport.messages[0].id, ok: false, error: { code: 'BUSY', message: 'busy' } })
    if (dispose) bridge.dispose()
    await assert.rejects(request, codeIs(dispose ? 'bridge_closed' : 'timeout'))
    await new Promise(resolve => setTimeout(resolve, 220))
    assert.equal(transport.messages.length, 1)
    bridge.dispose()
  }
})

test('management settings allow bounded policy changes but never caller-supplied runtime state', () => {
  assert.equal(validParams('management.settings.get', {}), true)
  assert.equal(validParams('management.settings.set', { auto_connect: true, auto_reconnect: false, telemetry_enabled: false, sync_interval_seconds: 15 }), true)
  for (const value of [{}, { auto_connect: 'yes' }, { sync_interval_seconds: 14 }, { sync_interval_seconds: 3601 }, { desired_connected: true }, { manual_disconnect: false }])
    assert.equal(validParams('management.settings.set', value), false)
  const management = { auto_connect: true, auto_reconnect: true, telemetry_enabled: true, sync_interval_seconds: 30, manual_disconnect: false, desired_connected: true, worker_running: true, retry_attempt: 2, retry_in_seconds: 4, last_sync_at: 1234, last_report_at: 1234, last_error: null, last_error_code: null }
  assert.equal(validResult('management.settings.get', management), true)
  assert.equal(validResult('status.get', { ...status, management }), true)
  assert.equal(validResult('management.settings.set', { ...management, retry_in_seconds: -1 }), false)
})

test('custom groups and diagnostics constrain native operation parameters', () => {
  const group = { id: 'custom-work', label: '工作', domains: ['example.com'], processes: ['Code.exe'], mode: 'default' }
  assert.equal(validParams('routing.group_save', group), true)
  assert.equal(validParams('routing.group_save', { ...group, mode: 'node', node: 'Tokyo 1' }), true)
  assert.equal(validParams('routing.group_save', { ...group, id: 'gpt' }), false)
  assert.equal(validParams('routing.group_save', { ...group, domains: [], processes: [] }), false)
  assert.equal(validParams('routing.group_save', { ...group, processes: ['Code.exe\nmalformed'] }), false)
  assert.equal(validParams('routing.group_remove', { id: 'custom-work' }), true)
  assert.equal(validParams('routing.group_remove', { id: 'server-group' }), false)
  assert.equal(validParams('routing.probe', { url: 'https://example.com/ping?key=private', timeout_ms: 15000 }), true)
  for (const url of ['file:///secret', 'http://user:pass@example.com/', 'https://example.com/\r\ninjected'])
    assert.equal(validParams('routing.probe', { url }), false)
  assert.equal(validParams('routing.delay', { target: 'node/a', timeout_ms: 1000 }), true)
  assert.equal(validParams('routing.delay', { target: 'node/a', timeout_ms: 10001 }), false)
  assert.equal(validResult('routing.probe', { url: 'https://example.com/', host: 'example.com', port: 443, success: false, http_status: 0, elapsed_ms: 10000, error_code: 'PROBE_TIMEOUT', evidence: { observed: false, dns: 'unobserved', public_exit_ip: 'unobserved', process_scope: 'diagnostic-service-request', logs: [] } }), true)
  assert.equal(validResult('routing.delay', { target: 'node/a', url: 'https://example.com/', delay_ms: -1, success: true }), false)
})

test('independent imports constrain sources and retain subscription evidence without invented values', () => {
  assert.equal(validParams('mode.set', { mode: 'independent' }), true)
  assert.equal(validParams('mode.set', { mode: 'managed', token: 'x' }), false)
  assert.equal(validParams('subscriptions.import', { name: 'Offline', body: 'http://proxy.test:80', refresh_interval_minutes: 0 }), true)
  assert.equal(validParams('subscriptions.import', { name: 'Remote', url: 'https://subscription.test/path', refresh_interval_minutes: 15 }), true)
  for (const input of [ { name: 'X', body: 'x', url: 'https://x.test' }, { name: 'X', body: 'x', refresh_interval_minutes: 1 }, { name: 'X', body: '' } ])
    assert.equal(validParams('subscriptions.import', input), false)
  const sub = { id: 'local-1', name: 'Offline', tags: ['one'], remote: false, node_count: 1, refresh_interval_minutes: 0, last_success_at: 1,
    metadata: { available: true, header_present: true, total_bytes: 100, used_bytes: 20, remaining_bytes: 80, expires_at: 0 },
    report: { imported: 1, skipped: 1, format: 'uri', base64: false, warnings: [{ position: 2, reason: 'unsupported_uri_or_invalid_parameters' }] } }
  const summary = { ...candidate, subscriptions: { managed: [], local: [sub], sources_available: true } }
  assert.equal(validResult('subscriptions.import', summary), true)
  assert.equal(validResult('subscriptions.refresh', { ...summary, subscriptions: { ...summary.subscriptions, local: [{ ...sub, metadata: { ...sub.metadata, remaining_bytes: -1 } }] } }), false)
  assert.equal(validResult('subscriptions.import', { ...summary, subscriptions: { ...summary.subscriptions, local: [{ ...sub, report: { ...sub.report, skipped: 'one' } }] } }), false)
  assert.equal(connectionActions({ ...status, enrolled: false, mode: 'independent', phase: 'STOPPED', connection_available: true }, candidate).canStart, true)
})

test('diagnostic upload is bound to the device, origin and explicit consent, without a raw log parameter', () => {
  const request = { confirm: true, reason: 'manual', server_origin: 'https://example.test', host_id: 'device', allow_http: false }
  const http = { ...request, server_origin: 'http://192.0.2.1:51821', allow_http: true }
  assert.equal(validResult('status.get', { ...status, host_id: request.host_id }), true)
  assert.equal(validResult('status.get', { ...status, host_id: 123 }), false)
  for (const reason of ['manual', 'session', 'incident']) {
    assert.equal(validParams('diagnostics.upload', { ...request, reason }), true)
    assert.equal(validParams('diagnostics.upload', { ...http, reason }), true)
  }
  for (const extra of [{ confirm: false }, { allow_http: false }, { confirm: 1 }, { host_id: '' }, { host_id: 'a\nb' },
    { reason: 'rpc' }, { logs: ['raw'] }, { server_origin: 'http://name:pw@example.test' }, { server_origin: 'file:///tmp' }]) {
    assert.equal(validParams('diagnostics.upload', { ...http, ...extra }), false)
  }
  assert.equal(validParams('diagnostics.preview', {}), true)
  assert.equal(validParams('diagnostics.preview', { file: 'arbitrary' }), false)
})

test('diagnostic preview and receipts only expose bounded event data', () => {
  assert.equal(validResult('diagnostics.preview', { logs: [] }), true)
  assert.equal(validResult('diagnostics.preview', { logs: ['12:00 core.active'] }), true)
  for (const logs of [[1], ['a\nb'], ['界'.repeat(342)], Array(181).fill('entry')]) {
    assert.equal(validResult('diagnostics.preview', { logs }), false)
  }
  assert.equal(validResult('diagnostics.preview', { logs: [], token: 'secret' }), false)
  const receipt = { report_id: '00000000-0000-4000-a000-000000000001', event_count: 180 }
  assert.equal(validResult('diagnostics.upload', receipt), true)
  for (const extra of [{ event_count: -1 }, { event_count: 181 }, { report_id: 'invalid id' }, { logs: [] }]) {
    assert.equal(validResult('diagnostics.upload', { ...receipt, ...extra }), false)
  }
})

test('diagnostic writes never retry on their own when the service is busy', async () => {
  const transport = new TestTransport()
  const bridge = new NativeBridge(transport)
  const pending = bridge.request('diagnostics.upload', {
    confirm: true, reason: 'incident', host_id: 'device', allow_http: false, server_origin: 'https://example.test',
  })
  transport.respond({ id: transport.messages[0].id, ok: false, error: { code: 'BUSY', message: 'busy' } })
  await assert.rejects(pending, { code: 'BUSY' })
  assert.equal(transport.messages.length, 1)
  bridge.dispose()
})

test('diagnostics run immediately and once per minute for 15 minutes without sending missed ticks', () => {
  const schedule = diagnosticWindow(0)
  let polls = 0
  for (let sec = 0; sec < 900; sec++) if (schedule(sec * 1000)?.due) polls++
  assert.equal(polls, 15)
  assert.equal(schedule(900_000), null)
  const wake = diagnosticWindow(0)
  assert.deepEqual(wake(0), { due: true, seconds: 900 })
  assert.deepEqual(wake(609_000), { due: true, seconds: 291 })
  assert.equal(wake(610_000)?.due, false)
  assert.equal(wake(609_000), null)
  assert.equal(diagnosticWindow(0)(1_000_000), null)
})

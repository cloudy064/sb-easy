import assert from 'node:assert/strict'
import test from 'node:test'
import { findTrafficSpikes, trafficGroups } from '../src/lib/trafficAnalysis.ts'

const active = [
  { metadata: { host: 'Example.ORG.', processPath: 'C:\\Users\\private\\app.exe' }, chains: ['JP', 'group'], upload: 20, download: 80 },
  { metadata: { host: 'example.org', process: 'app.exe' }, chains: ['US', 'group'], upload: 30, download: 95 },
  { metadata: { destinationIP: '192.0.2.1', packageName: 'org.example.client' }, chains: ['JP'], upload: 7, download: 9 },
]

test('aggregate one active snapshot by terminal node, host or application', () => {
  const nodes = trafficGroups(active, 'connections', 'outbound')
  assert.deepEqual(nodes.map(row => [row.label, row.total]), [['US', 125], ['JP', 116]])
  assert.deepEqual(trafficGroups(active, 'connections', 'outbound'), nodes)
  const domains = trafficGroups(active, 'connections', 'destination')
  assert.deepEqual(domains[0], { label: 'example.org', connections: 2, upload: 50, download: 175, total: 225 })
  assert.equal(domains[1].label, '192.0.2.1')
  const apps = trafficGroups(active, 'connections', 'application')
  assert.deepEqual(apps.map(row => row.label), ['app.exe', 'org.example.client'])
  assert.ok(!JSON.stringify(apps).includes('private'))
})

test('domain reports use their own labels, byte counters and connection counts', () => {
  const stats = [
    { domain: 'EXAMPLE.org', outbound: 'direct', chain: ['other'], connection_count: 4, uplink_total: 2, downlink_total: 8 },
    { domain: 'example.org.', outbound: 'node', connection_count: 3, uplink_total: 2, downlink_total: 12 },
  ]
  assert.deepEqual(trafficGroups(stats, 'domains', 'destination'), [
    { label: 'example.org', connections: 7, upload: 4, download: 20, total: 24 },
  ])
  assert.deepEqual(trafficGroups(stats, 'domains', 'outbound').map(row => row.label), ['node', 'direct'])
})

test('missing attribution and partial counters stay unknown, verified zeros stay zero', () => {
  const rows = [null, 'bad', { upload: 0, download: 0 }, { upload: -1, download: 8 }]
  assert.deepEqual(trafficGroups(rows, 'connections', 'application'), [
    { label: null, connections: 2, upload: null, download: 8, total: null },
  ])
  assert.equal(trafficGroups([{ domain: 'unknown' }], 'domains', 'destination')[0].connections, null)
  assert.equal(trafficGroups([{ upload: 0, download: 0 }], 'connections', 'outbound')[0].total, 0)
  assert.equal(trafficGroups([{ upload: Number.MAX_SAFE_INTEGER, download: 1 }], 'connections', 'outbound')[0].total, null)
})

const step = 300
const row = (i, rate = 32768) => ({ at: step * i, up_average: rate / 4, down_average: rate * 3 / 4, samples: 8, counter_resets: 0 })
const history = Array.from({ length: 6 }, (_, i) => row(i))

test('only complete periods compare to the previous median, with both thresholds required', () => {
  const data = [...history, row(6, 98304), row(7, 200000)]
  const result = findTrafficSpikes(data, step, step * 7 + 299)
  assert.equal(result.spikes.length, 1)
  assert.deepEqual(result.last, { at: 1800, rate: 98304, baseline: 32768, spike: true })
  assert.equal(findTrafficSpikes([...history, row(6, 98303)], step, step * 7).last.spike, false)
  const idle = history.map((_, i) => row(i, 0))
  assert.equal(findTrafficSpikes([...idle, row(6, 1000)], step, step * 7).last.spike, false)
  assert.equal(findTrafficSpikes([...idle, row(6, 65536)], step, step * 7).last.spike, true)
})

test('incomplete, interrupted, invalid or stale history never implies an all-clear', () => {
  const data = [...history, row(6, 98304)]
  assert.equal(findTrafficSpikes(history, step, step * 6).last, null)
  assert.equal(findTrafficSpikes(data.filter(r => r.at !== step), step, step * 7).last, null)
  for (const invalid of [{ samples: 0 }, { up_average: null }, { down_average: -1 }, { counter_resets: 1 }]) {
    const samples = data.map(r => r.at === 2 * step ? { ...r, ...invalid } : r)
    const result = findTrafficSpikes(samples, step, step * 7)
    assert.equal(result.last, null)
    assert.equal(result.contiguous, 4)
  }
  const stale = findTrafficSpikes(data, step, step * 8)
  assert.equal(stale.last, null)
  assert.equal(stale.spikes.length, 1)
  assert.equal(stale.contiguous, 0)
})

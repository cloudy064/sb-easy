import { test } from 'node:test'
import assert from 'node:assert/strict'
import { indexGroups, proxySnapshot } from '../src/lib/proxyList.ts'

const proxies = {
  Primary: { type: 'Selector', all: ['A', 'B', 'A', 'unknown'], now: 'A' },
  Backup: { type: 'URLTest', all: ['B'], now: 'B' },
  A: { type: 'Shadowsocks', history: [{ delay: 123 }, { delay: 54 }] },
  B: { type: 'Trojan', history: [{ delay: -1 }] },
}

test('search keeps group and node order and works for shared nodes and unknown members', () => {
  const search = indexGroups(proxies)
  assert.deepEqual(search('trojan').map(row => row.nodes), [['B'], ['B']])
  assert.deepEqual(search('primary')[0].nodes, proxies.Primary.all)
  assert.deepEqual(search('unknown')[0].nodes, ['unknown'])
  assert.equal(search('not-here').length, 0)
  assert.equal(search('').length, 2)
})

test('compact projection deduplicates members, disables current choice and accepts only positive latest delays', () => {
  const state = proxySnapshot('Primary', proxies.Primary, proxies, false)
  assert.equal(state.selected, 'A')
  assert.deepEqual(state.rows.map(row => row.name), ['A', 'B', 'unknown'])
  assert.deepEqual(state.rows.map(row => row.latency), [54, null, null])
  assert.deepEqual(state.rows.map(row => row.disabled), [true, false, false])
  assert.equal(proxySnapshot('Backup', proxies.Backup, proxies, true).rows.every(row => row.disabled), true)
})

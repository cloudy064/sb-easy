import test from 'node:test'
import assert from 'node:assert/strict'
import { createPinia } from 'pinia'
import client from '../src/api/client.ts'
import { useProxyNodesStore } from '../src/stores/proxyNodes.ts'

test('latency updates follow the current node after edits, deletions, additions and refreshes', async t => {
  const store = useProxyNodesStore(createPinia())
  let reply = [{id:'a'}, {id:'b'}]
  t.mock.method(client, 'get', async () => ({data: reply}))
  t.mock.method(client, 'delete', async () => {})
  t.mock.method(client, 'put', async (_, data) => ({data}))
  const pending = []
  t.mock.method(client, 'post', (url, data) => url.endsWith('/test-latency')
    ? new Promise(resolve => pending.push(ms => resolve({ data: {latency: ms, tested_at:'today'} })))
    : Promise.resolve({data}))

  await store.fetchNodes()
  async function probe(id, ms) {
    const done = store.testLatency(id)
    pending.shift()(ms)
    await done
    const node = store.nodes.find(n => n.id === id)
    assert.equal(node.latency, ms)
    assert.equal(node.last_latency_test, 'today')
  }
  await probe('a', 10)
  const old = store.nodes[0]
  const editProbe = store.testLatency('a')
  await store.updateNode('a', {id:'a', tag:'renamed'})
  pending.shift()(20)
  await editProbe
  assert.equal(old.latency, 10)
  assert.equal(store.nodes[0].latency, 20)
  const late = store.testLatency('a')
  await store.deleteNode('a')
  pending.shift()(30)
  await late
  assert.deepEqual(store.nodes, [{id:'b'}])
  await store.createNode({id:'c'})
  await probe('c', 40)
  reply = [{id:'c'}, {id:'b'}]
  await store.fetchNodes()
  await probe('c', 50)
  assert.equal(store.nodes[1].latency, undefined)
})

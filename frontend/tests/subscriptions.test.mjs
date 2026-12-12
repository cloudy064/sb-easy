import test from 'node:test'
import assert from 'node:assert/strict'
import { AxiosError } from 'axios'
import { createPinia } from 'pinia'
import client from '../src/api/client.ts'
import { isSubscriptionFetchTimeout, useSubscriptionsStore } from '../src/stores/subscriptions.ts'

test('a late subscription refresh cannot undo a newer response, edit or deletion', async t => {
  const store = useSubscriptionsStore(createPinia())
  const pending = []
  t.mock.method(client, 'get', () => new Promise(resolve => pending.push(resolve)))
  const old = store.fetchAll()
  const latest = store.fetchAll()
  pending[0]({ data: [{ id: 'stale' }] })
  await old
  assert.deepEqual(store.subs, [])
  assert.equal(store.loading, true)
  const original = { id: 'a', enabled: true }
  pending[1]({ data: [original] })
  await latest
  assert.equal(store.loading, false)

  t.mock.method(client, 'put', async () => ({ data: { ...original, enabled: false } }))
  const poll = store.fetchAll(true)
  await store.update('a', { enabled: false })
  pending[2]({ data: [original] })
  await poll
  assert.equal(store.subs[0].enabled, false)

  t.mock.method(client, 'delete', async () => {})
  const stale = store.fetchAll(true)
  await store.remove('a')
  pending[3]({ data: [original] })
  await stale
  assert.deepEqual(store.subs, [])
})

test('import refreshes metadata once per attempt without hiding its result', async t => {
  const store = useSubscriptionsStore(createPinia())
  const result = { added: 1, updated: 0, skipped: 0, errors: [] }
  const refresh = t.mock.method(client, 'get', async () => { throw new Error('refresh failed') })
  const fetch = t.mock.method(client, 'post', async () => ({ data: result }))
  assert.deepEqual(await store.fetchOne('a'), result)
  assert.equal(refresh.mock.callCount(), 1)
  assert.equal(store.loading, false)
  fetch.mock.mockImplementation(async () => { throw new Error('import failed') })
  await assert.rejects(store.fetchOne('a'), /import failed/)
  assert.equal(refresh.mock.callCount(), 2)
  assert.equal(store.loading, false)
})

test('only the import gets a longer timeout and a timeout never replays the request', async t => {
  const store = useSubscriptionsStore(createPinia())
  const defaultTimeout = client.defaults.timeout
  const refresh = t.mock.method(client, 'get', async () => ({ data: [] }))
  const fetch = t.mock.method(client, 'post', async () => {
    throw new AxiosError('timeout', 'ECONNABORTED')
  })
  await assert.rejects(store.fetchOne('a'), isSubscriptionFetchTimeout)
  assert.equal(fetch.mock.callCount(), 1)
  const [url, , options] = fetch.mock.calls[0].arguments
  assert.equal(url, '/subscriptions/a/fetch')
  assert.ok(options.timeout > 60_000 && Number.isFinite(options.timeout))
  assert.equal(client.defaults.timeout, defaultTimeout)
  assert.equal(refresh.mock.callCount(), 1)
  assert.ok(isSubscriptionFetchTimeout(new AxiosError('timeout', 'ETIMEDOUT')))
  assert.ok(isSubscriptionFetchTimeout(new AxiosError('gateway', 'ERR_BAD_RESPONSE', {}, {}, { status: 504 })))
  assert.ok(!isSubscriptionFetchTimeout(new AxiosError('HTTP 400', 'ERR_BAD_REQUEST', {}, {}, { status: 400 })))
  assert.ok(!isSubscriptionFetchTimeout(new Error('timeout')))
})

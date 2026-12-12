import test from 'node:test'
import assert from 'node:assert/strict'
import { effectScope, nextTick, ref } from 'vue'
import { usePolling } from '../src/composables/polling.ts'

test('polling skips hidden and busy refreshes and cancels when the view closes', async t => {
  t.mock.timers.enable({ apis: ['setInterval'] })
  globalThis.document = { hidden: false }
  const scope = effectScope()
  t.after(() => { scope.stop(); delete globalThis.document })

  const calls = []
  const active = ref(false)
  scope.run(() => usePolling(3000, (initial, signal) => new Promise(resolve => {
    calls.push({ initial, signal, resolve })
  }), () => active.value))

  t.mock.timers.tick(3000)
  assert.equal(calls.length, 0)
  active.value = true
  await nextTick()
  assert.equal(calls[0].initial, true)
  t.mock.timers.tick(3000)
  assert.equal(calls.length, 1)
  calls[0].resolve()
  await nextTick()
  document.hidden = true
  t.mock.timers.tick(3000)
  assert.equal(calls.length, 1)
  document.hidden = false
  t.mock.timers.tick(3000)
  assert.equal(calls[1].initial, false)

  active.value = false
  await nextTick()
  assert.equal(calls[1].signal.aborted, true)
  calls[1].resolve()
  active.value = true
  await nextTick()
  assert.equal(calls[2].initial, true)
  scope.stop()
  assert.equal(calls[2].signal.aborted, true)
  calls[2].resolve()
  await nextTick()
  t.mock.timers.tick(3000)
  assert.equal(calls.length, 3)
})

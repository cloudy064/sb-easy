import test from 'node:test'
import assert from 'node:assert/strict'
import { computed, effectScope, nextTick, ref } from 'vue'
import { useVisibleRows } from '../src/composables/visibleRows.ts'

test('render batches retain progress across refreshes and search all rows even without an observer', async t => {
  const scope = effectScope()
  t.after(() => scope.stop())
  const rows = ref(['alpha', 'beta', 'gamma', 'delta', 'omega'])
  const query = ref('')
  const matches = computed(() => rows.value.filter(row => row.includes(query.value)))
  const list = scope.run(() => useVisibleRows(matches, [query], 2))
  list.moreButton.value = {}
  await nextTick()
  assert.deepEqual(list.visible.value, ['alpha','beta'])
  list.showMore()
  rows.value = [...rows.value, 'theta']
  await nextTick()
  assert.equal(list.visible.value.length, 4)
  query.value = 'theta'
  await nextTick()
  assert.deepEqual(list.visible.value, ['theta'])
  query.value = ''
  await nextTick()
  assert.equal(list.visible.value.length, 2)
  list.showMore()
  list.showMore()
  assert.deepEqual(list.visible.value, rows.value)
})

test('a detached observer cannot advance a new list and is disconnected on close', async t => {
  const calls = []
  globalThis.IntersectionObserver = class {
    constructor(callback) { this.callback = callback; calls.push(this) }
    observe() {}
    disconnect() { this.disconnected = true }
  }
  const scope = effectScope()
  t.after(() => { scope.stop(); delete globalThis.IntersectionObserver })
  const list = scope.run(() => useVisibleRows(computed(() => [1,2,3,4]), [ref('')], 1))
  list.moreButton.value = {}
  await nextTick()
  calls[0].callback([{isIntersecting:true}])
  assert.deepEqual(list.visible.value, [1,2])
  list.moreButton.value = {}
  await nextTick()
  assert.equal(calls[0].disconnected, true)
  calls[0].callback([{isIntersecting:true}])
  assert.equal(list.visible.value.length, 2)
  scope.stop()
  assert.equal(calls[1].disconnected, true)
})

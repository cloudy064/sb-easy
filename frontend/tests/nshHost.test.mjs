import assert from 'node:assert/strict'
import test from 'node:test'
import { mountList } from '../../nsh-ui/web/host.js'

function fixture(t) {
  const frame = {
    style: {}, isConnected: false, contentWindow: {},
    remove() { this.isConnected = false },
  }
  const container = {append(child) { child.isConnected = true }}
  const timer = t.mock.method(globalThis, 'clearTimeout')
  globalThis.document = {documentElement:{dataset:{theme:'dark'}}, createElement:() => frame}
  const disconnect = t.mock.fn()
  globalThis.MutationObserver = class { observe() {}; disconnect = disconnect }
  t.after(() => { delete globalThis.document; delete globalThis.MutationObserver })
  const controller = new AbortController()
  const choose = t.mock.fn()
  const snapshot = {title:'Test', rows:[{id:'a'}, {id:'b',disabled:true}]}
  const mount = onFind => mountList(container, snapshot, choose, controller.signal, onFind)
  return {frame, timer, disconnect, controller, choose, mount}
}

test('closing a loading list clears its timeout and stops any late player', async t => {
  const {frame, timer, controller, mount} = fixture(t)
  let finish
  const stop = t.mock.fn()
  frame.contentWindow.startDirectory = () => new Promise(resolve => { finish = resolve })
  const pending = mount()
  const loading = frame.onload()
  controller.abort()
  await assert.rejects(pending, {name:'AbortError'})
  assert.equal(frame.isConnected, false)
  assert.equal(timer.mock.callCount(), 1)
  finish({stop})
  await loading
  assert.equal(stop.mock.callCount(), 1)
  await assert.rejects(mount(), {name:'AbortError'})
  assert.equal(frame.isConnected, false)
})

test('the list only forwards current enabled IDs and releases its frame once', async t => {
  const {frame, disconnect, controller, choose, mount} = fixture(t)
  let select
  const player = {stop:t.mock.fn(), hostEvent:t.mock.fn()}
  frame.contentWindow.startDirectory = async (_, send) => { select = send; return player }
  const pending = mount()
  await frame.onload()
  const list = await pending
  select('b')
  select('unknown')
  select('a')
  list.update({title:'Next', rows:[{id:'c'}]})
  select('a')
  select('c')
  controller.abort()
  list.destroy()
  list.update({title:'Closed', rows:[]})
  select('c')
  assert.deepEqual(choose.mock.calls.map(call => call.arguments[0]), ['a','c'])
  assert.equal(player.hostEvent.mock.callCount(), 1)
  assert.equal(player.stop.mock.callCount(), 1)
  assert.equal(disconnect.mock.callCount(), 1)
  assert.equal(frame.isConnected, false)
})

test('only the opted-in panel finder shortcut leaves the iframe', async t => {
  const { frame, mount } = fixture(t)
  const find = t.mock.fn()
  const remove = t.mock.fn()
  let press
  frame.contentWindow = {
    startDirectory: async () => ({ stop() {} }),
    addEventListener: (event, listener) => { assert.equal(event, 'keydown'); press = listener },
    removeEventListener: remove,
  }
  const pending = mount(find)
  await frame.onload()
  const app = await pending
  const event = { key: 'k', stopPropagation: t.mock.fn(), preventDefault: t.mock.fn() }
  press(event)
  press({ ...event, ctrlKey: true, key: 'v' })
  press({ ...event, ctrlKey: true, shiftKey: true })
  press({ ...event, metaKey: true, isComposing: true })
  press({ ...event, ctrlKey: true })
  press({ ...event, metaKey: true })
  app.destroy()
  press({ ...event, ctrlKey: true })
  assert.equal(remove.mock.callCount(), 1)
  assert.equal(event.preventDefault.mock.callCount(), 2)
  assert.deepEqual(find.mock.calls.map(call => call.arguments), [[], []])
})

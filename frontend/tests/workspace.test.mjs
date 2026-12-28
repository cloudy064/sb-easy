import assert from 'node:assert/strict'
import test from 'node:test'
import { createWorkspace, displayName, mountWorkspace } from '../../shared/web/workspace.ts'

function render(build, scope, action, disabled = false) {
  return build(scope, ui => ({
    mode: 'workspace', title: 'Network', screen: 'home', locale: 'en', tabs: [],
    actions: [ui.action('internal:action', 'Refresh', action, { disabled })],
    rows: [ui.row('internal:node', 'Demo', action, { disabled })],
    sections: [{ items: [ui.item('internal:setting', 'Auto', action, { disabled })] }],
  }))
}

test('the host dispatches only currently enabled controls and never exposes API keys', () => {
  const build = createWorkspace()
  let value = 0
  const first = render(build, 'devices', () => value++)
  assert(!JSON.stringify(first.snapshot).includes('internal:'))
  const ids = [first.snapshot.rows[0].id, first.snapshot.actions[0].id, first.snapshot.sections[0].items[0].id]
  assert.equal(new Set(ids).size, ids.length)
  for (const id of [...ids, 'internal:node', '__proto__', '', null]) first.select(id)
  assert.equal(value, 3)
  const pending = render(build, 'devices', () => value++, true)
  assert.equal(pending.snapshot.rows[0].id, ids[0])
  for (const id of ids) {
    first.select(id)
    pending.select(id)
  }
  const other = render(build, 'profiles', () => value++)
  for (const id of ids) other.select(id)
  assert.equal(value, 3)
  other.select(other.snapshot.rows[0].id)
  assert.equal(value, 4)
})

test('updating data while mounting replaces the initial snapshot and callbacks', async () => {
  const build = createWorkspace()
  const actions = []
  let view = render(build, 'home', () => actions.push('old'))
  const started = Promise.withResolvers(), mounted = Promise.withResolvers()
  const events = []
  const host = mountWorkspace({}, () => view, assert.fail, { load: async () => ({
    supportsWorkspace: true,
    mountList: (_, snapshot, select, signal) => {
      started.resolve({ snapshot, select, signal })
      return mounted.promise
    },
  }) })
  const { snapshot, select, signal } = await started.promise
  const id = snapshot.rows[0].id
  view = render(build, 'home', () => actions.push('new'))
  host.update()
  select(id)
  assert.deepEqual(actions, [])
  mounted.resolve({ update: data => events.push(data), destroy: () => events.push('destroy') })
  await mounted.promise
  assert.deepEqual(events, [view.snapshot])
  select(id)
  view = render(build, 'home', () => actions.push('forbidden'), true)
  select(id)
  host.destroy()
  assert(signal.aborted)
  select(id)
  assert.deepEqual(actions, ['new'])
  assert.equal(events.at(-1), 'destroy')
})

test('an old or broken bundle falls back without disturbing a replacement view', async () => {
  for (const load of [
    async () => ({ supportsWorkspace: false, mountList: assert.fail }),
    async () => { throw new Error('missing resource') },
    async () => ({ supportsWorkspace: true, mountList: async () => { throw new Error('startup failed') } }),
  ]) {
    const failed = Promise.withResolvers()
    mountWorkspace({}, () => render(createWorkspace(), 'home', assert.fail), failed.resolve, { load })
    await failed.promise
  }
  const late = Promise.withResolvers()
  let fallbacks = 0
  const host = mountWorkspace({}, assert.fail, () => fallbacks++, { load: () => late.promise })
  host.destroy()
  late.resolve({ supportsWorkspace: true, mountList: assert.fail })
  await late.promise
  assert.equal(fallbacks, 0)
})

test('display labels hide URLs and credential-like strings', () => {
  assert.equal(displayName('  Backup  '), 'Backup')
  for (const name of ['https://example.invalid/private', 'user@example.invalid', 'x?key=value', 'token', 'a'.repeat(40), 'x\nExample', 'Private_Key', '']) {
    assert.equal(displayName(name), '—')
  }
})

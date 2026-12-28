import { expect, open, test } from 'nsh/test'
import { indexRows, matches } from './directory'
import { canSelect, type Workspace } from './workspace'

const rows = [
  { id: 'locked', name: 'Current node', group: 'Office', disabled: true },
  { id: 'a', name: 'Gateway', group: 'Office', detail: 'Singapore', latency: 52 },
  { id: 'b', name: 'Gateway', group: 'Travel', detail: 'Tokyo', latency: 11 },
]

test('search and filter without changing source order', () => {
  const index = indexRows(rows)
  expect(matches(index, '  sIngA ', 'Office', false).map(r => r.id)).toEqual(['a'])
  expect(matches(index, '', '', true).map(r => r.id)).toEqual(['b', 'a', 'locked'])
  expect(matches(index, '', '', false).map(r => r.id)).toEqual(['locked', 'a', 'b'])
})

test('sends only the selected id and keeps search across snapshots', async () => {
  const params = { title: 'Nodes', locale: 'en', selected: 'locked', rows }
  const app = await open('./App.tsx', { host: { params, handlers: { select: true } } })
  expect(app.texts()).toContain('Current')
  await app.press('Travel')
  await app.press('Gateway')
  expect(app.host.posts()).toEqual([{ name: 'select', data: { id: 'b' } }])
  await app.type('id:search', 'TOKYO')
  await app.host.send('snapshot', { ...params, rows: rows.slice(0, 2) })
  expect(app.texts()).toContain('No results')
  await app.host.send('snapshot', params)
  await app.press('Gateway')
  expect(app.host.posts().length).toBe(2)
})

test('looks up a row beyond the viewport by stable id', async () => {
  const rows = Array.from({length: 2000}, (_, i) => ({ id: 'node-' + i, name: 'Node ' + i }))
  const app = await open('./App.tsx', { host: { params: { title: 'Nodes', rows }, handlers: {select: true} } })
  expect(app.shows('Node 1999')).toBe(false)
  await app.type('id:search', '1999')
  await app.press('Node 1999')
  expect(app.host.posts()).toEqual([{ name: 'select', data: { id: 'node-1999' } }])
})


const home: Workspace = {
  mode: 'workspace', screen: 'home', title: 'Overview', locale: 'en',
  tabs: [{id: 'home', label: 'Home'}, {id: 'proxies', label: 'Proxies'}],
  active: 'home', rows: [],
  hero: { title: 'Offline', tone: 'neutral', detail: 'Local profile',
    action: {id: 'connect', label: 'Connect', primary: true} },
  stats: [{label: 'Upload', value: '12 KiB'}, {label: 'Download', value: '1 MiB'}],
  sections: [{title: 'Preferences', items: [
    {label: 'Mode', value: 'Automatic'}, {id: 'system', label: 'System proxy', checked: false},
    {id: 'reset', label: 'Reset', disabled: true, danger: true},
  ]}],
}

test('workspace exposes only live enabled choices', () => {
  expect(canSelect(home, 'system')).toBe(true)
  expect(canSelect(home, 'reset')).toBe(false)
  expect(canSelect(home, 'Automatic')).toBe(false)
  expect(canSelect(home, 'connect')).toBe(true)
  expect(canSelect({...home, hero: undefined}, 'connect')).toBe(false)
  expect(canSelect({...home, rows}, 'locked')).toBe(false)
})

test('one player updates connection, tabs and switches without losing controls on empty pages', async () => {
  const app = await open('./App.tsx', {host: {params: home, handlers: {select: true, ready: true}}})
  expect(app.host.posts()).toEqual([{name: 'ready', data: {version: 1}}])
  expect(app.texts()).toContain('Automatic')
  await app.press('Connect')
  await app.host.send('snapshot', {...home, hero: {title: 'Online', tone: 'good', action: { id: 'stop', label: 'Stop' }}})
  expect(app.texts()).toContain('Online')
  await app.press('Stop')
  await app.press('System proxy')
  await app.setViewport(1200, 740)
  await app.press('Proxies')
  expect(app.host.posts().slice(1).map(p => p.data)).toEqual([{id:'connect'}, {id:'stop'}, {id:'system'}, {id:'proxies'}])
})

test('workspace preserves query on telemetry, clears it on navigation and replaces stale actions', async () => {
  const nodes: Workspace = {mode:'workspace', screen:'proxies', title:'Gateways', rows, locale:'en',
    actions:[{id:'test',label:'Measure'}],back:{id:'back',label:'Back'}}
  const app = await open('./App.tsx', {host:{params:nodes,handlers:{select:true,ready:true}}})
  await app.type('id:search', 'Tokyo')
  await app.host.send('snapshot', {...nodes, actions:[{id:'cancel',label:'Cancel'}], rows:[...rows]})
  expect(app.shows('Measure')).toBe(false)
  await app.press('Cancel')
  await app.press('Gateway')
  await app.press('Back')
  await app.host.send('snapshot', {...nodes, screen:'profiles',rows: rows.slice(0,2)})
  expect(app.texts()).toContain('Current node')
  expect(app.host.posts().slice(1).map(p => p.data)).toEqual([{id:'cancel'},{id:'b'},{id:'back'}])
})

test('compact actions and tab handles follow the current host across resizes', async () => {
  const page: Workspace = {
    mode: 'workspace', title: '默认代理', screen: 'routing', rows,
    tabs: [{ id: 'opaque-1', label: '代理' }, { id: 'opaque-2', label: '订阅' }], active: 'opaque-1',
    back: { id: 'go', label: '返回' }, actions: [{ id: 'measure', label: '本组测速' }],
  }
  const app = await open('./App.tsx', { host: { params: page, handlers: { select: true, ready: true } } })
  await app.setViewport(390, 800)
  await app.press('本组测速')
  await app.type('id:search', 'Tokyo')
  await app.setViewport(320, 640)
  await app.host.send('snapshot', {
    ...page, tabs: [{ id: 'new-1', label: '订阅' }], actions: [{ id: 'cancel', label: '取消' }],
  })
  expect(app.shows('本组测速')).toBe(false)
  await app.press('取消')
  await app.press('Gateway')
  await app.setViewport(1100, 740)
  await app.press('订阅')
  expect(app.host.posts().slice(1).map(post => post.data)).toEqual([
    { id: 'measure' }, { id: 'cancel' }, { id: 'b' }, { id: 'new-1' },
  ])
})

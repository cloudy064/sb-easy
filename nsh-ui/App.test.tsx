import { expect, open, test } from 'nsh/test'
import { indexRows, matches } from './directory'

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

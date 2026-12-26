// This is a display model. Only the host knows how to apply an action to an ID.
export type Row = {
  id: string
  name: string
  detail?: string
  group?: string
  latency?: number | null
  disabled?: boolean
}
export type Snapshot = {
  title: string
  locale?: 'en' | 'zh'
  action?: string
  selected?: string
  rows: Row[]
}

export function indexRows(rows: Row[]) {
  const groups = new Set<string>()
  let hasLatency = false
  const items = rows.map(row => {
    if (row.group) groups.add(row.group)
    if (row.latency != null) hasLatency = true
    const subtitle = [row.group, row.detail].filter(Boolean).join(' · ')
    return { ...row, subtitle, search: (row.name + ' ' + subtitle).toLowerCase() }
  })
  return { items, groups: ['', ...groups], hasLatency }
}

export function matches(index: ReturnType<typeof indexRows>, query: string, group: string, sort: boolean) {
  const needle = query.trim().toLowerCase()
  const scoped = group && index.groups.includes(group)
  const rows = needle || scoped
    ? index.items.filter(row => (!scoped || row.group === group) && row.search.includes(needle))
    : index.items
  if (!sort || !index.hasLatency) return rows
  return [...rows].sort((a, b) => (a.latency ?? Infinity) - (b.latency ?? Infinity))
}

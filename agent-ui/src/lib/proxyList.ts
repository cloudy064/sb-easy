import type { ClashProxy } from './types'

type Group = ClashProxy & { all: string[] }
type Proxies = Record<string, ClashProxy>

// A node may appear in many groups. Normalize it once per API response.
export function indexGroups(proxies: Proxies) {
  const rows = Object.entries(proxies)
  const search = new Map(rows.map(([name, proxy]) => [name, (name + ' ' + proxy?.type).toLowerCase()]))
  const groups = rows.filter((entry): entry is [string, Group] => Array.isArray(entry[1]?.all))
  return (query: string) => groups.map(([name, group]) => {
    const nodes = !query || search.get(name)?.includes(query)
      ? group.all
      : group.all.filter(node => (search.get(node) ?? node.toLowerCase()).includes(query))
    return { name, group, nodes }
  }).filter(item => !query || item.nodes.length)
}

export function latestDelay(proxy?: ClashProxy) {
  const history = proxy?.history ?? []
  const delay = Number(history[history.length - 1]?.delay)
  return Number.isFinite(delay) && delay > 0 ? Math.round(delay) : null
}

export function proxySnapshot(name: string, group: Group, proxies: Proxies, disabled: boolean) {
  return {
    title: name,
    action: '切换',
    selected: group.now,
    rows: [...new Set(group.all)].map(id => ({
      id,
      name: id,
      group: proxies[id]?.type || '未知协议',
      latency: latestDelay(proxies[id]),
      disabled: disabled || id === group.now,
    })),
  }
}

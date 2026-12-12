import type { SiteCheck } from './diagnosis'
import type { ProxyPayload } from './types'

export function targetUrl(input: string) {
  const value = input.trim()
  const target = new URL(value.includes('://') ? value : 'https://' + value)
  if (!['http:', 'https:'].includes(target.protocol) || target.username || target.password)
    throw new Error('请输入不含账号和密码的 HTTP 或 HTTPS 网址。')
  target.search = target.hash = ''
  return target
}

export function probeGroups(payload: ProxyPayload) {
  if (payload.error) return []
  const proxies = payload.proxies ?? {}
  const groups: {name: string, nodes: string[], members: string[], current?: string, manual: boolean}[] = []
  for (const [name, group] of Object.entries(proxies)) {
    if (!['Selector', 'URLTest'].includes(group.type ?? '') || !Array.isArray(group.all)) continue
    const nodes = [...new Set(group.all)].filter(member => {
      const node = Object.prototype.hasOwnProperty.call(proxies, member) ? proxies[member] : null
      return !!node?.type && !node.all && !/^(direct|reject|block|dns|wireguard|tailscale)$/i.test(node.type)
    })
    if (nodes.length) groups.push({ name, nodes, members: group.all, current: group.now, manual: group.type === 'Selector' })
  }
  return groups
}

export function accepted(sample: SiteCheck) {
  return sample.status != null && sample.status >= 200 && sample.status < 300
}

export function quality(samples: SiteCheck[]) {
  const recent = samples.slice(-10)
  const times = recent.filter(accepted).map(s => s.elapsed_ms)
  const total = times.reduce((a,b) => a+b, 0)
  const spread = times.length ? Math.max(...times) - Math.min(...times) : 0
  // Integer numerator keeps half-point rounding identical on all clients.
  const points = 120000 * times.length + 25 * Math.max(0, 2000 * times.length - total)
    + 30 * times.length * Math.max(0, 1000 - spread)
  return { score: recent.length ? Math.round(points / (2000 * recent.length)) : null,
    count: recent.length, successes: times.length }
}

export function rank(samples: Map<string, SiteCheck[]>) {
  return Array.from(samples, ([name, history]) => {
    const last = history[history.length - 1]
    return { name, last, ok: accepted(last), ...quality(history) }
  }).sort((a,b) => Number(b.ok) - Number(a.ok) || (b.score ?? 0) - (a.score ?? 0)
    || a.last.elapsed_ms - b.last.elapsed_ms || a.name.localeCompare(b.name))
}

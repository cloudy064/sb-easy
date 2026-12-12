export type TrafficSource = 'connections' | 'domains'
export type TrafficDimension = 'outbound' | 'destination' | 'application'

export interface TrafficGroup {
  label: string | null
  connections: number | null
  upload: number | null
  download: number | null
  total: number | null
}

function text(value: unknown) {
  return typeof value === 'string' ? value.trim() : ''
}

function counter(value: unknown): number | null {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : null
}

// An absent counter prevents a full total. Do not show a partial sum as exact.
function sum(a: number | null, b: number | null): number | null {
  return a === null || b === null ? null : counter(a + b)
}

function record(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value)
}

function applicationName(source: Record<string, unknown>) {
  // Keep local install directories out of the application list.
  const name = text(source.packageName) || text(source.package_name) || text(source.processName) ||
    text(source.process) || text(source.processPath) || text(source.process_path) || text(source.app)
  return name.split(/[\\/]/).pop() || ''
}

// Aggregate one snapshot only. Domain statistics may already include closed
// connections, so they must never be added to active connection counters.
export function trafficGroups(records: unknown[], source: TrafficSource, dimension: TrafficDimension) {
  const groups = new Map<string | null, TrafficGroup>()
  const active = source === 'connections'
  for (const entry of records) {
    if (!record(entry)) continue
    const meta = record(entry.metadata) ? entry.metadata : {}
    const chain = active ? entry.chains : entry.chain
    let label: string
    if (dimension === 'destination') {
      const host = active ? text(meta.host) || text(meta.destinationIP) : text(entry.domain)
      label = host.toLowerCase().replace(/\.+$/, '')
      if (label === 'unknown') label = ''
    } else if (dimension === 'application') {
      label = applicationName(meta) || applicationName(entry)
    } else {
      // Clash returns the terminal outbound first. Domain reports expose
      // their own outbound field and need not use the same chain ordering.
      label = text(entry.outbound) || (active && Array.isArray(chain) ? text(chain[0]) : '')
    }
    const key = label || null
    const row = groups.get(key) ?? { label: key, connections: 0, upload: 0, download: 0, total: 0 }
    row.connections = sum(row.connections, active ? 1 : counter(entry.connection_count))
    row.upload = sum(row.upload, counter(active ? entry.upload : entry.uplink_total))
    row.download = sum(row.download, counter(active ? entry.download : entry.downlink_total))
    row.total = sum(row.upload, row.download)
    groups.set(key, row)
  }
  return [...groups.values()].sort((a, b) => (b.total ?? -1) - (a.total ?? -1) ||
    (b.connections ?? -1) - (a.connections ?? -1) || (a.label ?? '').localeCompare(b.label ?? ''))
}

export interface TrafficSample {
  at: number
  samples: number
  up_average: number
  down_average: number
  up_bytes: number
  down_bytes: number
  connections_max: number
  counter_resets: number
}

export const baselineLength = 6
export const spikeMultiplier = 3
export const spikeMinIncrease = 64 * 1024

interface Comparison {
  at: number
  rate: number
  baseline: number
  spike: boolean
}

// Compare only completed, contiguous time buckets. Empty gaps, partial buckets
// and reset counters are not valid zero-valued samples.
export function findTrafficSpikes(rows: TrafficSample[], step: number, end: number) {
  const spikes: Comparison[] = []
  const recent: number[] = []
  const lastClosed = Math.floor(end / step) * step - step
  let last: Comparison | null = null
  let previous: number | undefined
  for (const row of rows) {
    if (row.at > lastClosed) continue
    if (previous === undefined || previous + step !== row.at) recent.length = 0
    previous = row.at
    const rate = row.up_average + row.down_average
    if (!counter(row.samples) || row.counter_resets !== 0 || !Number.isFinite(row.up_average) ||
        !Number.isFinite(row.down_average) || !Number.isFinite(rate) ||
        row.up_average < 0 || row.down_average < 0 || row.at % step !== 0) {
      recent.length = 0
      continue
    }
    if (recent.length === baselineLength) {
      const sorted = [...recent].sort((a, b) => a - b)
      const middle = sorted.length / 2
      const baseline = (sorted[middle - 1] + sorted[middle]) / 2
      const spike = rate >= baseline * spikeMultiplier && rate >= baseline + spikeMinIncrease
      const point = { at: row.at, rate, baseline, spike }
      if (spike) spikes.push(point)
      if (row.at === lastClosed) last = point
      recent.shift()
    }
    recent.push(rate)
  }
  return { last, spikes, contiguous: previous === lastClosed ? recent.length : 0 }
}

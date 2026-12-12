import client from '../api/client'
import { decryptArchive, encryptArchive, type SecureEnvelope } from './secureArchive'
import { batchPatch, changes, overlay, sameVersion, type DeviceState, type Revision, type Settings } from './configChanges'

export interface Item {
  id: string
  name: string
  before: DeviceState
  patch: Settings
  paths: string[]
  sent?: DeviceState
  batch?: number
  rolledBack?: DeviceState
  failed?: string
}

const endpoint = '/auth/preferences/web-rollout-v1'
export interface Slot { revision: number; envelope?: SecureEnvelope | null }

export async function readSlot(signal: AbortSignal): Promise<Slot> {
  try { return (await client.get<Slot>(endpoint, { signal })).data }
  catch (e: any) {
    if (e.response?.status !== 404) throw e
    return { revision: 0 }
  }
}

const options = (slot: Slot, signal: AbortSignal) => ({ signal, headers: { 'If-Match': '"' + slot.revision + '"' } })

export async function clearSlot(slot: Slot, signal: AbortSignal): Promise<Slot> {
  const { data } = await client.delete(endpoint, options(slot, signal))
  return { revision: data.revision }
}

function version({ base_version, patch_version, etag }: DeviceState): Revision {
  return { base_version, patch_version, etag }
}

// Store just the requested change and revision identifiers. Fetch administrative
// settings, originals and current values again under the current user's access.
export async function checkpoint(slot: Slot, key: string, input: string, size: number, items: Item[], signal: AbortSignal) {
  const rows = items.map(r => ({
    id: r.id, before: version(r.before), batch: r.batch,
    sent: r.sent && version(r.sent), rolledBack: r.rolledBack && version(r.rolledBack),
  }))
  const envelope = await encryptArchive({ format: 'sb-easy.rollout.v1', rows, input, size }, key)
  const { data } = await client.put(endpoint, envelope, options(slot, signal))
  return { revision: data.revision, envelope }
}

export function item(id: string, name: string, before: DeviceState, delta: Settings): Item {
  const patch = overlay(before.patch, delta)
  return { id, name, before, patch, paths: changes(before.patch, patch).map(c => c.path) }
}

interface SavedRow { id: string; before: Revision; sent?: Revision; rolledBack?: Revision; batch?: number }
interface Snapshot { format: string; input: string; size: number; rows: SavedRow[] }

async function original(id: string, revision: Revision, live: DeviceState, signal: AbortSignal) {
  const path = '/hosts/' + encodeURIComponent(id) + '/config-history'
  const { data } = await client.get<{id: number; version: number}[]>(path, { signal })
  const entry = data.find(e => e.version === revision.patch_version)
  if (!entry) throw new Error('Revision missing')
  const archived = (await client.get(path, { params: {id:entry.id}, signal })).data
  if (archived.version !== revision.patch_version) throw new Error('Revision mismatch')
  return { ...live, ...revision, patch: archived.patch }
}

export async function resume(envelope: SecureEnvelope, key: string, eligible: Map<string,string>,
  load: (id: string) => Promise<DeviceState>, signal: AbortSignal) {
  const saved = await decryptArchive(envelope, key) as Snapshot
  if (saved.format !== 'sb-easy.rollout.v1' || ![1,3,5,10].includes(saved.size)
    || !Array.isArray(saved.rows) || !saved.rows.length || saved.rows.length > eligible.size
    || new Set(saved.rows.map(r => r.id)).size !== saved.rows.length) throw new Error('Invalid rollout')
  const delta = batchPatch(saved.input)
  const items: Item[] = []
  for (const row of saved.rows) {
    if (!eligible.has(row.id) || !!row.sent !== !!row.batch || (row.rolledBack && !row.sent)
        || (row.batch && (!Number.isSafeInteger(row.batch) || row.batch < 1))) throw new Error('Invalid device')
    const live = await load(row.id)
    if (!sameVersion(live, row.rolledBack ?? row.sent ?? row.before)) throw new Error('Revision changed')
    const before = row.sent ? await original(row.id, row.before, live, signal) : live
    const restored = item(row.id, eligible.get(row.id)!, before, delta)
    if (row.sent) {
      if (changes(row.rolledBack ? before.patch : restored.patch, live.patch).length) throw new Error('Patch mismatch')
      restored.batch = row.batch
      restored.sent = { ...live, ...row.sent, patch: restored.patch }
      if (row.rolledBack) restored.rolledBack = live
    }
    items.push(restored)
  }
  return { items, size: saved.size, input: saved.input }
}

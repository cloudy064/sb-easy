import type { ConfigProfile } from '../types'

export type Settings = Record<string, unknown>
export interface DeviceState {
  base_version: number
  patch_version: number
  patch: Settings
  agent_settings: Settings
  agent_settings_initialized?: boolean
  etag: string
}

export function devicePath(id: string) {
  return '/hosts/' + encodeURIComponent(id) + '/config-state'
}

export function profileFields(profile: ConfigProfile) {
  const { name, mode, rule_script, rule_script_enabled, template } = profile
  return { name, mode, rule_script: rule_script || '', rule_script_enabled: !!rule_script_enabled,
    template: typeof template === 'string' ? JSON.parse(template) : template }
}

function object(value: unknown): value is Settings {
  return !!value && typeof value === 'object' && !Array.isArray(value)
}

export function overlay(previous: Settings, change: Settings): Settings {
  // Compose device patches, not effective configs. A null is a deletion
  // instruction for the inherited document and must remain in the patch.
  const result = { ...previous }
  for (const [key, value] of Object.entries(change)) {
    if (['__proto__', 'constructor', 'prototype'].includes(key)) throw new Error('Invalid key')
    const prior = previous[key]
    result[key] = object(value) ? overlay(object(prior) ? prior : {}, value) : value
  }
  return result
}

export function batchPatch(input: string) {
  const value: unknown = JSON.parse(input)
  if (!object(value) || !Object.keys(value).length ||
      Object.keys(value).some(k => !['log', 'route', 'dns'].includes(k) || !object(value[k])))
    throw new Error('Expected log, route or dns')
  return value
}

export function deviceWrite(current: DeviceState, patch: Settings, settings = current.agent_settings) {
  return { base_version: current.base_version, patch_version: current.patch_version, patch, agent_settings: settings }
}

export type Revision = Pick<DeviceState, 'base_version' | 'patch_version' | 'etag'>

export function sameVersion(a: Revision, b: Revision) {
  return a.base_version === b.base_version && a.patch_version === b.patch_version && a.etag === b.etag
}

export interface Change { path: string; kind: 'add' | 'remove' | 'edit'; before: string; after: string }
export function changes(before: Settings, after: Settings): Change[] {
  const rows: Change[] = []
  function describe(path: string, value: unknown) {
    if (value === undefined) return '—'
    if (Array.isArray(value)) return '[' + value.length + ']'
    if (object(value)) return '{…}'
    if (typeof value === 'boolean' || value === null) return String(value)
    // Reveal only known non-secret scalar values in the summary.
    return /^(template\.|patch\.)?(log\.(level|timestamp)|mode|rule_script_enabled|dns\.strategy)$/.test(path) ? String(value) : '•••'
  }
  function walk(a: unknown, b: unknown, path: string) {
    if (a === b) return
    if (object(a) && object(b)) {
      for (const key of new Set([...Object.keys(a), ...Object.keys(b)])) {
        const read = (value: Settings) => Object.prototype.hasOwnProperty.call(value, key) ? value[key] : undefined
        walk(read(a), read(b), path ? path + '.' + key : key)
      }
    } else if (JSON.stringify(a) !== JSON.stringify(b)) {
      rows.push({ path, kind: a === undefined ? 'add' : b === undefined ? 'remove' : 'edit',
        before: describe(path, a), after: describe(path, b) })
    }
  }
  walk(before, after, '')
  return rows
}

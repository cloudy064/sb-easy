import type { Snapshot } from './directory'

// Data crosses the boundary in one direction, opaque choices in the other.
// The host retains its credentials, editor drafts, permissions and controller.
export type Action = {
  id: string
  label: string
  disabled?: boolean
  primary?: boolean
  danger?: boolean
}

export type Item = {
  id?: string
  label: string
  detail?: string
  value?: string
  checked?: boolean
  disabled?: boolean
  danger?: boolean
}

export type Workspace = Snapshot & {
  mode: 'workspace'
  screen: string
  subtitle?: string
  tabs?: Action[]
  active?: string
  back?: Action
  hero?: {
    title: string
    detail?: string
    tone?: 'good' | 'busy' | 'bad' | 'neutral'
    action?: Action
  }
  stats?: { label: string; value: string }[]
  actions?: Action[]
  sections?: { title?: string; items: Item[] }[]
  searchable?: boolean
  empty?: string
}

export function canSelect(data: Workspace, id: string) {
  const matches = (item?: { id?: string; disabled?: boolean }) =>
    !!item && item.id === id && !item.disabled
  return !!id && (matches(data.back) || matches(data.hero?.action) ||
    data.tabs?.some(matches) || data.actions?.some(matches) ||
    data.sections?.some(section => section.items.some(matches)) || data.rows.some(matches))
}

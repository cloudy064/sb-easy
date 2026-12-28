// Only display fields cross the frame boundary. API identifiers and handlers
// stay in the authenticated host and are discarded when a control disappears.
import type { Action, Item, Workspace } from '../../nsh-ui/workspace'
import type { Row } from '../../nsh-ui/directory'

type ActionOptions = Omit<Action, 'id' | 'label'>
type ItemOptions = Omit<Item, 'id' | 'label'>
type RowOptions = Omit<Row, 'id' | 'name'>

// Route components describe the body. The authenticated shell supplies
// navigation, locale, and defaults before sending the NSH document.
export type Page = Omit<Workspace, 'mode' | 'locale' | 'tabs' | 'active' | 'title' | 'rows'>
  & Partial<Pick<Workspace, 'title' | 'rows'>>
type Snapshot = Workspace & Required<Pick<Workspace, 'locale' | 'tabs'>>
type Run = () => unknown
export interface Controls {
  action(key: string, label: string, run: Run, options?: ActionOptions): Action
  item(key: string, label: string, run: Run, options?: ItemOptions): Item
  row(key: string, name: string, run: Run, options?: RowOptions): Row
}
interface View {
  snapshot: Snapshot
  select(id: string): void
}

export function displayName(name: string | undefined | null, fallback = '—') {
  const value = typeof name === 'string' ? name.trim() : ''
  if (!value || /:\/\/|@|[?&=]|\b(?:bearer|authorization|cookie|token|password|secret|private[_-]?key)\b|[a-z\d_+-]{32,}|[\p{Cc}\p{Cf}]/iu.test(value)) return fallback
  return value.slice(0, 120)
}

export function createWorkspace() {
  let sequence = 0
  let previous = new Map<string, string>()
  let scope = ''
  return (screen: string, render: (controls: Controls) => Snapshot): View => {
    const ids = new Map<string, string>()
    const allowed = new Map<string, Run>()
    function register(key: string, run: Run, disabled?: boolean) {
      if (ids.has(key)) throw new Error('Duplicate workspace control')
      const id = (screen === scope && previous.get(key)) || 'w' + ++sequence
      ids.set(key, id)
      if (!disabled) allowed.set(id, run)
      return id
    }
    const snapshot = render({
      action: (key, label, run, options) => ({ id: register(key, run, options?.disabled), label, ...options }),
      item: (key, label, run, options) => ({ id: register(key, run, options?.disabled), label, ...options }),
      row: (key, name, run, options) => ({ id: register(key, run, options?.disabled), name, ...options }),
    })
    if (snapshot.sections) snapshot.sections = snapshot.sections.filter(section => section.items.length)
    previous = ids
    scope = screen
    return { snapshot, select(id) { if (ids === previous) allowed.get(id)?.() } }
  }
}

interface Handle { update(snapshot: Snapshot): void; destroy(): void }
interface Host {
  supportsWorkspace?: boolean
  mountList(element: HTMLElement, snapshot: Snapshot, select: (id: string) => void, signal: AbortSignal, onFind?: Run): Promise<Handle>
}

async function loadHost(): Promise<Host> {
  const url = '/nsh/host.js'
  return import(/* @vite-ignore */ url)
}

// Keep a single frame for navigation. Permission, telemetry and pending state
// can all change while the WASM runtime starts, so always dispatch via latest.
export function mountWorkspace(element: HTMLElement, latest: () => View, fallback: Run,
  { load = loadHost, onFind }: { load?: typeof loadHost; onFind?: Run } = {}) {
  const controller = new AbortController()
  const { signal } = controller
  let handle: Handle | undefined
  function destroy() {
    controller.abort()
    handle?.destroy()
    handle = undefined
  }
  function fail() {
    if (signal.aborted) return
    destroy()
    fallback()
  }
  function update() {
    try { handle?.update(latest().snapshot) } catch { fail() }
  }
  async function start() {
    const host = await load()
    if (signal.aborted) return
    if (!host.supportsWorkspace) return fail()
    const view = latest()
    const ready = await host.mountList(element, view.snapshot, id => {
      if (!signal.aborted && handle) latest().select(id)
    }, signal, onFind)
    if (signal.aborted) return ready.destroy()
    handle = ready
    if (view !== latest()) update()
  }
  void start().catch(fail)
  return { update, destroy }
}

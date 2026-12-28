import { getContext, setContext } from 'svelte'
import { writable } from 'svelte/store'
import type { Controls, Page } from '../../shared/web/workspace'

const key = Symbol('workspace')
type Render = (ui: Controls) => Page

export function provideWorkspace() {
  const visible = writable<boolean>(!!import.meta.env.SB_EASY_NSH && !new URLSearchParams(location.search).has('classic'))
  const render = writable<Render | undefined>()
  const classic = () => visible.set(false)
  const context = { visible, classic, render, publish: (builder: Render) => render.set(builder) }
  setContext(key, context)
  return context
}

export function useWorkspace() {
  return getContext<ReturnType<typeof provideWorkspace>>(key)
}

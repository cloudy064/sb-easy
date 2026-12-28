import { inject, onBeforeUnmount, provide, shallowRef, type Ref, type InjectionKey } from 'vue'
import { useRoute } from 'vue-router'
import type { Controls, Page } from '../../../shared/web/workspace'

export { displayName } from '../../../shared/web/workspace'

type Render = (ui: Controls, classic: () => void, text: (zh: string, en: string) => string) => Page
type Registration = { path: string; render: Render }
const key: InjectionKey<(page: Registration) => () => void> = Symbol('workspace')

// Keep the route component (including its polling, dialogs and drafts) alive.
// Render a second, credential-free projection from the exact same stores.
const visibility: InjectionKey<Ref<boolean>> = Symbol('workspace-visible')
export function useWorkspaceVisible() { return inject(visibility, undefined) }

export function provideWorkspace(active: Ref<boolean>) {
  provide(visibility, active)
  const current = shallowRef<Registration>()
  provide(key, page => {
    current.value = page
    return () => { if (current.value === page) current.value = undefined }
  })
  return current
}

export function useWorkspace(render: Render) {
  const register = inject(key, undefined)
  const path = useRoute().path
  if (register) onBeforeUnmount(register({ path, render }))
}

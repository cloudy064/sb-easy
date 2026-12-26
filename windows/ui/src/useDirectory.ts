import { ref, watch } from 'vue'

export interface DirectorySnapshot {
  title: string
  selected?: string
  action: string
  rows: Array<{ id: string; name: string; detail: string; group: string; disabled?: boolean; latency?: number | null }>
}

// The tray serves a random local port. Keep the choice for this tab, just
// like its session, so returning to a page restores the same list mode.
const key = 'sb-easy-compact-nodes'
const available = import.meta.env.SB_EASY_NSH
function preferred() {
  try { return available && sessionStorage.getItem(key) === '1' }
  catch { return false }
}
const compact = ref(preferred())
watch(compact, enabled => {
  try { sessionStorage.setItem(key, enabled ? '1' : '0') }
  catch { /* In-memory navigation still works without browser storage. */ }
})

export function useDirectory() {
  const failed = ref(false)
  function toggle() {
    failed.value = false
    compact.value = !compact.value
  }
  function fallback() {
    failed.value = true
    compact.value = false
  }
  return { available, compact, failed, toggle, fallback }
}

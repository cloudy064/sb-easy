import { watch } from 'vue'

// A watcher owns the timer and request, even if the view closes during its first load.
export function usePolling(
  intervalMs: number,
  refresh: (initial: boolean, signal: AbortSignal) => Promise<void>,
  enabled = () => true,
) {
  let refreshNow: (() => Promise<void>) | undefined
  watch(enabled, (active, _, onCleanup) => {
    if (!active) return
    const controller = new AbortController()
    let busy = false
    async function run(initial: boolean) {
      if (busy || (!initial && document.hidden)) return
      busy = true
      try {
        await refresh(initial, controller.signal)
      } finally {
        busy = false
      }
    }
    refreshNow = () => run(false)
    const timer = setInterval(refreshNow, intervalMs)
    onCleanup(() => {
      refreshNow = undefined
      clearInterval(timer)
      controller.abort()
    })
    void run(true)
  }, { immediate: true })
  return () => refreshNow?.()
}

<script lang="ts">
  import { onMount } from 'svelte'
  import type { proxySnapshot } from './lib/proxyList'

  type Snapshot = ReturnType<typeof proxySnapshot>
  type List = { update(data: Snapshot): void; destroy(): void }

  export let snapshot: Snapshot
  export let select: (name: string) => void
  export let fallback: () => void
  let container: HTMLDivElement
  let list: List | undefined

  $: if (list) {
    try { list.update(snapshot) } catch { fallback() }
  }

  onMount(() => {
    const controller = new AbortController()
    const { signal } = controller
    async function open() {
      try {
        const url = '/nsh/host.js'
        const { mountList } = await import(/* @vite-ignore */ url)
        if (signal.aborted) return
        const instance: List = await mountList(container, snapshot, (id: string) => {
          if (!signal.aborted) select(id)
        }, signal)
        if (signal.aborted) instance.destroy()
        else list = instance
      } catch {
        if (!signal.aborted) fallback()
      }
    }
    void open()
    return () => { controller.abort(); list?.destroy() }
  })
</script>

<div bind:this={container} aria-busy={!list}></div>

<style>
  div { height: clamp(400px, 60dvh, 780px); margin-top: 12px; overflow: hidden; border-radius: 12px; }
</style>

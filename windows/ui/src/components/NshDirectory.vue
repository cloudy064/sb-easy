<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref, watch } from 'vue'
import type { DirectorySnapshot } from '../useDirectory'

const props = defineProps<{ snapshot: DirectorySnapshot }>()
const emit = defineEmits<{ choose: [id: string]; fallback: [] }>()
type List = { update(data: DirectorySnapshot): void; destroy(): void }
const container = ref<HTMLElement>()
const loading = ref(true)
let list: List | undefined
const controller = new AbortController()
const { signal } = controller

function choose(id: string) {
  if (!signal.aborted) emit('choose', id)
}
onMounted(async () => {
  try {
    const url = '/nsh/host.js'
    const { mountList } = await import(/* @vite-ignore */ url)
    if (signal.aborted) return
    const initial = props.snapshot
    const instance: List = await mountList(container.value, initial, choose, signal)
    if (signal.aborted) { instance.destroy(); return }
    list = instance
    loading.value = false
    if (props.snapshot !== initial) list.update(props.snapshot)
  } catch {
    if (!signal.aborted) emit('fallback')
  }
})
watch(() => props.snapshot, data => {
  try { list?.update(data) } catch { emit('fallback') }
})
onBeforeUnmount(() => { controller.abort(); list?.destroy() })
</script>

<template>
  <div ref="container" :aria-busy="loading" class="directory"></div>
</template>

<style scoped>
.directory { height: clamp(400px, 60vh, 780px); margin-top: 12px; border-radius: 12px; overflow: hidden; }
</style>

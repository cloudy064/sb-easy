<template>
  <div v-if="available" class="list-mode">
    <button class="btn-secondary btn-sm" type="button" :aria-pressed="compact" @click="compact = !compact">
      {{ compact ? text('返回标准列表', 'Standard list') : text('NSH 紧凑视图', 'NSH compact view') }}
    </button>
    <span v-if="compact && loading" role="status">{{ text('正在加载紧凑视图…', 'Loading compact view…') }}</span>
    <span v-else-if="failed" role="status">{{ text('紧凑视图加载失败，已恢复标准列表。', 'Compact view unavailable. Showing the standard list.') }}</span>
  </div>
  <div v-if="compact && !workspace" class="nsh-list" ref="container" :aria-busy="loading"></div>
  <slot v-else-if="!workspace" />
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useI18n } from '../composables/i18n'
import { useWorkspaceVisible } from '../composables/workspace'
import { useAuthStore } from '../stores/auth'

interface Snapshot {
  title: string
  locale: 'zh' | 'en'
  action: string
  rows: Array<{ id: string; name: string; detail: string; group: string; latency?: number | null }>
}
interface ListApp { update(value: Snapshot): void; destroy(): void }

// Resolve the display-only snapshot lazily. The regular view neither loads
// NSH nor copies large collections for an inactive view.
const props = defineProps<{ snapshot: () => Snapshot }>()
const emit = defineEmits<{ choose: [id: string] }>()
const { text } = useI18n()
const available = import.meta.env.SB_EASY_NSH
const preference = 'sb-easy-compact-list:' + useAuthStore().username
const workspace = useWorkspaceVisible()
const compact = ref(false)
try {
  compact.value = available && localStorage.getItem(preference) === 'yes'
} catch { /* Default to the standard list if preferences are inaccessible. */ }
watch(compact, value => {
  try {
    if (value) localStorage.setItem(preference, 'yes')
    else localStorage.removeItem(preference)
  } catch { /* The selection still works for this page. */ }
})
const loading = ref(false)
const failed = ref(false)
const container = ref<HTMLElement>()
const snapshot = computed(() => compact.value && !workspace?.value ? props.snapshot() : null)
let app: ListApp | undefined
function fallback() {
  failed.value = true
  compact.value = false
}

watch(container, async (el, _, onCleanup) => {
  if (!el) return
  const controller = new AbortController()
  const { signal } = controller
  failed.value = false
  loading.value = true
  onCleanup(() => {
    controller.abort()
    const current = app
    app = undefined
    current?.destroy()
  })
  try {
    const url = '/nsh/host.js'
    const { mountList } = await import(/* @vite-ignore */ url)
    const initial = snapshot.value
    if (signal.aborted || !initial) return
    const instance: ListApp = await mountList(el, initial, (id: string) => {
      if (!signal.aborted && compact.value) emit('choose', id)
    }, signal)
    if (signal.aborted) { instance.destroy(); return }
    app = instance
    loading.value = false
    if (snapshot.value && snapshot.value !== initial) app.update(snapshot.value)
  } catch {
    if (!signal.aborted) fallback()
  }
})

watch(snapshot, value => {
  if (!value || !app) return
  try { app.update(value) } catch { fallback() }
})
</script>

<style scoped>
.list-mode { display:flex; align-items:center; gap:.75rem; flex-wrap:wrap; margin-bottom:1rem }
.list-mode span { font-size:.8rem; color:var(--ink-muted) }
.nsh-list { width:100%; min-width:0; height:clamp(420px, 60vh, 900px); overflow:hidden; border:1px solid var(--paper-border); border-radius:var(--radius-sm) }
</style>

<template>
  <section class="receipts" aria-live="polite">
    <div v-if="expected && !compact" class="receipt">
      <strong>{{ tr('当前配置', 'Current configuration') }}</strong>
      <template v-if="!configError">
        <span class="badge" :class="'badge-' + stage[2]">{{ tr(stage[0], stage[1]) }}</span>
        <span v-if="host?.status_at" class="text-xs text-muted">{{ tr('设备上报', 'Reported') }} {{ new Date(host.status_at * 1000).toLocaleString() }}</span>
        <span v-if="state === 'failed'" class="problem">{{ deviceError(host?.last_error || '', locale) }}</span>
      </template>
      <span v-else class="problem">{{ tr('暂时无法确认生效状态', 'Cannot verify device status') }}</span>
    </div>
    <template v-if="!local">
      <div v-if="commandError" class="problem">{{ tr('无法获取执行结果', 'Cannot retrieve results') }}</div>
      <div v-else-if="focusId && !current" class="text-muted">{{ tr('等待设备回执，可在设备详情查看', 'Awaiting receipt. See device details.') }}</div>
      <div v-else-if="current" class="receipt">
        <strong>{{ label(current) }}</strong>
        <span class="badge" :class="'badge-' + commandState(current)[2]">{{ commandLabel(current) }}</span>
        <span class="text-xs text-muted">{{ time(current) }}</span>
        <span v-if="current.status === 'failed' && current.result" class="problem">{{ current.result }}</span>
      </div>
      <details v-if="!compact && commands.length > 1">
        <summary>{{ tr('最近操作', 'Recent operations') }} · {{ commands.length }}</summary>
        <div class="receipt" v-for="row in commands" :key="row.id">
          <span>{{ label(row) }}</span><span>{{ commandLabel(row) }}</span>
          <span class="text-xs text-muted">{{ time(row) }}</span>
          <span v-if="row.result">{{ row.result }}</span>
        </div>
      </details>
    </template>
  </section>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import client from '../api/client'
import { parseServerTimestamp } from '../api/time'
import { useI18n } from '../composables/i18n'
import { usePolling } from '../composables/polling'
import { deviceError, progress, stages, type DeviceReceipt } from '../lib/receipts'

interface Command {
  id: string
  command: 'reload' | 'restart'
  status: 'pending' | 'done' | 'failed'
  result: string | null
  created_at: string
  acked_at: string | null
}
const props = defineProps<{ hostId: string; expected?: string; focusId?: string; local?: boolean; compact?: boolean }>()
const { locale, t } = useI18n()
const tr = (zh: string, en: string) => locale.value === 'zh' ? zh : en
const host = ref<DeviceReceipt>()
const state = computed(() => progress(host.value, props.expected))
const stage = computed(() => stages[state.value])
const commands = ref<Command[]>([])
const current = computed(() => props.focusId ? commands.value.find(c => c.id === props.focusId) : commands.value[0])
const commandError = ref(false), configError = ref(false)
const label = (c: Command) => t(c.command === 'reload' ? 'hosts.reload' : 'hosts.restart')
const commandState = (c: Command) => ({
  done: ['执行成功', 'Completed', 'green'],
  pending: ['已排队，等待执行', 'Queued', 'blue'],
  failed: ['执行失败', 'Failed', 'red'],
}[c.status] ?? ['状态未知', 'Unknown', 'gray'])
function commandLabel(c: Command) {
  const [zh, en] = commandState(c)
  return tr(zh, en)
}
const time = (c: Command) => new Date(parseServerTimestamp(c.acked_at || c.created_at)).toLocaleString()

let next = 0
const refresh = usePolling(4000, async (_, signal) => {
  if (Date.now() < next) return
  const id = props.hostId
  const fetchConfig = async () => {
    if (!props.expected) return
    try {
      const { data } = await client.get<{ hosts: DeviceReceipt[] }>('/observability', { signal })
      host.value = data.hosts.find(h => h.host_id === id)
      configError.value = !host.value
    } catch { configError.value = true }
  }
  const fetchCommands = async () => {
    if (props.local) return
    try {
      const { data } = await client.get<Command[]>('/hosts/' + encodeURIComponent(id) + '/commands', { signal })
      commands.value = data.filter(c => ['reload', 'restart'].includes(c.command))
      commandError.value = false
    } catch { commandError.value = true }
  }
  const request = [props.focusId, props.expected]
  await Promise.all([fetchConfig(), fetchCommands()])
  if (signal.aborted || request[0] !== props.focusId || request[1] !== props.expected) return
  const pending = commands.value.some(c => c.status === 'pending') || (props.focusId && !current.value)
  next = props.compact && current.value && current.value.status !== 'pending' && !commandError.value
    ? Infinity : Date.now() + (pending || ['received', 'waiting', 'failed'].includes(state.value) ? 0 : 28000)
})
watch([() => props.focusId, () => props.expected], () => { next = 0; void refresh() })
</script>

<style scoped>
.receipts {font-size:.82rem; overflow-wrap:anywhere; margin-bottom:1rem}
.receipts:empty {display:none}
.receipt {display:flex; align-items:center; flex-wrap:wrap; gap:.35rem .75rem; padding:.4rem 0}
.problem {color:var(--danger, #b63c3c)}
summary {cursor:pointer; color:var(--ink-muted); font-size:.76rem}
</style>

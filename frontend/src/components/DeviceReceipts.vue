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
      <template v-else-if="current">
        <div v-for="row in shown" :key="row.id" class="receipt command">
          <strong>{{ label(row) }}</strong>
          <span class="badge" :class="'badge-' + commandStage(row)[2]">{{ tr(commandStage(row)[0], commandStage(row)[1]) }}</span>
          <span class="text-xs text-muted">{{ tr('创建', 'Created') }} {{ time(row.created_at) }}</span>
          <span v-if="row.dispatched_at && !compact" class="text-xs text-muted">{{ tr('下发', 'Sent') }} {{ time(row.dispatched_at) }}</span>
          <span v-if="row.acked_at" class="text-xs text-muted">{{ tr('回执', 'Receipt') }} {{ time(row.acked_at) }}</span>
          <span v-if="row.cancelled_at" class="text-xs text-muted">{{ tr('取消', 'Cancelled') }} {{ time(row.cancelled_at) }}</span>
          <span v-if="awaitingReceipt(row) && row.deadline_at" class="text-xs text-muted">
            {{ row.status === 'pending' ? tr('下发期限', 'Delivery deadline') : tr('等待回执至', 'Waiting until') }}
            {{ time(row.deadline_at) }}
          </span>
          <span v-if="row.status === 'unconfirmed'" class="text-xs">
            {{ tr('再次操作前，请先检查设备状态。', 'Check the device before sending another command.') }}
          </span>
          <span v-if="!compact" class="text-xs text-muted" :title="row.id">
            #{{ shortId(row.id) }}
            <template v-if="row.retry_of"> · {{ tr('重试自', 'Retry of') }} #{{ shortId(row.retry_of) }}</template>
            <template v-if="row.retry_id"> · {{ tr('已重试', 'Retried as') }} #{{ shortId(row.retry_id) }}</template>
          </span>
          <button v-if="commandAction(row, !!canOperate)" class="btn-ghost btn-xs" :disabled="busy" @click="act(row)">
            {{ row.status === 'pending' ? tr('取消下发', 'Cancel delivery') : tr('手动重试', 'Retry manually') }}
          </button>
          <span v-if="row.result && (!compact || row.status === 'failed')" class="message" :class="{ problem: row.status === 'failed' }">{{ row.result }}</span>
        </div>
        <button v-if="!compact && commands.length > 1" class="btn-ghost btn-xs" :aria-expanded="expanded" @click="expanded = !expanded">
          {{ expanded ? tr('收起历史', 'Collapse history') : tr('最近操作', 'Recent operations') }} · {{ commands.length }}
        </button>
      </template>
      <div v-else-if="focusId" class="text-muted">{{ tr('未找到该命令，请查看设备详情。', 'Command unavailable. See device details.') }}</div>
      <div v-if="notice" class="problem" role="alert">{{ notice }}</div>
    </template>
  </section>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import client from '../api/client'
import { parseServerTimestamp } from '../api/time'
import { useI18n } from '../composables/i18n'
import { usePolling } from '../composables/polling'
import { isAxiosError } from 'axios'
import { awaitingReceipt, commandAction, commandStage, deviceError, progress, stages, type DeviceReceipt, type HostCommand } from '../lib/receipts'

const props = defineProps<{ hostId: string; hostName?: string; canOperate?: boolean; expected?: string; focusId?: string; local?: boolean; compact?: boolean }>()
const emit = defineEmits<{ queued: [id: string] }>()
const { locale, t } = useI18n()
const tr = (zh: string, en: string) => locale.value === 'zh' ? zh : en
const host = ref<DeviceReceipt>()
const state = computed(() => progress(host.value, props.expected))
const stage = computed(() => stages[state.value])
const commands = ref<HostCommand[]>([])
const current = computed(() => commands.value.find(c => c.id === props.focusId) ?? commands.value[0])
const expanded = ref(false)
const shown = computed(() => !props.compact && expanded.value ? commands.value : current.value ? [current.value] : [])
const commandError = ref(false), configError = ref(false)
const label = (c: HostCommand) => t(c.command === 'reload' ? 'hosts.reload' : 'hosts.restart')
const time = (value: string) => new Date(parseServerTimestamp(value)).toLocaleString()
const shortId = (id: string) => id.slice(0, 8)
const busy = ref(false), notice = ref('')
let requestId = 0

async function fetchCommands(signal?: AbortSignal) {
  if (props.local) return
  const serial = ++requestId
  try {
    const { data } = await client.get<HostCommand[]>('/hosts/' + encodeURIComponent(props.hostId) + '/commands', { signal })
    if (signal?.aborted || serial !== requestId) return
    commands.value = data.filter(c => ['reload', 'restart'].includes(c.command))
    commandError.value = false
  } catch {
    if (!signal?.aborted && serial === requestId) commandError.value = true
  }
}

async function act(row: HostCommand) {
  const action = commandAction(row, !!props.canOperate)
  if (!action || busy.value || props.local) return
  const target = props.hostName || props.hostId
  const name = label(row)
  const description = target + ' · ' + name + ' · #' + shortId(row.id) + '\n'
  const question = action === 'cancel'
    ? tr('确认取消这条尚未下发的命令？', 'Cancel this queued command?')
    : tr('确认重新下发一次？将新增一条命令，设备连接可能短暂中断。', 'Send a new command? Connectivity may be interrupted briefly.')
  if (!window.confirm(description + question)) return
  busy.value = true
  notice.value = ''
  try {
    const path = '/hosts/' + encodeURIComponent(props.hostId) + '/commands/' + encodeURIComponent(row.id)
    const { data } = await client.post(path + '/' + action, {})
    if (action === 'retry') emit('queued', data.id)
  } catch (error) {
    const code = isAxiosError(error) ? error.response?.status : undefined
    notice.value = code === 409 ? tr('命令状态已变化，或同类命令正在处理。请查看最新记录。', 'State changed or a similar command is active. Check the latest record.')
      : code === 403 ? tr('没有操作此设备的权限。', 'You cannot operate this device.')
      : tr('本次操作结果未知。请先查看记录，避免重复操作。', 'Outcome unknown. Check history before trying again.')
  } finally {
    await fetchCommands()
    busy.value = false
    next = 0
  }
}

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
  const request = [props.focusId, props.expected]
  await Promise.all([fetchConfig(), fetchCommands(signal)])
  if (signal.aborted || request[0] !== props.focusId || request[1] !== props.expected) return
  const pending = commands.value.some(awaitingReceipt)
  next = props.compact && current.value && !awaitingReceipt(current.value) && current.value.status !== 'unconfirmed' && !commandError.value
    ? Infinity : Date.now() + (pending || ['received', 'waiting', 'failed'].includes(state.value) ? 0 : 28000)
})
watch([() => props.focusId, () => props.expected], ([focus], [previous]) => {
  if (focus !== previous) {
    // Never display an old command's actions as the newly queued one.
    ++requestId
    commands.value = []
    expanded.value = false
  }
  next = 0
  notice.value = ''
  void refresh()
})
</script>

<style scoped>
.receipts {font-size:.82rem; overflow-wrap:anywhere; margin-bottom:1rem}
.receipts:empty {display:none}
.receipt {display:flex; align-items:center; flex-wrap:wrap; gap:.35rem .75rem; padding:.4rem 0}
.problem {color:var(--danger, #b63c3c)}
.command + .command {border-top:1px solid var(--paper-border)}
.message {flex-basis:100%; white-space:pre-wrap; max-height:7rem; overflow:auto}
</style>

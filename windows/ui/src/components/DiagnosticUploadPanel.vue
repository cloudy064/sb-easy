<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { BridgeError, type NativeBridge } from '../lib/bridge'
import { panelProtocol, type DiagnosticUpload } from '../lib/protocol'
import { diagnosticWindow } from '../lib/diagnosticWindow'

const props = defineProps<{
  bridge: NativeBridge
  target: Pick<DiagnosticUpload, 'server_origin' | 'host_id'>
}>()
const http = computed(() => panelProtocol(props.target.server_origin) === 'http')
const consent = ref(false), allowHttp = ref(false)
const remaining = ref(0), sending = ref(false), reading = ref(false)
const approved = computed(() => consent.value && (!http.value || allowHttp.value))
const clock = computed(() => [Math.floor(remaining.value / 60), remaining.value % 60]
  .map(n => String(n).padStart(2, '0')).join(':'))
const preview = ref<string[]>()
const previewError = ref(''), failure = ref(''), receipt = ref('')
let timer: number | undefined

function stop() {
  window.clearInterval(timer)
  timer = undefined
  remaining.value = 0
  consent.value = allowHttp.value = false
}
onMounted(() => window.addEventListener('pagehide', stop))
onBeforeUnmount(() => {
  window.removeEventListener('pagehide', stop)
  stop()
})

async function readPreview() {
  if (reading.value) return
  reading.value = true
  previewError.value = ''
  try {
    preview.value = (await props.bridge.request('diagnostics.preview', {})).logs
  } catch {
    preview.value = undefined
    previewError.value = '无法读取本机摘要，请稍后重试。'
  } finally {
    reading.value = false
  }
}

const errors: Record<string, string> = {
  NOT_ENROLLED: '本机未绑定管理中心，请先检查设备授权。',
  DIAGNOSTICS_TARGET_CHANGED: '绑定的设备或中心已变更，请刷新服务状态并重新确认。',
  DIAGNOSTICS_HTTP_CONFIRMATION: '请确认同意通过 HTTP 明文发送。',
  FORBIDDEN: '请从当前 Windows 会话的托盘重新打开本机管理页。',
  BUSY: '本机服务正忙，请稍后再试。',
  INVALID_REQUEST: '本机服务拒绝了本次请求，请刷新管理页后重试。',
  NOT_IMPLEMENTED: '当前服务无法发送摘要，请检查客户端版本。',
  timeout: '等待回执超时，请先在管理中心核对是否收到。',
  session_expired: '本机管理会话已过期，请从托盘重新打开网页。',
}

async function send(reason: DiagnosticUpload['reason']) {
  if (sending.value || !approved.value) return
  sending.value = true
  failure.value = ''
  try {
    const result = await props.bridge.request('diagnostics.upload', {
      ...props.target, reason, confirm: true, allow_http: http.value && allowHttp.value,
    }, { timeoutMs: 30_000 })
    const time = new Date().toLocaleTimeString('zh-CN', { hour12: false })
    receipt.value = [time, reason === 'incident' ? '已上报断线标记' : '已发送摘要',
      '摘要 ' + result.event_count + ' 行', '回执 ' + result.report_id].join(' · ')
  } catch (error) {
    const code = error instanceof BridgeError ? error.code : ''
    if (['NOT_ENROLLED', 'DIAGNOSTICS_TARGET_CHANGED', 'DIAGNOSTICS_HTTP_CONFIRMATION',
      'FORBIDDEN', 'INVALID_REQUEST', 'NOT_IMPLEMENTED', 'session_expired'].includes(code)) stop()
    failure.value = errors[code] ?? '未收到有效回执，请检查中心连接或从托盘导出离线诊断包。'
  } finally {
    sending.value = false
  }
}

function start() {
  if (!approved.value || sending.value || timer !== undefined) return
  const schedule = diagnosticWindow(Date.now())
  function tick() {
    const state = schedule(Date.now())
    if (!state || !approved.value) { stop(); return }
    remaining.value = state.seconds
    if (state.due) void send('session')
  }
  timer = window.setInterval(tick, 1000)
  tick()
}
</script>

<template>
  <section class="panel diagnostic-upload" aria-labelledby="diagnostic-upload-title">
    <div class="section-heading">
      <h2 id="diagnostic-upload-title">断线联调</h2>
      <span v-if="remaining" class="status-tag">联调中 · 剩余 {{ clock }}</span>
      <span v-else>自动发送已关闭</span>
    </div>
    <p>联调开始时发送一次，之后每分钟发送一次。请保留此页，断线时点「刚刚断线」立即标记并发送。离开诊断页、刷新或满 15 分钟后停止。</p>
    <p>发送本机服务最近 15 分钟内的摘要，最多 180 行，事件时间为 UTC（加 8 小时即北京时间）。本机保留近期断线标记。发送失败时，网络恢复后可随下一份摘要重发。</p>
    <p>摘要包含版本、内核和虚拟网卡状态、重试与连接事件计数、网络变化、流量分类（ChatGPT、Codex、SSH、RustDesk、其他）、ChatGPT 长连接标识、路由类型、时长、传输方向和错误类型。不会附上会话内容、原始日志、访问域名、IP、节点名称或密钥。</p>
    <div class="preview-actions">
      <button class="text-button" :disabled="reading" @click="readPreview">
        {{ reading ? '正在读取…' : preview ? '刷新本机摘要' : '预览本机摘要（不上传）' }}
      </button>
      <button v-if="preview" class="text-button" @click="preview = undefined">收起</button>
    </div>
    <p v-if="previewError" class="warning" role="alert">{{ previewError }}</p>
    <pre v-if="preview" aria-label="本机脱敏记录" tabindex="0">{{ preview.join('\n') || '暂无事件' }}</pre>
    <label>
      <input v-model="consent" type="checkbox" autocomplete="off" :disabled="!!remaining || sending" />
      <span>同意将上述摘要发送至绑定的管理中心 <code>{{ target.server_origin }}</code></span>
    </label>
    <label v-if="http" class="warning">
      <input v-model="allowHttp" type="checkbox" autocomplete="off" :disabled="!!remaining || sending" />
      <span>我同意通过 HTTP 明文发送。设备令牌和摘要在传输途中可能被读取或篡改。</span>
    </label>
    <div class="actions">
      <button v-if="remaining" class="danger-button" @click="stop">停止联调</button>
      <button v-else class="primary-button" :disabled="!approved || sending" @click="start">开始 15 分钟联调</button>
      <button v-if="!remaining" class="secondary-button" :disabled="!approved || sending" @click="send('manual')">发送一次</button>
      <button :class="remaining ? 'primary-button' : 'secondary-button'" :disabled="!approved || sending" @click="send('incident')">刚刚断线</button>
    </div>
    <p v-if="sending || receipt" role="status">{{ sending ? '本次摘要发送中…' : receipt }}</p>
    <p v-if="failure" class="warning" role="alert">{{ failure }}{{ remaining ? ' 联调仍在进行。' : '' }}</p>
  </section>
</template>

<style scoped>
.diagnostic-upload { display: grid; grid-template-columns: minmax(0, 1fr); gap: 10px; margin-bottom: 20px; font-size: 13px; overflow-wrap: anywhere; }
.section-heading { margin: 0; flex-wrap: wrap; gap: 6px; }
.section-heading .status-tag { color: var(--accent); font-variant-numeric: tabular-nums; }
p { margin: 0; color: var(--secondary); }
.preview-actions, .actions { display: flex; flex-wrap: wrap; gap: 10px; }
label { display: flex; gap: 8px; align-items: start; cursor: pointer; }
input { flex: none; margin: 3px 0 0; accent-color: var(--accent); }
.warning { color: var(--error); }
.actions { margin-top: 4px; }
pre { margin: 0; padding: 12px; border-radius: 8px; background: var(--paper); white-space: pre-wrap; overflow: auto; max-height: 240px; font-size: 12px; }
@media (max-width: 560px) { .actions button { flex: auto; } }
</style>

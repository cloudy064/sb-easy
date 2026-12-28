<template>
  <div class="operations">
    <div class="page-header flex-between"><div><h2>{{ text('统计与告警', 'Statistics and alerts') }}</h2><p class="text-muted">{{ text('设备状态、最近成功配置与保留的采样记录', 'Device status, last successful configuration and retained samples') }}</p></div><button class="btn-secondary" :disabled="busy" @click="run(load)">{{ text('刷新', 'Refresh') }}</button></div>
    <p v-if="error" role="alert" class="notice error">{{ error }}</p><p v-if="message" role="status" class="notice">{{ message }}</p>
    <section class="card"><div class="flex-between"><h3>{{ text('告警事件', 'Alert events') }}</h3><label><input v-model="activeOnly" type="checkbox" @change="run(loadAlerts)" /> {{ text('只看未恢复', 'Active only') }}</label></div>
      <p class="text-sm text-muted">{{ text('每 30 秒评估一次。确认表示已读；条件消失后结束，再次触发会创建新事件。节点探测超过一小时后显示数据过期。', 'Evaluated every 30 seconds. Acknowledgement marks an event as read; a recurrence creates a new event. Node probes become stale after one hour.') }}</p>
      <div class="actions">
        <button v-if="notifications.supported" class="btn-secondary btn-sm" :aria-pressed="notifications.enabled" @click="notifications.toggle">
          {{ notifications.enabled ? text('关闭浏览器通知', 'Disable notifications') : text('开启浏览器通知', 'Enable notifications') }}
        </button>
        <p class="text-sm text-muted">{{ notifications.supported
          ? text('管理中心打开期间，每分钟检查新增和恢复的告警。通知只显示数量。', 'While the panel is open, check every minute for new and resolved alerts. Only counts are displayed.')
          : text('当前环境不支持桌面通知，请使用支持通知的浏览器和 HTTPS。', 'Use HTTPS and a browser that supports notifications.') }}</p>
      </div>
      <p role="status" v-if="notifications.warning" class="error">{{ notifications.warning }}</p>
      <aside v-if="delivery" class="delivery" aria-live="polite">
        <div class="actions">
          <strong>{{ text('服务端通知', 'Server notifications') }}</strong>
          <span :class="{ error: delivery.invalid || delivery.failures > 0 }">{{ deliveryState }}</span>
        </div>
        <p v-if="delivery.enabled" class="text-sm">
          {{ text('等待发送', 'Queued') }} {{ delivery.pending }} ·
          {{ text('上次成功', 'Last success') }} {{ when(delivery.last_success) }}
        </p>
        <p v-if="delivery.failures" class="text-sm error">
          {{ delivery.last_status ? 'HTTP ' + delivery.last_status : text('连接失败', 'Connection failed') }} ·
          {{ text('连续失败', 'Consecutive failures') }} {{ delivery.failures }} ·
          {{ text('下次重试不早于', 'Retry after') }} {{ when(delivery.retry_at) }}
        </p>
        <p class="text-sm text-muted">{{ delivery.enabled
          ? text('关闭浏览器后，中心仍会发送告警和恢复事件。用事件编号在下方查找设备。', 'The server sends alerts and recoveries even with this tab closed. Match the event number below to identify the device.')
          : text('在服务器上配置 HTTPS 接收地址后启用。配置方法见 docs/alert-delivery.md。', 'Set an HTTPS endpoint on the server. See docs/alert-delivery.md.') }}</p>
      </aside>
      <p v-if="!alerts.length" class="text-muted">{{ text('没有符合条件的事件', 'No matching events') }}</p>
      <div v-for="alert in alerts" :key="alert.id" class="event"><div><strong>{{ kind(alert.kind) }}</strong> <span class="text-xs text-muted">#{{ alert.id }}</span><p class="text-sm">{{ resourceName(alert.resource_id) }}</p><p class="text-xs text-muted">{{ when(alert.opened_at) }} <span v-if="alert.resolved_at"> → {{ when(alert.resolved_at) }}</span></p></div><span v-if="alert.resolved_at">{{ text('已结束', 'Ended') }}</span><span v-else-if="alert.acknowledged_at">{{ text('已确认', 'Acknowledged') }}</span><button v-else class="btn-secondary btn-sm" :disabled="busy" @click="run(() => acknowledge(alert.id))">{{ text('确认', 'Acknowledge') }}</button></div>
    </section>
    <section class="card"><h3>{{ text('设备运行版本与配置', 'Device versions and configuration') }}</h3><div class="table-wrap"><table><thead><tr><th>{{ text('设备', 'Device') }}</th><th>{{ text('应用 / 核心', 'App / core') }}</th><th>{{ text('最近上报', 'Last report') }}</th><th>{{ text('最近成功配置', 'Last successful configuration') }}</th><th>{{ text('失败原因', 'Last error') }}</th></tr></thead><tbody><tr v-for="host in hosts" :key="host.host_id"><td><router-link :to="`/devices/${encodeURIComponent(host.host_id)}`">{{ host.name }}</router-link><p class="text-xs">{{ host.online ? text('在线', 'Online') : text('无近期状态', 'No recent status') }}</p></td><td>{{ host.app_version || '—' }} / {{ host.core_version || '—' }}</td><td>{{ when(host.status_at) }}</td><td><div><span class="badge" :class="'badge-' + stages[progress(host)][2]">{{ stages[progress(host)][locale === 'zh' ? 0 : 1] }}</span></div><code :title="host.applied_etag">{{ host.applied_etag ? host.applied_etag.slice(0, 18) + '…' : '—' }}</code><p class="text-xs">{{ when(host.applied_at) }}</p></td><td class="last-error">{{ deviceError(host.last_error, locale) || '—' }}</td></tr></tbody></table></div>
      <label>{{ text('查看设备历史', 'View device history') }} <select v-model="selectedHost"><option value="" disabled>{{ text('选择设备', 'Select a device') }}</option><option v-for="host in hosts" :key="host.host_id" :value="host.host_id">{{ host.name }}</option></select></label>
    </section>
    <DeviceHistoryPanel v-if="selectedHost" :host-id="selectedHost" />
    <section class="card"><h3>{{ text('保留与告警阈值', 'Retention and alert thresholds') }}</h3><form class="settings" @submit.prevent="run(saveSettings)">
      <label>{{ text('保留天数', 'Retention days') }}<input v-model.number="settings.retention_days" type="number" min="1" max="365" required /></label>
      <label>{{ text('设备未上报秒数', 'Seconds without device status') }}<input v-model.number="settings.offline_seconds" type="number" min="30" max="86400" required /></label>
      <label>{{ text('配置未应用秒数', 'Seconds before configuration drift') }}<input v-model.number="settings.drift_seconds" type="number" min="30" max="86400" required /></label>
      <label>{{ text('节点慢响应毫秒', 'Slow node response in milliseconds') }}<input v-model.number="settings.node_latency_ms" type="number" min="1" max="60000" required /></label>
      <p class="text-sm text-muted">{{ text('缩短保留时间会在下一轮清理中删除更早的采样和已结束事件。', 'Shorter retention deletes older samples and ended events during the next cleanup.') }}</p><button class="btn-primary" :disabled="busy">{{ text('保存', 'Save') }}</button>
    </form></section>
    <section class="card"><h3>Prometheus</h3><p>{{ text('使用独立的只读抓取令牌，通过 HTTPS 访问 /api/metrics。该令牌不能登录面板或控制设备。', 'Use a separate read-only scrape token with HTTPS at /api/metrics. It cannot sign in to the panel or control devices.') }}</p>
      <div class="actions"><button class="btn-primary" :disabled="busy" @click="run(rotateToken)">{{ metricsConfigured ? text('轮换抓取令牌', 'Rotate scrape token') : text('创建抓取令牌', 'Create scrape token') }}</button><button v-if="metricsConfigured" class="btn-danger" :disabled="busy" @click="run(revokeToken)">{{ text('撤销', 'Revoke') }}</button></div>
      <div v-if="scrapeToken"><p>{{ text('令牌仅本次显示。轮换后旧令牌立即失效。', 'This token is shown only now. Rotation immediately invalidates the previous token.') }}</p><code class="token">{{ scrapeToken }}</code><button class="btn-secondary" @click="run(copyToken)">{{ text('复制令牌', 'Copy token') }}</button></div>
      <details><summary>{{ text('抓取配置示例', 'Scrape configuration example') }}</summary><pre>{{ prometheusExample }}</pre></details>
    </section>
  </div>
</template>
<script setup lang="ts">
import { useWorkspace, displayName } from '../composables/workspace'
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import client from '../api/client'
import { useI18n } from '../composables/i18n'
import { useAlertNotifications } from '../stores/alertNotifications'
import DeviceHistoryPanel from '../components/DeviceHistoryPanel.vue'
const notifications = useAlertNotifications()
const { locale } = useI18n(), text = (zh: string, en: string) => locale.value === 'zh' ? zh : en
import { deviceError, progress, stages, type DeviceReceipt } from '../lib/receipts'
interface Host extends DeviceReceipt { name: string; app_version: string; core_version: string }
interface Alert { id: number; kind: string; resource_id: string; opened_at: number; resolved_at: number | null; acknowledged_at: number | null }
interface Delivery {
  enabled: boolean
  invalid: boolean
  failures: number
  pending: number
  last_success: number
  last_status: number
  retry_at: number
}
const delivery = ref<Delivery>()
const deliveryState = computed(() => {
  const state = delivery.value
  if (state?.invalid) return text('配置无效，请检查地址和签名密钥', 'Invalid endpoint or signing key')
  if (!state?.enabled) return text('未启用', 'Off')
  if (state.failures) return text('等待重试', 'Retry scheduled')
  if (state.pending) return text('等待发送', 'Pending')
  return state.last_success ? text('最近一次发送成功', 'Last delivery succeeded') : text('已启用，等待事件', 'Enabled, awaiting events')
})
const hosts = ref<Host[]>([]), alerts = ref<Alert[]>([]), activeOnly = ref(true), selectedHost = ref('')
const busy = ref(false), error = ref(''), message = ref(''), metricsConfigured = ref(false), scrapeToken = ref('')
const settings = ref({ retention_days: 30, offline_seconds: 180, drift_seconds: 300, node_latency_ms: 5000 })
const when = (seconds: number) => seconds ? new Date(seconds * 1000).toLocaleString() : '—'
const resourceName = (id: string) => hosts.value.find(host => host.host_id === id)?.name || id
const kind = (value: string) => ({ device_offline: text('设备未上报', 'Device not reporting'), config_drift: text('配置未应用', 'Configuration not applied'), config_failure: text('配置应用失败', 'Configuration failed'), node_unreachable: text('节点不可达', 'Node unreachable'), node_slow: text('节点响应慢', 'Slow node'), node_probe_stale: text('节点探测数据过期', 'Node probe stale') }[value] || value)
const prometheusExample = `scrape_configs:\n  - job_name: sb-easy\n    scheme: https\n    metrics_path: /api/metrics\n    authorization:\n      type: Bearer\n      credentials_file: /etc/prometheus/sb-easy-token\n    static_configs:\n      - targets: ['${location.host}']`
async function run(action: () => Promise<void>) { if (busy.value) return; busy.value = true; error.value = ''; message.value = ''; try { await action() } catch (e: any) { error.value = e.response?.data?.error || e.message } finally { busy.value = false } }
async function loadAlerts() { alerts.value = (await client.get('/observability/alerts', { params: { active: activeOnly.value ? 1 : 0 } })).data }
async function load() {
  const [overview] = await Promise.all([client.get('/observability'), loadAlerts()])
  hosts.value = overview.data.hosts
  delivery.value = overview.data.delivery
  if (!selectedHost.value && hosts.value.length)
    selectedHost.value = hosts.value.find(host => host.host_id !== 'self')?.host_id || hosts.value[0]!.host_id
}
async function acknowledge(id: number) { await client.post(`/observability/alerts/${id}/ack`, {}); await loadAlerts() }
async function saveSettings() { await client.put('/observability/settings', settings.value); message.value = text('设置已保存', 'Settings saved') }
async function rotateToken() { scrapeToken.value = (await client.post('/observability/token', {})).data.token; metricsConfigured.value = true }
async function revokeToken() { await client.delete('/observability/token'); scrapeToken.value = ''; metricsConfigured.value = false }
async function copyToken() { await navigator.clipboard.writeText(scrapeToken.value); message.value = text('已复制', 'Copied') }
onMounted(() => run(async () => { const { data } = await client.get('/observability/settings'); settings.value = { retention_days: data.retention_days, offline_seconds: data.offline_seconds, drift_seconds: data.drift_seconds, node_latency_ms: data.node_latency_ms }; metricsConfigured.value = data.metrics_token_configured; await load() }))
const timer = setInterval(() => { if (!document.hidden && !busy.value) void run(load) }, 30000)
onBeforeUnmount(() => { clearInterval(timer); scrapeToken.value = '' })

useWorkspace((ui, classic) => ({
  screen: 'traffic',
  subtitle: error.value ? text('更新失败','Update failed') : undefined,
  stats: [
    { label: text('设备','Devices'), value: String(hosts.value.length) },
    { label: text('未恢复','Active'), value: String(alerts.value.filter(a => !a.resolved_at).length) },
    { label: text('未确认','Unacknowledged'), value: String(alerts.value.filter(a => !a.resolved_at && !a.acknowledged_at).length) },
  ],
  actions: [
    ui.action('refresh', text('刷新','Refresh'), () => run(load), { disabled: busy.value }),
    ui.action('analytics', text('历史统计与通知','History & notifications'), classic),
  ],
  sections: [{ items: [ui.item('active', text('只看未恢复','Active only'), () => {
    activeOnly.value = !activeOnly.value
    void run(loadAlerts)
  }, { checked: activeOnly.value, disabled: busy.value })] }],
  action: text('确认','Acknowledge'), searchable: true,
  rows: alerts.value.map(a => ui.row('alert:' + a.id, displayName(kind(a.kind)), () => run(() => acknowledge(a.id)), {
    detail: displayName(hosts.value.find(h => h.host_id === a.resource_id)?.name) + ' · ' + when(a.opened_at),
    group: a.resolved_at ? text('已结束','Ended') : a.acknowledged_at ? text('已确认','Acknowledged') : text('未确认','Unacknowledged'),
    disabled: busy.value || !!a.resolved_at || !!a.acknowledged_at,
  })),
}))
</script>
<style scoped>
.delivery { margin: 1rem 0; padding: 1rem; background: var(--paper-muted); border-radius: .75rem; overflow-wrap: anywhere; }
.delivery p { margin-top: .35rem; }
.operations{max-width:1200px}.card{padding:1.25rem;margin:1rem 0}.event,.actions{display:flex;gap:1rem;align-items:center}.event{justify-content:space-between;padding:.8rem 0;border-bottom:1px solid var(--paper-border)}.table-wrap{overflow:auto}table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:.65rem;border-bottom:1px solid var(--paper-border);vertical-align:top}.last-error{max-width:24rem;overflow-wrap:anywhere}label{display:block;margin:.8rem 0}input[type=number]{display:block;max-width:18rem;margin-top:.3rem}.settings{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 1rem}.settings p{grid-column:1/-1}.settings button{justify-self:start}.token{display:block;overflow-wrap:anywhere;background:var(--paper-muted);padding:1rem;margin:1rem 0}pre{white-space:pre-wrap;overflow-wrap:anywhere}details{margin-top:1rem}.notice{padding:1rem;background:var(--paper-muted)}.error{color:#b63c3c}@media(max-width:700px){.settings{grid-template-columns:1fr}.actions{flex-wrap:wrap}}
</style>

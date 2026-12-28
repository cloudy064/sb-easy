<template>
  <div>
    <div class="page-header flex-between">
      <div>
        <router-link to="/devices" class="back-link">← {{ t('nav.devices') }}</router-link>
        <h2 style="margin-top:.3rem">
          <span class="online-dot" :class="online ? 'on' : 'off'"></span>
          {{ host?.name || id }}
          <span v-if="isSelf" class="kind-badge kind-self">SELF</span>
          <span v-if="host?.tailscale?.enabled" class="kind-badge kind-tailscale">TAILSCALE</span>
        </h2>
        <p class="text-sm text-muted" style="margin-top:0.25rem">{{ statusText }}</p>
      </div>
      <div class="flex-center gap-2" v-if="host">
        <button v-if="auth.isAdmin" class="btn-ghost btn-sm" @click="showManage = true">{{ t('hosts.edit') }}</button>
        <button v-if="!isSelf && (auth.isAdmin || host?.access?.operate)" class="btn-ghost btn-sm" :disabled="sending" @click="cmd('reload')">{{ t('hosts.reload') }}</button>
        <button v-if="!isSelf && (auth.isAdmin || host?.access?.operate)" class="btn-ghost btn-sm" :disabled="sending" @click="cmd('restart')">{{ t('hosts.restart') }}</button>
      </div>
    </div>

    <DeviceReceipts v-if="host" :key="id" :host-id="id" :local="isSelf"
      :host-name="host.name" :can-operate="auth.isAdmin || host.access?.operate" @queued="commandId = $event"
      :expected="auth.isAdmin && !isSelf && tab === 'config' ? expected : undefined" :focus-id="commandId" />
    <LiteStatus v-if="isLite" :data="tel?.lite" :seen="telAt" :model="host?.capabilities.model" />
    <div class="tabs">
      <button v-for="tb in tabs" :key="tb.key" :class="['tab', { active: tab === tb.key }]" @click="tab = tb.key">{{ tb.label }}</button>
    </div>
    <DeviceHistoryPanel v-if="!workspace && tab === 'history'" :host-id="id" />

    <div v-if="tab === 'captures'" class="card">
      <div class="flex-between mb-3"><h3>PCAP 流量采集</h3><button class="btn-secondary btn-sm" @click="loadCaptures">刷新</button></div>
      <p class="text-sm text-muted">Windows 可通过可选 PCAP 插件采集并上传。Android 1.3.4 已暂停采集与上传，既有文件仍可下载和删除。每台设备最多保留 128 MiB / 1000 个文件，满后请下载并删除。仅管理员可访问。</p>
      <p v-if="captureError">{{ captureError }}</p>
      <p v-if="!captures.length" class="text-muted">暂无采集文件</p>
      <div v-for="capture in captures" :key="capture.digest" class="flex-between mb-3" style="gap:1rem;flex-wrap:wrap">
        <span>{{ capture.created_at }} · {{ bytes(capture.size) }} · {{ capture.digest.slice(0, 12) }}</span>
        <div><button class="btn-secondary btn-sm" @click="downloadCapture(capture.digest)">下载 PCAP</button>
        <button class="btn-ghost btn-sm" @click="deleteCapture(capture.digest)">删除</button></div>
      </div>
    </div>

    <!-- CONFIG -->
    <div v-if="showEditor && tab === 'config'">
      <DeviceConfigPanel v-if="auth.isAdmin" :host-id="id" :lite="isLite" :runtime-settings="!isSelf" :key="id" @updated="showConfig" />
      <button v-if="isLite" class="btn-secondary btn-sm mb-3" :aria-expanded="litePreview" @click="litePreview = !litePreview">
        {{ litePreview ? text('收起配置预览', 'Hide configuration') : text('预览中心下发的配置', 'Preview server configuration') }}
      </button>
      <template v-if="!isLite || litePreview">
        <div class="flex-between mb-3">
          <span class="text-xs text-muted">{{ t('device.tab.config.hint') }}</span>
          <div class="flex-center gap-2">
            <button class="btn-secondary btn-sm" @click="copyConfig">{{ copied ? t('action.copied') : t('action.copy') }}</button>
            <button class="btn-primary btn-sm" @click="downloadConfig">Download</button>
          </div>
        </div>
        <div class="card"><pre class="code-pre">{{ configPretty }}</pre></div>
      </template>
    </div>

    <!-- MONITOR -->
    <div v-else-if="!workspace && tab === 'monitor'">
      <div v-if="!telAt" class="empty-state"><span class="empty-icon">··</span><p>{{ t('device.tel.waiting') }}</p></div>
      <template v-else>
        <div class="grid-2 mb-4">
          <div class="card stat-card"><span class="stat-k">↓ {{ t('device.mon.down') }}</span><span class="stat-v" style="color:var(--ok)">{{ rate(tel.down) }}</span></div>
          <div class="card stat-card"><span class="stat-k">↑ {{ t('device.mon.up') }}</span><span class="stat-v" style="color:var(--info)">{{ rate(tel.up) }}</span></div>
        </div>
        <section v-if="isLite" class="card" data-testid="lite-traffic">
          <h3 class="section-title">{{ text('当前内核运行期间', 'Since the last engine start') }}</h3>
          <p>{{ text('下载', 'Downloaded') }} {{ bytes(tel.down_total) }} · {{ text('上传', 'Uploaded') }} {{ bytes(tel.up_total) }}</p>
          <p>{{ text('活跃连接', 'Open connections') }} {{ tel.conn_count ?? '—' }}</p>
          <p class="text-sm text-muted">{{ text('网关只上报流量和连接总数，不上传访问域名或连接明细。', 'The gateway reports aggregate counters without domain or connection details.') }}</p>
        </section>
        <template v-else>
          <DeviceTrafficBreakdown :key="id" source="connections" :rows="conns" :reported-count="tel.conn_count" />
          <div class="card">
            <div class="flex-between mb-3">
              <h3 class="section-title">{{ t('device.mon.conns') }} · {{ tel.conn_count }}</h3>
              <span class="text-xs text-muted">{{ t('device.tel.updated') }} {{ ago(telAt) }}</span>
            </div>
            <div class="conn-table">
              <div class="conn-row conn-head"><span>Host</span><span>Chain</span><span class="num">↓</span><span class="num">↑</span></div>
              <div v-for="(c, i) in conns" :key="c.id || i" class="conn-row">
                <span class="truncate">{{ c.metadata?.host || c.metadata?.destinationIP || '—' }}<span class="text-muted">:{{ c.metadata?.destinationPort }}</span></span>
                <span class="truncate text-xs">{{ Array.isArray(c.chains) ? c.chains.slice().reverse().join(' → ') : '—' }}</span>
                <span class="num">{{ bytes(c.download) }}</span>
                <span class="num">{{ bytes(c.upload) }}</span>
              </div>
              <p v-if="!conns.length" class="text-sm text-muted">{{ tel.conn_count ? text('设备仅上报连接数量，未提供明细。', 'The device only reported the connection count.') : t('device.mon.noconns') }}</p>
            </div>
          </div>
        </template>
      </template>
    </div>

    <!-- DOMAIN ROUTING (READ ONLY) -->
    <div v-else-if="!workspace && tab === 'domains'">
      <div class="domain-note mb-3">
        <div>
          <strong>{{ t('device.domains.title') }}</strong>
          <p>{{ t('device.domains.hint') }}</p>
        </div>
        <span class="badge badge-gray">{{ t('device.domains.readonly') }}</span>
      </div>
      <div class="domain-summary mb-3">
        <div class="card domain-stat"><span>{{ t('device.domains.unique') }}</span><strong>{{ uniqueDomainCount }}</strong></div>
        <div class="card domain-stat"><span>{{ t('device.domains.connections') }}</span><strong>{{ totalDomainConnections }}</strong></div>
        <div class="card domain-stat" :class="{ attention: mixedDomainCount > 0 }"><span>{{ t('device.domains.mixed') }}</span><strong>{{ mixedDomainCount }}</strong></div>
      </div>
      <DeviceTrafficBreakdown v-if="domainStats.length" :key="id" source="domains" :rows="domainStats" />
      <NshList :snapshot="domainSnapshot" @choose="inspectDomain">
        <div class="flex-between mb-3 domain-toolbar">
          <input v-model.trim="domainSearch" class="domain-search" type="search" :placeholder="t('device.domains.search')" />
          <span class="text-xs text-muted">{{ t('device.tel.updated') }} {{ ago(telAt) }}</span>
        </div>
        <div v-if="!domainStats.length" class="empty-state">
          <span class="empty-icon">··</span><p>{{ t('device.domains.empty') }}</p>
        </div>
        <div v-else class="card domain-table-card">
          <div class="domain-table-wrap">
            <div class="domain-row domain-head">
              <span>{{ t('device.domains.domain') }}</span><span>{{ t('device.domains.route') }}</span>
              <span class="num">{{ t('device.domains.count') }}</span><span class="num">↓</span><span class="num">↑</span>
              <span>{{ t('device.domains.rule') }}</span><span>{{ t('device.domains.last') }}</span>
            </div>
            <div v-for="(stat, index) in visibleDomainStats" :key="`${stat.domain}-${routeFingerprint(stat)}-${index}`" class="domain-row">
              <span class="domain-name" :title="stat.domain">
                <span class="truncate">{{ stat.domain }}</span>
                <span v-if="domainRouteCount(stat.domain) > 1" class="badge badge-yellow">{{ t('device.domains.mixed.badge') }}</span>
              </span>
              <span class="route-path">
                <span class="badge" :class="routeBadgeClass(stat)">{{ routeKind(stat) }}</span>
                <span class="truncate text-xs" :title="routePath(stat)">{{ routePath(stat) }}</span>
              </span>
              <span class="num domain-count">{{ stat.connection_count }}</span>
              <span class="num">{{ bytes(stat.downlink_total) }}</span>
              <span class="num">{{ bytes(stat.uplink_total) }}</span>
              <span class="truncate text-xs" :title="stat.rule || '—'">{{ stat.rule || '—' }}</span>
              <span class="text-xs text-muted">{{ agoMillis(stat.last_seen) }}</span>
            </div>
            <p v-if="!visibleDomainStats.length" class="text-sm text-muted domain-no-match">{{ t('device.domains.nomatch') }}</p>
          </div>
          <button v-if="visibleDomainStats.length < filteredDomains.length" ref="moreButton"
            class="btn-secondary more-domains" type="button" @click="showMore">
            {{ text('显示更多路由', 'Show more routes') }} · {{ visibleDomainStats.length }} / {{ filteredDomains.length }}
          </button>
        </div>
      </NshList>
      <dialog ref="routeDialog" class="modal route-dialog" aria-labelledby="route-domain" @close="selectedDomain = ''">
        <h3 id="route-domain">{{ selectedDomain }}</h3>
        <p v-if="!selectedRoutes.length">{{ t('device.domains.nomatch') }}</p>
        <section v-for="(stat, i) in selectedRoutes" :key="i" class="mb-3">
          <strong>{{ routeKind(stat) }} · {{ routePath(stat) }}</strong>
          <p>{{ t('device.domains.rule') }} · {{ stat.rule || '—' }}</p>
          <p>{{ t('device.domains.count') }} · {{ stat.connection_count }}
            ↓ {{ bytes(stat.downlink_total) }} ↑ {{ bytes(stat.uplink_total) }}</p>
          <p>{{ t('device.domains.last') }} · {{ agoMillis(stat.last_seen) }}</p>
        </section>
        <form method="dialog" class="modal-actions"><button class="btn-secondary">{{ t('action.close') }}</button></form>
      </dialog>
    </div>

    <!-- LOGS -->
    <div v-else-if="!workspace && tab === 'logs'">
      <div v-if="!telAt" class="empty-state"><span class="empty-icon">··</span><p>{{ t('device.tel.waiting') }}</p></div>
      <template v-else>
        <div class="flex-between mb-3"><span class="text-xs text-muted">{{ tel.logs?.length || 0 }} lines · {{ t('device.tel.updated') }} {{ ago(telAt) }}</span></div>
        <div class="card"><div class="log-box">
          <div v-for="(l, i) in tel.logs" :key="i" class="log-line">{{ l }}</div>
          <p v-if="!tel.logs?.length" class="text-sm text-muted">{{ t('device.logs.none') }}</p>
        </div></div>
      </template>
    </div>

    <!-- DIAGNOSTIC REPORTS -->
    <div v-else-if="!workspace && tab === 'diagnostics'">
      <div class="flex-between mb-3">
        <span class="text-xs text-muted">{{ t('device.diag.hint') }}</span>
        <button class="btn-secondary btn-sm" @click="loadDiagnostics">{{ t('action.refresh') }}</button>
      </div>
      <div v-if="!diagnosticReports.length" class="empty-state">
        <span class="empty-icon">··</span><p>{{ t('device.diag.none') }}</p>
      </div>
      <template v-else>
        <select v-model="selectedDiagnosticId" class="diag-select mb-3">
          <option v-for="report in diagnosticReports" :key="report.report_id" :value="report.report_id">
            {{ report.created_at }} · App {{ report.app_version || '—' }} · {{ report.report_id.slice(0, 8) }}
          </option>
        </select>
        <div v-if="selectedDiagnostic" class="card diag-card">
          <div class="flex-between mb-3">
            <div>
              <h3 class="section-title">{{ t('device.diag.report') }} {{ selectedDiagnostic.report_id.slice(0, 8) }}</h3>
              <span class="text-xs text-muted">{{ selectedDiagnostic.created_at }}</span>
            </div>
            <span class="badge badge-blue">{{ selectedDiagnostic.vpn?.phase || 'UNKNOWN' }}</span>
          </div>
          <div class="diag-summary">
            <div><span>App / Core</span><strong>{{ selectedDiagnostic.app_version || '—' }} / {{ selectedDiagnostic.core_version || '—' }}</strong></div>
            <div><span>Device</span><strong>{{ selectedDiagnostic.device?.manufacturer || '' }} {{ selectedDiagnostic.device?.model || '—' }}</strong></div>
            <div><span>Profile</span><strong>{{ selectedDiagnostic.config?.profile_name || '—' }}</strong></div>
            <div><span>Logs / Connections</span><strong>{{ selectedDiagnostic.logs?.length || 0 }} / {{ selectedDiagnostic.connection_count || 0 }}</strong></div>
          </div>
          <h4 class="diag-heading">{{ t('device.diag.network') }}</h4>
          <pre class="diag-json">{{ JSON.stringify(selectedDiagnostic.network || {}, null, 2) }}</pre>
          <h4 class="diag-heading">{{ t('device.diag.logs') }}</h4>
          <div class="log-box diag-log-box">
            <div v-for="(line, index) in selectedDiagnostic.logs || []" :key="index" class="log-line">{{ line }}</div>
          </div>
        </div>
      </template>
    </div>

    <HostManageModal v-if="showManage && host" :host="host" @close="showManage = false" @saved="onManageSaved" />
    <div v-if="toast" class="toast"><div class="toast-item toast-success">{{ toast }}</div></div>
  </div>
</template>

<script setup lang="ts">
import { useWorkspace, displayName, useWorkspaceVisible } from '../composables/workspace'
import { ref, shallowRef, computed, defineAsyncComponent, onMounted, watch } from 'vue'
import NshList from '../components/NshList.vue'
import { useVisibleRows } from '../composables/visibleRows'
import { useRoute, useRouter } from 'vue-router'
import { isAxiosError } from 'axios'
import { useI18n } from '../composables/i18n'
import DeviceReceipts from '../components/DeviceReceipts.vue'
import { usePolling } from '../composables/polling'
import { useAuthStore } from '../stores/auth'
import { useHostsStore } from '../stores/hosts'
import DeviceTrafficBreakdown from '../components/DeviceTrafficBreakdown.vue'
import client from '../api/client'
import { formatRate, formatBytes } from '../api/realtime'
import { serverTimestampAgeMs } from '../api/time'
import { hostOnline } from '../lib/hostStatus'

const HostManageModal = defineAsyncComponent(() => import('../components/HostManageModal.vue'))
const DeviceHistoryPanel = defineAsyncComponent(() => import('../components/DeviceHistoryPanel.vue'))
const DeviceConfigPanel = defineAsyncComponent(() => import('../components/DeviceConfigPanel.vue'))
const LiteStatus = defineAsyncComponent(() => import('../components/LiteStatus.vue'))

const { t, locale, text } = useI18n()
const route = useRoute()
const workspace = useWorkspaceVisible()
// Load full configuration only when the editor is requested. Once open,
// retain its unsaved draft when returning to the workspace.
const showEditor = ref(!workspace?.value)
if (workspace) watch(workspace, visible => { if (!visible) showEditor.value = true })
const hostsStore = useHostsStore()
const auth = useAuthStore()

const id = computed(() => String(route.params.id || ''))
const tab = ref<'config' | 'monitor' | 'domains' | 'logs' | 'diagnostics' | 'captures' | 'history'>(auth.isAdmin ? 'config' : 'monitor')
const tabs = computed(() => [
  { key: 'config' as const, label: t('device.tab.config') },
  { key: 'monitor' as const, label: t('device.tab.monitor') },
  { key: 'history' as const, label: locale.value === 'zh' ? '历史统计' : 'History' },
  { key: 'domains' as const, label: t('device.tab.domains') },
  { key: 'logs' as const, label: t('device.tab.logs') },
  { key: 'captures' as const, label: 'PCAP 采集' },
  { key: 'diagnostics' as const, label: t('device.tab.diagnostics') },
].filter(item => (auth.isAdmin || !['config', 'captures'].includes(item.key))
  && (!isLite.value || !['domains', 'logs', 'diagnostics', 'captures'].includes(item.key))))

const host = computed(() => hostsStore.hosts.find(h => h.id === id.value))
const isLite = computed(() => host.value?.capabilities?.platform === 'lite')
const isSelf = computed(() => !!host.value?.capabilities?.is_self)
const config = shallowRef<any>(null)
const litePreview = ref(false)
const commandId = ref(''), expected = ref('')
function showConfig(value: Record<string, unknown>, etag = '') {
  config.value = value
  expected.value = etag
}
watch(id, () => { commandId.value = ''; expected.value = ''; config.value = null; litePreview.value = false })
const configPretty = computed(() => (config.value ? JSON.stringify(config.value, null, 2) : ''))
const copied = ref(false)
const showManage = ref(false)
const toast = ref('')

// telemetry
const tel = shallowRef<any>({})
const telAt = computed(() => tel.value?.at || '')
const conns = computed<any[]>(() => Array.isArray(tel.value?.connections) ? tel.value.connections.filter((c: unknown) => !!c && typeof c === 'object' && !Array.isArray(c)) : [])
const domainSearch = ref('')
watch(id, () => { tel.value = {}; domainSearch.value = '' })
const domainStats = computed<any[]>(() => Array.isArray(tel.value?.domain_stats) ? tel.value.domain_stats : [])
const domainRoutes = computed(() => {
  const routes = new Map<string, { paths: Set<string>; connections: number; kind: string }>()
  for (const stat of domainStats.value) {
    const domain = String(stat?.domain || '')
    const row = routes.get(domain) ?? { paths: new Set<string>(), connections: 0, kind: routeKind(stat) }
    row.paths.add(routeFingerprint(stat))
    row.connections += Number(stat?.connection_count || 0)
    routes.set(domain, row)
  }
  return routes
})
const uniqueDomainCount = computed(() => domainRoutes.value.size)
const mixedDomainCount = computed(() => [...domainRoutes.value.values()].filter(row => row.paths.size > 1).length)
const totalDomainConnections = computed(() => domainStats.value.reduce((total, stat) => total + Number(stat?.connection_count || 0), 0))
// A new telemetry snapshot replaces all records. Sort it once, then keep
// that order as the user types. Never mutate the rows used for totals.
const rankedDomains = computed(() => domainStats.value.slice()
  .sort((left, right) => Number(right.connection_count || 0) - Number(left.connection_count || 0) ||
    Number(right.downlink_total || 0) + Number(right.uplink_total || 0) -
    Number(left.downlink_total || 0) - Number(left.uplink_total || 0)))
const filteredDomains = computed(() => {
  const query = domainSearch.value.toLocaleLowerCase()
  if (!query) return rankedDomains.value
  return rankedDomains.value.filter(stat => [stat.domain, stat.outbound, stat.rule, ...(stat.chain || [])]
    .some(value => String(value || '').toLocaleLowerCase().includes(query)))
})
const { visible: visibleDomainStats, moreButton, showMore } = useVisibleRows(filteredDomains, [id, domainSearch])

// One stable key per domain, even when a poll changes route order. Rule and
// chain details stay in the panel and are resolved against the latest report.
function domainSnapshot() {
  return {
    title: t('device.domains.title'), locale: locale.value, action: text('详情', 'Details'),
    rows: [...domainRoutes.value].sort((a,b) => b[1].connections - a[1].connections)
      .map(([domain, row]) => ({
        id: domain, name: domain, group: row.paths.size > 1 ? t('device.domains.mixed.badge') : row.kind,
        detail: t('device.domains.count') + ' · ' + row.connections,
      })),
  }
}
const selectedDomain = ref('')
const selectedRoutes = computed(() => selectedDomain.value
  ? rankedDomains.value.filter(stat => stat.domain === selectedDomain.value) : [])
const routeDialog = ref<HTMLDialogElement>()
function inspectDomain(domain: string) {
  if (!domainRoutes.value.has(domain)) return
  selectedDomain.value = domain
  routeDialog.value?.showModal()
}

const captures = ref<{digest: string; size: number; created_at: string}[]>([])
const captureError = ref('')
async function loadCaptures() {
  captureError.value = ''
  try { captures.value = (await client.get(`/hosts/${id.value}/captures`)).data }
  catch (error: any) { captureError.value = error.response?.data?.error || '加载失败' }
}
async function downloadCapture(digest: string) {
  try {
    const { data } = await client.get(`/hosts/${id.value}/captures/${digest}`, { responseType: 'blob' })
    const url = URL.createObjectURL(data)
    const a = document.createElement('a'); a.href = url; a.download = `${digest}.pcap`; a.click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  } catch { captureError.value = '下载失败' }
}
async function deleteCapture(digest: string) {
  if (!window.confirm('删除服务器上的此 PCAP 文件？此操作无法恢复。')) return
  try { await client.delete(`/hosts/${id.value}/captures/${digest}`); await loadCaptures() }
  catch { captureError.value = '删除失败' }
}

const diagnosticReports = ref<any[]>([])
const selectedDiagnosticId = ref('')
const selectedDiagnostic = computed(() =>
  diagnosticReports.value.find((report) => report.report_id === selectedDiagnosticId.value) || diagnosticReports.value[0] || null,
)
onMounted(async () => {
  if (!hostsStore.hosts.length) await hostsStore.fetchHosts()
})

watch(tab, (value) => {
  if (value === 'captures') loadCaptures()
  if (value === 'diagnostics') loadDiagnostics()
})

usePolling(3000, async (_, signal) => {
  const hostId = id.value
  try {
    const { data } = await client.get(`/hosts/${encodeURIComponent(hostId)}/telemetry`, { signal })
    if (!signal.aborted && hostId === id.value) tel.value = data || {}
  } catch { /* keep last */ }
}, () => !!workspace?.value || isLite.value || ['monitor', 'domains', 'logs'].includes(tab.value))

async function loadDiagnostics() {
  try {
    const { data } = await client.get(`/hosts/${id.value}/diagnostics`)
    diagnosticReports.value = Array.isArray(data) ? data : []
    if (!diagnosticReports.value.some((report) => report.report_id === selectedDiagnosticId.value)) {
      selectedDiagnosticId.value = diagnosticReports.value[0]?.report_id || ''
    }
  } catch { diagnosticReports.value = [] }
}

function rate(bps: number) { return Number.isFinite(bps) && bps >= 0 ? formatRate(bps) : '—' }
function bytes(b: number) { return Number.isSafeInteger(b) && b >= 0 ? formatBytes(b) : '—' }
function routeFingerprint(stat: any) { return `${stat?.outbound || ''}\u0000${(stat?.chain || []).join('\u0000')}` }
function domainRouteCount(domain: string) { return domainRoutes.value.get(domain)?.paths.size || 0 }
function routePath(stat: any) {
  const chain = Array.isArray(stat?.chain) ? stat.chain.filter(Boolean) : []
  return chain.length ? chain.join(' → ') : (stat?.outbound || t('device.domains.unknown'))
}
function routeKind(stat: any) {
  const value = [stat?.outbound, stat?.outbound_type, ...(stat?.chain || [])].join(' ').toLocaleLowerCase()
  if (value.includes('direct')) return 'DIRECT'
  if (value.includes('block') || value.includes('reject')) return 'BLOCK'
  return value.trim() ? 'PROXY' : 'UNKNOWN'
}
function routeBadgeClass(stat: any) {
  const kind = routeKind(stat)
  return kind === 'DIRECT' ? 'badge-green' : kind === 'BLOCK' ? 'badge-red' : kind === 'PROXY' ? 'badge-blue' : 'badge-gray'
}
function agoMillis(value: number) {
  const timestamp = Number(value || 0)
  if (!timestamp) return '—'
  const seconds = Math.max(0, Math.round((Date.now() - timestamp) / 1000))
  return seconds < 60 ? `${seconds}s ago` : seconds < 3600 ? `${Math.round(seconds / 60)}m ago` : `${Math.round(seconds / 3600)}h ago`
}
function ago(iso: string) {
  if (!iso) return ''
  const age = serverTimestampAgeMs(iso)
  if (age === null) return ''
  const s = Math.round(age / 1000)
  return s < 60 ? `${s}s ago` : `${Math.round(s / 60)}m ago`
}
const online = computed(() => host.value ? hostOnline(host.value) : isSelf.value)
const statusText = computed(() => {
  if (isSelf.value) return t('hosts.status.local')
  return online.value ? t('hosts.status.online') : t('hosts.status.offline')
})

async function copyConfig() { await navigator.clipboard?.writeText(configPretty.value); copied.value = true; setTimeout(() => (copied.value = false), 1500) }
function downloadConfig() {
  const blob = new Blob([configPretty.value], { type: 'application/json' })
  const url = URL.createObjectURL(blob); const a = document.createElement('a')
  a.href = url; a.download = `${(host.value?.name || id.value).replace(/\s+/g, '_')}-config.json`; a.click(); URL.revokeObjectURL(url)
}
const sending = ref(false)
async function cmd(command: 'reload' | 'restart') {
  if (sending.value) return
  const target = id.value
  sending.value = true
  try {
    const queued = await hostsStore.enqueueCommand(target, command)
    if (id.value === target) commandId.value = queued.id
  } catch (error) {
    if (id.value === target) notify(t(isAxiosError(error) && error.response?.status === 409 ? 'hosts.cmd.active' : 'hosts.cmd.failed'))
  } finally { sending.value = false }
}
async function onManageSaved() { showManage.value = false; await hostsStore.fetchHosts() }
function notify(m: string) { toast.value = m; setTimeout(() => (toast.value = ''), 2200) }

const router = useRouter()
useWorkspace((ui, classic) => {
  const device = host.value
  const operate = device && !isSelf.value && (auth.isAdmin || device.access?.operate)
  return {
    screen: 'traffic', title: displayName(device?.name, t('nav.devices')),
    back: ui.action('back', t('nav.devices'), () => router.push('/devices')),
    hero: { title: statusText.value, detail: toast.value || (commandId.value ? text('已提交命令，查看回执了解进度','Command submitted. Check receipts for progress.') : ''),
      tone: online.value ? 'good' : 'neutral' },
    stats: [
      { label: t('device.mon.down'), value: rate(tel.value.down) },
      { label: t('device.mon.up'), value: rate(tel.value.up) },
      { label: t('device.mon.conns'), value: String(tel.value.conn_count ?? '—') },
    ],
    actions: [
      ...(operate ? (['reload', 'restart'] as const).map(command => ui.action(command, t('hosts.' + command), () => {
        if (window.confirm(t('hosts.' + command) + ' · ' + device.name + '?')) void cmd(command)
      }, { disabled: sending.value })) : []),
      ...(device && auth.isAdmin ? [ui.action('edit', t('hosts.edit'), () => { classic(); showManage.value = true })] : []),
      ui.action('receipts', text('命令回执','Receipts'), classic),
    ],
    sections: [{ title: text('设备详情','Device details'), items: tabs.value.map(item =>
      ui.item('detail:' + item.key, item.label, () => { classic(); tab.value = item.key })) }],
  }
})
</script>

<style scoped>
.route-dialog { margin:auto; border:0; color:var(--ink-primary); overflow-wrap:anywhere }
.route-dialog::backdrop { background:rgba(12,25,52,.42) }
.back-link { font-size: 0.78rem; color: var(--ink-muted); text-decoration: none; }
.back-link:hover { color: var(--accent); }
.online-dot { display: inline-block; width: 9px; height: 9px; border-radius: 50%; margin-right: 0.4rem; vertical-align: middle; }
.online-dot.on { background: var(--ok); box-shadow: 0 0 0 3px var(--ok-bg); }
.online-dot.off { background: #cbc4b8; }
.kind-badge { font-family: var(--font-mono); font-size: 0.55rem; font-weight: 700; padding: 0.1rem 0.38rem; border-radius: 4px; margin-left: 0.4rem; vertical-align: middle; }
.kind-self { background: var(--paper-border); color: var(--ink-secondary); }
.kind-tailscale { background: var(--accent-subtle); color: var(--accent); }

.tabs { display: flex; flex-wrap: wrap; gap: 0.25rem; border-bottom: 1px solid var(--paper-border); margin: 0.5rem 0 1.25rem; }
.tab { background: none; border: none; padding: 0.5rem 0.9rem; font-size: 0.85rem; color: var(--ink-secondary); border-bottom: 2px solid transparent; cursor: pointer; }
.tab.active { color: var(--accent); border-bottom-color: var(--accent); font-weight: 600; }

.code-pre { font-family: var(--font-mono); font-size: 0.72rem; line-height: 1.55; background: #1c1a17; color: #d8d0c4; padding: 1rem 1.25rem; border-radius: var(--radius-sm); overflow: auto; max-height: 68vh; white-space: pre; margin: 0; }
.card { padding: 1.25rem 1.5rem; }
.stat-card { display: flex; flex-direction: column; gap: 0.3rem; }
.stat-k { font-size: 0.7rem; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; color: var(--ink-muted); }
.stat-v { font-size: 1.5rem; font-weight: 700; font-family: var(--font-mono); }
.section-title { font-size: 0.95rem; font-weight: 650; margin: 0; }

.conn-table { display: flex; flex-direction: column; }
.conn-row { display: grid; grid-template-columns: 2fr 2fr 0.7fr 0.7fr; gap: 0.6rem; padding: 0.4rem 0.2rem; border-bottom: 1px solid var(--paper-border); font-size: 0.8rem; align-items: center; }
.conn-head { font-size: 0.65rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--ink-muted); font-weight: 600; }
.conn-row .num { font-family: var(--font-mono); text-align: right; font-size: 0.72rem; }

.domain-note { display: flex; align-items: flex-start; justify-content: space-between; gap: 1rem; padding: 0.85rem 1rem; border: 1px solid var(--paper-border); border-radius: var(--radius-sm); background: var(--paper-bg); }
.domain-note strong { font-size: 0.86rem; color: var(--ink-primary); }
.domain-note p { margin: 0.25rem 0 0; max-width: 850px; color: var(--ink-secondary); font-size: 0.74rem; line-height: 1.55; }
.domain-summary { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 0.8rem; }
.domain-stat { display: flex; flex-direction: column; gap: 0.25rem; padding: 0.85rem 1rem; }
.domain-stat span { color: var(--ink-muted); font-size: 0.68rem; text-transform: uppercase; letter-spacing: 0.04em; }
.domain-stat strong { font: 700 1.25rem var(--font-mono); color: var(--ink-primary); }
.domain-stat.attention strong { color: var(--warn); }
.domain-search { width: min(420px, 100%); }
.domain-table-card { padding: 0.35rem 0.7rem 0.65rem; }
.domain-table-wrap { overflow-x: auto; }
.more-domains { display:block; margin:1rem auto; }
.domain-row { min-width: 1000px; display: grid; grid-template-columns: 1.7fr 1.65fr 0.5fr 0.65fr 0.65fr 1.5fr 0.6fr; gap: 0.75rem; align-items: center; padding: 0.62rem 0.4rem; border-bottom: 1px solid var(--paper-border); font-size: 0.8rem; }
.domain-head { color: var(--ink-muted); font-size: 0.65rem; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; }
.domain-name, .route-path { min-width: 0; display: flex; align-items: center; gap: 0.4rem; }
.route-path .badge { flex: none; }
.domain-row .num { text-align: right; font: 0.72rem var(--font-mono); }
.domain-count { color: var(--ink-primary); font-weight: 650 !important; }
.domain-no-match { padding: 1rem 0.4rem; }

.log-box { height: 62vh; min-height: 320px; overflow-y: auto; background: #1c1a17; border-radius: var(--radius-sm); padding: 0.85rem 1.1rem; font-family: var(--font-mono); font-size: 0.74rem; line-height: 1.7; }
.log-line { color: #d8d0c4; white-space: pre-wrap; word-break: break-all; }
.diag-select { max-width: 560px; }
.diag-card { padding: 1.5rem; }
.diag-summary { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 0.7rem; }
.diag-summary div { display: flex; flex-direction: column; padding: 0.7rem 0.8rem; border-radius: var(--radius-sm); background: var(--paper-bg); }
.diag-summary span { color: var(--ink-muted); font-size: 0.68rem; text-transform: uppercase; letter-spacing: 0.04em; }
.diag-summary strong { color: var(--ink-primary); font-size: 0.82rem; margin-top: 0.2rem; word-break: break-word; }
.diag-heading { font-size: 0.78rem; color: var(--ink-secondary); margin: 1.1rem 0 0.45rem; text-transform: uppercase; letter-spacing: 0.04em; }
.diag-json { max-height: 260px; overflow: auto; padding: 0.8rem 1rem; border-radius: var(--radius-sm); background: #1c1a17; color: #d8d0c4; font: 0.72rem/1.55 var(--font-mono); white-space: pre-wrap; }
.diag-log-box { height: 52vh; }
@media (max-width: 680px) {
  .tabs { border: none; }
  .tab { min-height: 42px; padding-inline: 0.72rem; background: var(--paper-surface); border-bottom: none; }
  .tab.active { background: var(--accent-subtle); }
  .page-header h2 { overflow-wrap: anywhere; }
  .diag-summary, .domain-summary { grid-template-columns: 1fr; }
  .domain-note, .domain-toolbar { align-items: stretch; flex-direction: column; }
}
</style>

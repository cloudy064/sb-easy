<script setup lang="ts">
import { computed, defineAsyncComponent, nextTick, onBeforeUnmount, onMounted, ref, shallowRef, watch } from 'vue'
import { createWorkspace, displayName, mountWorkspace, type Page as WorkspacePage, type Controls } from '../../../shared/web/workspace'
import { choiceKey, nodeChoices } from './lib/nodeChoices'
import { bytes } from './lib/dashboard'
import AppIcon from './components/AppIcon.vue'
import ServiceRouting from './components/ServiceRouting.vue'
import NshDirectory from './components/NshDirectory.vue'
import { useDirectory } from './useDirectory'
import TailscalePanel from './components/TailscalePanel.vue'
import LocalGroupEditor from './components/LocalGroupEditor.vue'
import UsageModePanel from './components/UsageMode.vue'
import HealthSettingsPanel from './components/HealthSettings.vue'
import { subscriptionNotices } from './lib/health'
import { panelProtocol } from './lib/protocol'
import type { ExtensionId, ExtensionInfo } from './lib/protocol'
import { rates, shortVersion, nodeKind, telemetryMethod } from './lib/dashboard'
import brandMark from './mark.svg'
import TrafficSummary from './components/TrafficSummary.vue'
import { BridgeError, findLocalTransport, NativeBridge } from './lib/bridge'
import { previewEnrollment } from './lib/enrollment'
import { configStage } from './lib/config'
import { connectionActions, runtimeDetail } from './lib/connection'
import type { HealthPolicy, SubscriptionImport, ManagementSettings, LocalRoutingGroup, ConfigSummary, EnrollmentResult, HelloResult, Method, StatusResult, ConfigInspection, RuntimeSummary, ProxyNode } from './lib/protocol'

const SubscriptionsPanel = defineAsyncComponent(() => import('./components/SubscriptionsPanel.vue'))
const ManagementSettingsPanel = defineAsyncComponent(() => import('./components/ManagementSettings.vue'))
const UpdatesPanel = defineAsyncComponent(() => import('./components/UpdatesPanel.vue'))
const RoutingDiagnostics = defineAsyncComponent(() => import('./components/RoutingDiagnostics.vue'))
const DiagnosticUploadPanel = defineAsyncComponent(() => import('./components/DiagnosticUploadPanel.vue'))
const ExtensionView = defineAsyncComponent(() => import('./components/ExtensionView.vue'))
const ExtensionsPanel = defineAsyncComponent(() => import('./components/ExtensionsPanel.vue'))
const NetworkToolsView = defineAsyncComponent(() => import('./components/NetworkToolsView.vue'))
const LogsView = defineAsyncComponent(() => import('./components/LogsView.vue'))
const PreferencesPanel = defineAsyncComponent(() => import('./components/PreferencesPanel.vue'))

type ConnectionState = 'checking' | 'online' | 'offline' | 'host_missing'
const bridge = new NativeBridge(findLocalTransport())
type Page = 'connections' | 'logs' | 'rules' | 'extensions' | 'http-debug' | 'capture' | 'statistics' | 'network-tools' | 'overview' | 'proxies' | 'profiles' | 'activity' | 'settings' | 'diagnostics'
const page = ref<Page>('overview')
const hasOpenedSettings = ref(false)
const toolsOpen = ref(true)
const menuOpen = ref(false)
const modeOpen = ref(false)
const menuToggle = ref<HTMLButtonElement>()
const menuClose = ref<HTMLButtonElement>()
const compactLayout = window.matchMedia('(max-width: 760px)')
function closeMenu() { menuOpen.value = false }
watch(menuOpen, open => {
  if (compactLayout.matches) (open ? menuClose : menuToggle).value?.focus()
}, { flush: 'post' })

const theme = ref<'system' | 'light' | 'dark'>('system')
const colorScheme = window.matchMedia('(prefers-color-scheme: dark)')
const systemDark = ref(colorScheme.matches)
const dark = computed(() => theme.value === 'dark' || (theme.value === 'system' && systemDark.value))
function updateSystemTheme() { systemDark.value = colorScheme.matches }
const extensions = ref<ExtensionInfo[]>([])
const enabledExtensions = computed(() => extensions.value.filter(e => e.installed && e.enabled && e.id !== 'network-tools'))
const extensionPage = computed(() => enabledExtensions.value.find(e => e.id === page.value))
const captureEnabled = computed(() => enabledExtensions.value.some(e => e.id === 'capture'))
function openExtension(id: ExtensionId){selectPage(id === 'network-tools' ? 'connections' : id)}
watch(extensions, () => { if (['capture','statistics','network-tools','http-debug'].includes(page.value) && !extensionPage.value) page.value = 'extensions' })
const navigation: { id: Page; label: string; description: string }[] = [
  { id: 'extensions', label: '扩展商店', description: '按需安装高级功能，让基础代理保持简单。' },
  { id: 'overview', label: '连接概览', description: '查看本机代理状态和实时流量。' },
  { id: 'proxies', label: '节点与订阅', description: '按来源管理节点，添加只在本机使用的订阅。' },
  { id: 'connections', label: '活动连接', description: '查看当前连接、应用和实际出口。' },
  { id: 'logs', label: '运行日志', description: '查看内核运行日志，排查连接问题。' },
  { id: 'rules', label: '规则详情', description: '查看当前生效和已下载的分流规则。' },
  { id: 'statistics', label: '流量统计', description: '按应用、域名与 host 查看累计流量和出站记录。' },
  { id: 'http-debug', label: 'HTTP(S) 抓包', description: '查看明文请求与响应，修改、重放并导出会话。' },
  { id: 'capture', label: '网络包采集', description: '原始 PCAP 用于网络层诊断；查看 HTTPS 明文请使用 HTTP(S) 抓包插件。' },
  { id: 'profiles', label: '配置管理', description: '同步、校验并管理此设备的服务端配置。' },
  { id: 'activity', label: '活动记录', description: '查看本次打开界面后的连接与操作记录。' },
]
const currentPage = computed(() => navigation.find(item => item.id === page.value) ??
  (page.value === 'settings'
    ? { label: '设置', description: '管理外观、状态刷新和设备信息。' }
    : { label: '连接诊断', description: '查看节点延迟和路由测试结果。' }))
const inspection = shallowRef<ConfigInspection | null>(null)
const catalogIssue = ref('')
const runtime = shallowRef<RuntimeSummary | null>(null)
const liveNodes = shallowRef<ProxyNode[] | null>(null)
const runtimeIssue = ref('')
const telemetryBusy = ref(false)
const catalogSource = ref<'active' | 'candidate'>('active')
const search = ref('')
const pendingRouting = ref('')
const routingNodes = computed(() => ((config.value?.routing_live ? inspection.value?.active : inspection.value?.candidate)?.nodes ?? []).filter(node => node.type !== 'block' && !node.tag.startsWith('sb-easy-local-')).map(node => ({ ...node, label: nodeLabel(node.tag), source: sourceMap.value.get(node.tag)?.name })))
const routingGroups = computed(() => (config.value?.routing_groups ?? []).map(group => {
  const current = config.value?.health?.groups.find(state => state.id === group.id)?.selected
  return group.mode === 'automatic' && config.value?.routing_live && current ? { ...group, outbound: current } : group
}))
const sourceFilter = ref('')
const subscriptionSummary = computed(() => config.value?.subscriptions)
const subscriptionWarnings = computed(() => subscriptionNotices(subscriptionSummary.value?.local ?? [], Date.now() / 1000))
const sourceMap = computed(() => {
  const map = new Map<string, { key: string; name: string }>()
  for (const scope of ['managed', 'local'] as const) for (const sub of subscriptionSummary.value?.[scope] ?? [])
    for (const tag of sub.tags) map.set(tag, { key: `${scope}:${sub.id}`, name: sub.name })
  return map
})
function nodeLabel(tag: string): string { return tag.replace(/^local-[a-f0-9-]{36}\//, '') }
const nodeFilter = ref('all')
const autoRefresh = ref(true)
const ipv6Network = computed(() => {
  const v = status.value?.ipv6
  if (!v?.checked) return '尚未检测'
  if (v.native_route) return '具备联网条件，未实测'
  return v.global_address ? '有公网地址，缺少默认路由' : '未发现公网 IPv6'
})
const ipv6Tunnel = computed(() => {
  if (!status.value?.ipv6?.checked) return '尚未检测'
  if (!status.value.core_running) return '连接未启动'
  return status.value.ipv6.tun_route ? '已检测到 IPv6 接管路由' : '未检测到 IPv6 接管路由'
})
const history = shallowRef<{ up: number; down: number }[]>([])
const activities = ref<{ id: number; time: string; title: string; detail: string; failed: boolean }[]>([])
let activityId = 0
let telemetryTimer: ReturnType<typeof setTimeout> | undefined
const catalog = computed(() => catalogSource.value === 'active' ? inspection.value?.active : inspection.value?.candidate)
const displayNodes = computed(() => (catalogSource.value === 'active' && liveNodes.value?.length ? liveNodes.value : catalog.value?.nodes ?? []).filter(node => !node.tag.startsWith('sb-easy-local-')))
const groups = computed(() => displayNodes.value.filter(item => item.member_count > 0))
const { available: hasDirectory, compact, failed: directoryFailed, toggle, fallback } = useDirectory()
const filteredNodes = computed(() => {
  const query = compact.value ? '' : search.value.toLowerCase()
  if (!query && !sourceFilter.value && nodeFilter.value === 'all') return displayNodes.value
  return displayNodes.value.filter(item =>
    (!sourceFilter.value || (sourceMap.value.get(item.tag)?.key ?? 'unknown') === sourceFilter.value) &&
    (nodeFilter.value === 'all' || (nodeFilter.value === 'groups' ? item.member_count > 0 : item.member_count === 0)) &&
    (!query || `${item.tag} ${item.type} ${item.selected}`.toLowerCase().includes(query)))
})
const directoryNodes = computed(() => ({
  title: sourceLabel.value,
  action: '详情',
  rows: filteredNodes.value.map((node, index) => ({
    id: JSON.stringify([catalogSource.value, index, node.tag]),
    name: nodeLabel(node.tag) || '未命名出站',
    detail: nodeKind(node.type) + (node.tag === catalog.value?.final ? ' · 默认出口' : ''),
    group: sourceMap.value.get(node.tag)?.name || '其他 / 未知来源',
    latency: node.delay || null,
  })),
}))
const selectedRow = ref('')
const detailNode = computed(() => {
  const index = directoryNodes.value.rows.findIndex(row => row.id === selectedRow.value)
  return filteredNodes.value[index]
})
const runningCatalog = computed(() => inspection.value?.active ?? inspection.value?.candidate)
const proxyEndpoint = computed(() => runningCatalog.value?.inbounds.find(item => ['mixed', 'socks', 'http'].includes(item.type)))
const sourceLabel = computed(() => catalogSource.value === 'active' ? '当前运行配置' : '已下载候选配置')
function selectPage(value: Page): void {
  if (page.value !== value && !operation.value && !actionFailed.value) actionNotice.value = ''
  page.value = value
  menuOpen.value = false
  if (['profiles', 'rules', 'activity'].includes(value)) toolsOpen.value = true
  search.value = ''
  window.scrollTo({ top: 0 })
}
function record(title: string, detail: string, failed = false): void {
  activities.value.unshift({ id: ++activityId, time: new Date().toLocaleTimeString('zh-CN', { hour12: false }), title, detail, failed })
  activities.value = activities.value.slice(0, 100)
}
watch(dark, value => {
  document.documentElement.dataset.theme = value ? 'dark' : 'light'
}, { immediate: true })
watch([theme, autoRefresh], () => {
  try { localStorage.setItem('sb-easy-display', JSON.stringify({ theme: theme.value, autoRefresh: autoRefresh.value })) } catch { /* Settings still apply for this window. */ }
})
function resetTelemetry() {
  runtime.value = null
  history.value = []
  liveNodes.value = null
  runtimeIssue.value = ''
}

const sampleMethod = computed(() =>
  telemetryMethod(page.value, catalogSource.value, hello.value?.supported_methods ?? []))
watch([page, catalogSource], () => {
  resetTelemetry()
  if (!document.hidden) void readTelemetry()
})
async function readTelemetry(): Promise<void> {
  const method = sampleMethod.value
  if (destroyed || telemetryBusy.value || locked.value || !status.value?.core_running || !method) return
  telemetryBusy.value = true
  const activePage = page.value
  const etag = status.value.config?.active_etag
  const stale = () => destroyed || activePage !== page.value || method !== sampleMethod.value ||
    locked.value || !status.value?.core_running || status.value.config?.active_etag !== etag
  try {
    const sample = await bridge.request(method, {}, { timeoutMs: 6_000 })
    if (stale() || sample.etag !== etag) return
    runtimeIssue.value = ''
    if (activePage === 'proxies' && 'nodes' in sample) {
      liveNodes.value = sample.nodes
      return
    }
    const rate = rates(runtime.value, sample)
    history.value = rate ? [...history.value.slice(-29), rate] : []
    runtime.value = sample
  } catch (error) {
    if (!stale()) {
      resetTelemetry()
      runtimeIssue.value = errorMessage(error)
    }
  } finally {
    telemetryBusy.value = false
    if (!destroyed && !document.hidden && (activePage !== page.value || method !== sampleMethod.value)) void readTelemetry()
  }
}
async function pollTelemetry(): Promise<void> {
  if (destroyed) return
  if (autoRefresh.value && document.visibilityState === 'visible') await readTelemetry()
  if (!destroyed) telemetryTimer = setTimeout(() => void pollTelemetry(), 2_000)
}

const connection = ref<ConnectionState>(bridge.available ? 'checking' : 'host_missing')
const busy = ref(false)
const hello = ref<HelloResult | null>(null)
const enrollment = ref<EnrollmentResult | null>(null)
const status = ref<StatusResult | null>(null)
const issue = ref<BridgeError | null>(null)
const checkedAt = ref<Date | null>(null)
const config = ref<ConfigSummary | null>(null)
const configIssue = ref('')
const operation = ref<'preferences' | 'health' | 'mode' | 'management' | 'probe' | 'subscription' | 'service' | 'routing' | 'enroll' | 'forget' | 'sync' | 'validate' | 'start' | 'stop' | null>(null)
const enrollmentUri = ref('')
const confirmForget = ref(false)
const actionNotice = ref('')
const actionFailed = ref(false)
const locked = computed(() => busy.value || operation.value !== null)
const deviceStateError = computed(() => status.value?.error ?? enrollment.value?.error ?? null)
const enrollmentPreview = computed(() => {
  if (!enrollmentUri.value.trim()) return { preview: null, error: '' }
  try { return { preview: previewEnrollment(enrollmentUri.value), error: '' } }
  catch (error) { return { preview: null, error: error instanceof Error ? error.message : '注册链接无效' } }
})
let destroyed = false
let refreshTimer: ReturnType<typeof setInterval> | undefined
let runtimeTimer: ReturnType<typeof setTimeout> | undefined
let runtimeGeneration = 0

const needsEnrollment = computed(() => !enrollment.value?.enrolled && status.value?.mode !== 'independent')
const modeLabel = computed(() => status.value?.mode === 'independent' ? '本机独立' : enrollment.value?.enrolled ? '中心受管' : '尚未配置')
const phaseLabels: Record<string, string> = {
  UNENROLLED: '等待设备注册', STOPPED: '已断开', STARTING: '正在启动',
  RUNNING: '内核运行中', STOPPING: '正在停止', ROLLING_BACK: '正在恢复配置',
  ERROR: '运行异常', DEGRADED: '需要恢复连接',
}

const stateLabel = computed(() => {
  if (connection.value === 'host_missing') return '请从托盘打开网页'
  if (connection.value === 'checking') return '正在检查服务'
  if (connection.value === 'offline') return '服务不可用'
  if (deviceStateError.value) return '本地设备状态不可用'
  if (status.value?.phase === 'RUNNING') return '代理已连接'
  return phaseLabels[status.value?.phase ?? ''] ?? '未知运行状态'
})
const serviceLabel = computed(() => ({
  checking: '正在检查', online: '已连接', offline: '离线', host_missing: '不可用',
})[connection.value])
const stateDetail = computed(() => {
  if (connection.value === 'host_missing') return '右键点击 Windows 通知区域的 sb-easy 图标，选择“打开网页管理”。该入口会为当前浏览器标签页建立本机管理会话。'
  if (connection.value === 'checking') return '正在准备本地后台并读取设备状态，首次打开可能需要几秒。'
  if (connection.value === 'offline') return '本地后台暂未就绪。刷新状态会尝试自动恢复，具体原因见下方提示。'
  if (deviceStateError.value) return '本地设备资料无法读取，已有文件保持原样。请先修复存储问题；此时不能重新注册或覆盖设备状态。'
  if (status.value?.mode === 'independent') return runtimeDetail(status.value)
  if (!enrollment.value?.enrolled) return supports('mode.set')
    ? '可使用管理面板生成的注册链接，也可在下方选择独立模式。'
    : '请在下方粘贴管理面板生成的注册链接。'
  if (status.value?.phase === 'RUNNING') return '可在下方切换出口，已有连接不受影响。'
  return status.value ? runtimeDetail(status.value) : '正在读取本机内核状态。'
})
const checkedTime = computed(() => checkedAt.value?.toLocaleTimeString('zh-CN', { hour12: false }) ?? '尚未检查')
const deviceLabel = computed(() => deviceStateError.value ? '无法读取' : status.value?.mode === 'independent' ? '独立模式' : enrollment.value ? enrollment.value.enrolled ? '已注册' : '待注册' : '尚未读取')
const coreLabel = computed(() => status.value ? status.value.core_running ? '运行中' : '未运行' : '尚未读取')
const deviceMetadata = computed(() => enrollment.value ?? status.value)
const configMetadata = computed(() => {
  const summary = config.value ?? status.value?.config ?? enrollment.value?.config
  if (!summary) return null
  // A status poll can clear activation while the candidate summary stays valid.
  const runtime = status.value?.config
  return runtime ? { ...summary, active_etag: runtime.active_etag, last_good_etag: runtime.last_good_etag } : summary
})
const stage = computed(() => configStage(configMetadata.value, status.value))
const controls = computed(() => connectionActions(status.value, configMetadata.value))
const profileName = computed(() => config.value?.profile?.name ?? deviceMetadata.value?.profile?.name ?? '尚未分配')
const supports = (method: Method) => hello.value?.supported_methods.includes(method) === true
const diagnosticTarget = computed(() => {
  const current = status.value
  if (!current?.enrolled || current.mode !== 'managed' || deviceStateError.value ||
      !supports('diagnostics.preview') || !supports('diagnostics.upload') ||
      !current.host_id || !current.server_origin || !panelProtocol(current.server_origin)) return null
  return { host_id: current.host_id, server_origin: current.server_origin }
})
const canAct = (method: Method) => connection.value === 'online' && !locked.value && !deviceStateError.value && supports(method)

watch(actionNotice, value => { if (value) record(actionFailed.value ? '操作需要检查' : '操作完成', value, actionFailed.value) })
watch(() => status.value?.phase, (value, old) => {
  if (value && value !== old) record(phaseLabels[value] ?? value, status.value ? runtimeDetail(status.value) : '')
  if (value !== 'RUNNING') {
    resetTelemetry()
    if (inspection.value) inspection.value = { ...inspection.value, active: null }
  }
})

function errorMessage(error: unknown): string {
  if (error instanceof BridgeError) {
    const messages: Record<string, string> = { ROUTING_NODE_UNAVAILABLE: '所选节点已从配置移除，请选择其他节点或恢复服务器设置。', ROUTING_UNSUPPORTED: '此分组或 DNS 结构无法安全覆盖，请恢复服务器设置。', LIVE_ROUTING_UNAVAILABLE: '当前内核尚未包含此分组，请先应用新版配置。', LIVE_ROUTING_UNCERTAIN: '切换回滚未能确认，请刷新并检查当前出口。' }
    if (messages[error.code]) return messages[error.code]!
  }
  return error instanceof Error ? error.message : '操作未完成，请刷新状态后检查'
}

async function startService(): Promise<void> {
  if (locked.value || !bridge.available) return
  operation.value = 'service'
  try {
    await bridge.request('service.start', {}, { timeoutMs: 300_000 })
    record('后台服务已启动', '管理员授权完成，正在重新连接后台。')
    issue.value = null
  } catch (error) {
    issue.value = error instanceof BridgeError ? error : new BridgeError('SERVICE_START_FAILED', errorMessage(error))
    record('后台服务未启动', issue.value.message, true)
    return
  } finally { operation.value = null }
  if (!destroyed) await refresh()
}

async function refresh(): Promise<void> {
  if (locked.value) return
  busy.value = true
  issue.value = null
  configIssue.value = ''
  if (connection.value !== 'online') connection.value = bridge.available ? 'checking' : 'host_missing'
  try {
    const greeting = await bridge.request('protocol.hello', {}, { timeoutMs: 20_000 })
    if (destroyed) return
    hello.value = greeting
    if (!['enrollment.status', 'status.get'].every(method => greeting.supported_methods.includes(method))) {
      throw new BridgeError('unsupported_methods', '服务版本不支持此界面所需的状态查询')
    }
    const [device, runtime, summary] = await Promise.all([
      bridge.request('enrollment.status', {}), bridge.request('status.get', {}),
      greeting.supported_methods.includes('config.summary')
        ? bridge.request('config.summary', {}).then(result => ({ result, error: '' }))
          .catch(error => ({ result: null, error: errorMessage(error) }))
        : Promise.resolve({ result: null, error: '' }),
    ])
    if (destroyed) return
    if (device.enrolled !== runtime.enrolled) {
      throw new BridgeError('inconsistent_state', '设备授权状态发生变化，请刷新后重试')
    }
    enrollment.value = device
    status.value = runtime
    if (device.error || runtime.error) {
      enrollmentUri.value = ''
      confirmForget.value = false
    }
    if (greeting.supported_methods.includes('extensions.list')) {
      try { extensions.value = (await bridge.request('extensions.list')).extensions } catch { extensions.value = [] }
    }
    config.value = summary.result
    configIssue.value = summary.error
    connection.value = 'online'
    if (greeting.supported_methods.includes('config.inspect') && !device.error && !runtime.error) {
      try { const result = await bridge.request('config.inspect', {}); if (!destroyed) { inspection.value = result; catalogIssue.value = result.routing_warning ? '部分本地覆盖已失效，相关规则暂显示服务器配置。请重新选择节点或恢复服务器设置。' : '' } }
      catch (error) { inspection.value = null; catalogIssue.value = errorMessage(error) }
    } else { inspection.value = null; catalogIssue.value = '' }
  } catch (error) {
    if (destroyed) return
    issue.value = error instanceof BridgeError ? error : new BridgeError('unexpected_error', '无法读取服务状态')
    connection.value = bridge.available ? 'offline' : 'host_missing'
    status.value = null; enrollment.value = null; config.value = null; inspection.value = null; runtime.value = null
  } finally {
    if (!destroyed) {
      busy.value = false
      checkedAt.value = new Date()
      void readTelemetry()
    }
  }
}

function focusEnrollment() {
  document.getElementById('enrollment-uri')?.focus()
}
async function enroll(): Promise<void> {
  if (!canAct('enrollment.apply') || !enrollmentPreview.value.preview || enrollment.value?.enrolled) return
  const uri = enrollmentUri.value.trim()
  // Clear the DOM and reactive model before the one-time credential is sent.
  enrollmentUri.value = ''
  operation.value = 'enroll'
  actionNotice.value = ''
  actionFailed.value = false
  try {
    enrollment.value = await bridge.request('enrollment.apply', { uri }, { timeoutMs: 45_000 })
    operation.value = 'sync'
    actionNotice.value = '设备注册成功，正在同步最新配置…'
    try {
      config.value = await bridge.request('config.refresh', {}, { timeoutMs: 45_000 })
      actionNotice.value = '设备已注册，最新配置已同步。点击启动连接即可使用。'
    } catch (error) {
      actionFailed.value = true
      actionNotice.value = `设备已注册，但配置同步失败：${errorMessage(error)}。可以重试同步，无需再次注册。`
    }
  } catch (error) {
    actionFailed.value = true
    actionNotice.value = `${errorMessage(error)}。注册链接已清空；若结果不明确，请先检查设备状态，勿重复兑换同一个注册码。`
  } finally {
    enrollmentUri.value = ''
    operation.value = null
    if (!destroyed) await refresh()
  }
}

async function forget(): Promise<void> {
  if (!confirmForget.value || !canAct('enrollment.forget') || !controls.value.canForget) return
  operation.value = 'forget'
  actionNotice.value = ''
  actionFailed.value = false
  enrollmentUri.value = ''
  try {
    enrollment.value = await bridge.request('enrollment.forget', {}, { timeoutMs: 45_000 })
    config.value = null
    confirmForget.value = false
    actionNotice.value = '已清除此设备的本地注册信息和配置。再次使用需要新的注册链接。'
  } catch (error) {
    actionFailed.value = true
    actionNotice.value = errorMessage(error)
  } finally {
    operation.value = null
    if (!destroyed) await refresh()
  }
}

async function resolveConfig(keepLocal: boolean) {
  if (!canAct('config.resolve')) return
  operation.value = 'sync'
  try {
    config.value = await bridge.request('config.resolve', { keep_local: keepLocal }, { timeoutMs: 45_000 })
  } catch (error) { actionFailed.value = true; actionNotice.value = errorMessage(error) }
  finally { operation.value = null; if (!destroyed) await refresh() }
}

async function downloadConfig(): Promise<void> {
  if (!canAct('config.refresh') || !enrollment.value?.enrolled) return
  operation.value = 'sync'
  actionNotice.value = ''
  actionFailed.value = false
  try {
    config.value = await bridge.request('config.refresh', {}, { timeoutMs: 45_000 })
    actionNotice.value = configStage(config.value, status.value).detail
  } catch (error) {
    actionFailed.value = true
    actionNotice.value = errorMessage(error)
  } finally {
    operation.value = null
    if (!destroyed) await refresh()
  }
}

async function setServiceRouting(group: string, mode: 'node' | 'default' | 'server', node?: string): Promise<void> {
  if (!canAct('routing.set')) return
  if (mode === 'node' && !node) return
  pendingRouting.value = group
  operation.value = 'routing'
  actionNotice.value = ''
  actionFailed.value = false
  try {
    const params = mode === 'node' ? { group, mode, node: node! } : { group, mode }
    config.value = await bridge.request('routing.set', params, { timeoutMs: 45_000 })
    actionNotice.value = config.value.routing_live ? '出口已切换，新连接立即生效。已有连接继续使用原出口。' : '出口已保存，下次连接生效。'

  } catch (error) {
    actionFailed.value = true
    actionNotice.value = '切换未确认，请以刷新后的出口为准。' + errorMessage(error)
  } finally {
    pendingRouting.value = ''
    operation.value = null
    if (!destroyed) await refresh()
  }
}

async function changeMode(mode: 'managed' | 'independent'): Promise<void> {
  if (!canAct('mode.set') || status.value?.core_running) return
  operation.value = 'mode'; actionNotice.value = ''; actionFailed.value = false
  try {
    status.value = await bridge.request('mode.set', { mode }, { timeoutMs: 15000 })
    actionNotice.value = mode === 'independent' ? '已切换到独立模式，可导入本机订阅。' : '已切换到受管模式。'
    if (mode === 'managed' && !status.value.enrolled) selectPage('profiles')
  } catch (error) { actionFailed.value = true; actionNotice.value = errorMessage(error) }
  finally { operation.value = null; if (!destroyed) await refresh() }
}

async function changeManagement(settings: Partial<ManagementSettings>): Promise<void> {
  if (!canAct('management.settings.set')) return
  operation.value = 'management'; actionNotice.value = ''; actionFailed.value = false
  try {
    const management = await bridge.request('management.settings.set', settings, { timeoutMs: 15000 })
    if (status.value) status.value = { ...status.value, management }
    actionNotice.value = '后台管理设置已保存。'
  } catch (error) { actionFailed.value = true; actionNotice.value = errorMessage(error) }
  finally { operation.value = null; if (!destroyed) await refresh() }
}
async function saveHealthPolicy(policy: HealthPolicy): Promise<void> {
  if (!canAct('routing.health.set')) return
  operation.value = 'health'; actionNotice.value = ''; actionFailed.value = false
  try { config.value = await bridge.request('routing.health.set', policy); actionNotice.value = '健康探测设置已保存。' }
  catch (error) { actionFailed.value = true; actionNotice.value = errorMessage(error) }
  finally { operation.value = null; if (!destroyed) await refresh() }
}
async function saveAutomaticGroup(group: string, candidates: string[]): Promise<void> {
  if (!canAct('routing.automatic.set')) return
  operation.value = 'health'; actionNotice.value = ''; actionFailed.value = false
  try { config.value = await bridge.request('routing.automatic.set', { group, candidates }, { timeoutMs: 45000 }); actionNotice.value = '自动候选组已保存；仅在所选节点之间切换。' }
  catch (error) { actionFailed.value = true; actionNotice.value = errorMessage(error) }
  finally { operation.value = null; if (!destroyed) await refresh() }
}
async function checkHealth(): Promise<void> {
  if (!canAct('routing.health.check')) return
  operation.value = 'health'; actionNotice.value = ''; actionFailed.value = false
  try { config.value = await bridge.request('routing.health.check', {}); actionNotice.value = '已安排后台健康探测，结果会在完成后更新。' }
  catch (error) { actionFailed.value = true; actionNotice.value = errorMessage(error) }
  finally { operation.value = null; if (!destroyed) await refresh() }
}
async function saveLocalGroup(group: LocalRoutingGroup): Promise<void> {
  if (!canAct('routing.group_save')) return
  operation.value = 'routing'; pendingRouting.value = group.id; actionNotice.value = ''; actionFailed.value = false
  try {
    config.value = await bridge.request('routing.group_save', group, { timeoutMs: 45000 })
    actionNotice.value = config.value.routing_live ? '自定义分组已保存并应用。' : '自定义分组已保存，下次连接生效。'
  } catch (error) { actionFailed.value = true; actionNotice.value = errorMessage(error) }
  finally { pendingRouting.value = ''; operation.value = null; if (!destroyed) await refresh() }
}
async function removeLocalGroup(id: string): Promise<void> {
  if (!canAct('routing.group_remove')) return
  operation.value = 'routing'; pendingRouting.value = id; actionNotice.value = ''; actionFailed.value = false
  try {
    config.value = await bridge.request('routing.group_remove', { id }, { timeoutMs: 45000 })
    actionNotice.value = '自定义分组已删除，相关流量恢复其他规则。'
  } catch (error) { actionFailed.value = true; actionNotice.value = errorMessage(error) }
  finally { pendingRouting.value = ''; operation.value = null; if (!destroyed) await refresh() }
}
function preferencesBusy(value: boolean) { operation.value = value ? 'preferences' : null }
function probeBusy(value: boolean) { operation.value = value ? 'probe' : null }

async function changeSubscription(action: 'add' | 'refresh' | 'remove', id: string, input?: SubscriptionImport): Promise<void> {
  const method = action === 'add' ? 'subscriptions.import' : action === 'refresh' ? 'subscriptions.refresh' : 'subscriptions.remove'
  if (!canAct(method)) return
  operation.value = 'subscription'; actionNotice.value = ''; actionFailed.value = false
  try {
    if (action === 'remove') config.value = await bridge.request('subscriptions.remove', { id }, { timeoutMs: 45_000 })
    else if (action === 'refresh') config.value = await bridge.request('subscriptions.refresh', { id }, { timeoutMs: 45_000 })
    else if (input) config.value = await bridge.request('subscriptions.import', input, { timeoutMs: 45_000 })
    else return
    actionNotice.value = action === 'remove' ? '本机订阅已删除。' : config.value.routing_live ? '订阅已保存，节点已加入当前配置，可在首页选择。' : '订阅已保存，下次连接生效。'
    sourceFilter.value = ''
  } catch (error) { actionFailed.value = true; actionNotice.value = errorMessage(error) }
  finally { if (input) { input.body = ''; input.url = '' }; operation.value = null; if (!destroyed) await refresh() }
}

async function validateConfig(): Promise<void> {
  if (!canAct('config.validate') || !stage.value.canValidate) return
  operation.value = 'validate'
  actionNotice.value = ''
  actionFailed.value = false
  try {
    config.value = await bridge.request('config.validate', {}, { timeoutMs: 45_000 })
    const validation = configStage(config.value, status.value)
    actionFailed.value = validation.state !== 'valid'
    actionNotice.value = validation.detail
  } catch (error) {
    actionFailed.value = true
    actionNotice.value = `${errorMessage(error)}。校验不会切换当前连接，请查看最新运行状态。`
  } finally {
    operation.value = null
    if (!destroyed) await refresh()
  }
}

function stopRuntimePolling(): void {
  ++runtimeGeneration
  clearTimeout(runtimeTimer)
}

function startRuntimePolling(): void {
  stopRuntimePolling()
  const generation = runtimeGeneration
  const poll = async (): Promise<void> => {
    try {
      const runtime = await bridge.request('status.get', {})
      if (destroyed || generation !== runtimeGeneration) return
      status.value = runtime
    } catch {
      // The operation and final refresh own error reporting. Never infer a
      // successful connection or retry a mutation from a missed status poll.
    }
    if (!destroyed && generation === runtimeGeneration) runtimeTimer = setTimeout(() => void poll(), 700)
  }
  runtimeTimer = setTimeout(() => void poll(), 400)
}

async function changeConnection(action: 'start' | 'stop'): Promise<void> {
  const method = action === 'start' ? 'connection.start' : 'connection.stop'
  if (!canAct(method) || !(action === 'start' ? controls.value.canStart : controls.value.canStop)) return
  operation.value = action
  actionNotice.value = ''
  actionFailed.value = false
  startRuntimePolling()
  try {
    const result = await bridge.request(method, {}, { timeoutMs: action === 'start' ? 95_000 : 45_000 })
    stopRuntimePolling()
    status.value = result
    const completed = action === 'start'
      ? result.phase === 'RUNNING' && result.core_running && Boolean(result.config?.active_etag)
      : result.phase === 'STOPPED' && !result.core_running && result.config?.active_etag === null
    actionFailed.value = !completed
    actionNotice.value = completed
      ? action === 'start' ? runtimeDetail(result) : '内核已停止，已激活配置已清空。'
      : '操作已返回，但尚未确认预期运行状态。请查看最新状态后决定下一步。'
  } catch (error) {
    actionFailed.value = true
    actionNotice.value = `${errorMessage(error)}。请求不会自动重试，请查看最新运行状态。`
  } finally {
    stopRuntimePolling()
    operation.value = null
    if (!destroyed) await refresh()
  }
}

function refreshWhenVisible(): void {
  if (autoRefresh.value && bridge.available && document.visibilityState === 'visible' && !enrollmentUri.value && !confirmForget.value) void refresh()
}

onMounted(() => {
  try {
    const saved = JSON.parse(localStorage.getItem('sb-easy-display') ?? '{}')
    if (['system', 'light', 'dark'].includes(saved.theme)) theme.value = saved.theme
    if (typeof saved.autoRefresh === 'boolean') autoRefresh.value = saved.autoRefresh
  } catch { /* Use safe display defaults. */ }
  void refresh()
  void pollTelemetry()
  compactLayout.addEventListener('change', closeMenu)
  colorScheme.addEventListener('change', updateSystemTheme)
  refreshTimer = setInterval(refreshWhenVisible, 15_000)
  document.addEventListener('visibilitychange', refreshWhenVisible)
})
onBeforeUnmount(() => {
  destroyed = true
  enrollmentUri.value = ''
  clearInterval(refreshTimer)
  clearTimeout(telemetryTimer)
  stopRuntimePolling()
  document.removeEventListener('visibilitychange', refreshWhenVisible)
  compactLayout.removeEventListener('change', closeMenu)
  colorScheme.removeEventListener('change', updateSystemTheme)
  bridge.dispose()
})

const workspaceAvailable = ref(!!import.meta.env.SB_EASY_NSH)
const workspace = ref(workspaceAvailable.value && !new URLSearchParams(location.search).has('classic'))
// Do not mount classic tables, pollers or large option sets for the hidden
// shell. Once an editor opens, retain its draft until its page is left.
const editorMounted = ref(!workspace.value)
watch([page, workspace], ([current, active], [previous]) => {
  if (!active || current !== previous) editorMounted.value = !active
  if (!active && current === 'settings') hasOpenedSettings.value = true
})
const frame = ref<HTMLElement>()
type WorkspaceTab = 'home' | 'routing' | 'proxies' | 'subscriptions' | 'traffic' | 'tools' | 'settings'
const workspaceTabs = [
  ['home','总览','overview'], ['proxies','代理','proxies'], ['subscriptions','订阅','proxies'],
  ['routing','路由','overview'], ['traffic','流量','connections'], ['tools','诊断','activity'], ['settings','设置','settings'],
] as const
const activeTab = ref<WorkspaceTab>('home')
const chosenService = ref('')
const chosenSource = ref('')
const toolsPage = ref(false)
const tool = shallowRef<{ workspacePage: (ui: Controls, classic: () => void) => WorkspacePage }>()
const build = createWorkspace()
function classic() { workspace.value = false }
function openClassic(name: Page) {
  classic()
  selectPage(name)
}
function openTab(id: WorkspaceTab) {
  activeTab.value = id
  toolsPage.value = false
  chosenService.value = ''
  chosenSource.value = ''
  selectedRow.value = ''
  selectPage(workspaceTabs.find(item => item[0] === id)![2])
}
function returnToWorkspace() {
  if (page.value === 'overview' || page.value === 'proxies' || page.value === 'settings') {
    if (page.value !== workspaceTabs.find(t => t[0] === activeTab.value)?.[2]) {
      openTab(page.value === 'overview' ? 'home' : page.value)
    }
  } else {
    activeTab.value = 'tools'
    toolsPage.value = true
  }
  workspace.value = true
}
function openTool(name: Page) {
  activeTab.value = 'tools'
  toolsPage.value = true
  selectPage(name)
}
function routeTo(id: string) {
  openTab('routing')
  chosenService.value = id
}
function serviceItems(ui: Controls) {
  return routingGroups.value.map(group => ui.item('group:' + group.id, displayName(group.label), () => routeTo(group.id), {
    value: displayName(nodeLabel(group.outbound)), detail: group.mode === 'automatic' ? '自动选择' : group.mode === 'server' ? '跟随服务器' : '本机选择',
  }))
}
function homePage(ui: Controls): WorkspacePage {
  const last = history.value[history.value.length - 1]
  const running = status.value?.core_running
  const setup = needsEnrollment.value && supports('enrollment.apply')
  const start = !running || controls.value.canStart || operation.value === 'start'
  const stop = () => changeConnection('stop')
  const stopButton = () => ui.action('stop', operation.value === 'stop' ? '正在断开…' : '断开连接', stop,
    { danger: true, disabled: !canAct('connection.stop') || !controls.value.canStop })
  return {
    screen: 'home', title: '连接概览',
    hero: {
      title: stateLabel.value, detail: stateDetail.value,
      tone: issue.value || deviceStateError.value || status.value?.runtime_error ? 'bad' : operation.value ? 'busy' : running ? 'good' : 'neutral',
      action: setup ? ui.action('enroll', '设备注册', () => { openClassic('profiles'); void nextTick(focusEnrollment) }, { disabled: !canAct('enrollment.apply') })
        : start ? ui.action('start', operation.value === 'start' ? '正在启动…' : controls.value.startLabel, () => changeConnection('start'),
          { disabled: !canAct('connection.start') || !controls.value.canStart, primary: true }) : stopButton(),
    },
    stats: [
      { label: '下载', value: last ? bytes(last.down) + '/s' : '—' },
      { label: '上传', value: last ? bytes(last.up) + '/s' : '—' },
      { label: '连接', value: String(runtime.value?.connection_count ?? '—') },
    ],
    actions: [
      ...((setup || start) && (controls.value.canStop || operation.value === 'stop') ? [stopButton()] : []),
      ui.action('refresh', '刷新', refresh, { disabled: locked.value }),
      ui.action('profiles', '配置管理', () => openTool('profiles')),
      ui.action('traffic', '活动连接', () => openTool('connections')),
    ],
    sections: [
      { items: [
        ui.item('mode', modeLabel.value, () => openClassic('profiles'), { value: deviceLabel.value }),
        ui.item('config', displayName(profileName.value), () => openTool('profiles'), { value: stage.value.label }),
        ...(subscriptionWarnings.value.length ? [ui.item('warnings', '订阅状态需要检查', () => openTab('subscriptions'), { danger: true })] : []),
      ] },
      { title: '服务分流', items: serviceItems(ui) },
    ],
  }
}
function routingPage(ui: Controls): WorkspacePage {
  const group = routingGroups.value.find(g => g.id === chosenService.value)
  const live = config.value?.routing_live
  const hint = live ? '切换出口后，新连接立即生效' : '切换出口后，下次连接生效'
  if (!group) return {
    screen: 'routing', title: '服务分流', subtitle: hint,
    actions: [
      ui.action('manage', '本机规则与健康设置', () => openClassic('overview')),
      ui.action('rules', '规则详情', () => openTool('rules')),
      ui.action('diagnostics', '诊断', () => openTool('diagnostics')),
    ],
    sections: [{ items: serviceItems(ui) }], empty: '暂无可用出口，请先同步配置',
  }
  const current = choiceKey(group.mode, group.outbound)
  const choices = nodeChoices({
    nodes: routingNodes.value, editable: group.editable, allowServer: !group.local,
    allowDefault: group.id !== 'default', server: group.server_outbound,
    defaultExit: routingGroups.value.find(g => g.id === 'default')?.outbound,
  })
  const disabled = !canAct('routing.set') || !!pendingRouting.value
  const rows = choices.map(c => ui.row(JSON.stringify([group.id, c.key]), displayName(c.label || c.tag), () =>
    setServiceRouting(group.id, c.mode, c.mode === 'node' ? c.tag : undefined), {
      detail: displayName(c.type), group: displayName(c.source, c.mode === 'node' ? '其他节点' : '跟随设置'),
      disabled: disabled || current === c.key,
    }))
  return {
    screen: 'route-picker', title: displayName(group.label), searchable: true, rows,
    selected: rows[choices.findIndex(c => c.key === current)]?.id, action: '切换',
    back: ui.action('back', '服务分流', () => { chosenService.value = '' }),
    subtitle: group.editable ? hint : '此分组不可编辑，请查看配置',
    hero: { title: displayName(nodeLabel(group.outbound), '当前未指定'), detail: '选择后自动保存到本机' },
  }
}
function proxiesPage(ui: Controls): WorkspacePage {
  const node = detailNode.value
  if (node && selectedRow.value) return {
    screen: 'proxy-detail', title: displayName(nodeLabel(node.tag)),
    back: ui.action('back', '节点', () => { selectedRow.value = '' }),
    hero: { title: nodeKind(node.type), detail: node.delay ? node.delay + ' ms' : '未测速' },
    actions: [ui.action('diagnose', '测速与路由测试', () => openTool('diagnostics'))],
    sections: [
      { items: [
        { label: '来源', value: displayName(sourceMap.value.get(node.tag)?.name, '未知来源') },
        { label: '当前选择', value: displayName(node.selected) },
      ] },
      ...(node.member_count ? [{ title: '分组成员', items: node.members.map(member => ({ label: displayName(nodeLabel(member)) })) }] : []),
    ],
  }
  return {
    screen: 'proxies', title: '代理节点', searchable: true, action: '详情',
    subtitle: sourceLabel.value + (catalogIssue.value || runtimeIssue.value ? ' · 部分信息不可用' : ''),
    actions: [
      ui.action('active', '当前运行', () => { catalogSource.value = 'active' }, { primary: catalogSource.value === 'active' }),
      ui.action('candidate', '已下载', () => { catalogSource.value = 'candidate' }, { primary: catalogSource.value === 'candidate' }),
      ui.action('filter', sourceFilter.value || nodeFilter.value !== 'all' ? '清除筛选' : '订阅来源', () => {
        if (sourceFilter.value || nodeFilter.value !== 'all') { sourceFilter.value = ''; nodeFilter.value = 'all' }
        else openTab('subscriptions')
      }),
    ],
    rows: directoryNodes.value.rows.map(n => ui.row(n.id, displayName(n.name), () => { selectedRow.value = n.id },
      { detail: displayName(n.detail), group: displayName(n.group), latency: n.latency })),
    empty: catalog.value ? '暂无匹配节点' : '暂无此配置，请切换来源或同步配置',
  }
}
function sourcesPage(ui: Controls): WorkspacePage {
  const summary = subscriptionSummary.value
  const local = summary?.local.find(s => 'local:' + s.id === chosenSource.value)
  const source = local || summary?.managed.find(s => 'managed:' + s.id === chosenSource.value)
  if (source) return {
    screen: 'subscription-detail', title: displayName(source.name),
    back: ui.action('back', '订阅', () => { chosenSource.value = '' }),
    hero: {
      title: source.tags.length + ' 个节点',
      detail: local?.last_error ? '上次更新失败，请查看详情' : local ? local.remote === false ? '离线导入' : '本机订阅' : '服务器订阅',
      tone: local?.last_error ? 'bad' : 'neutral',
      action: ui.action('nodes:' + chosenSource.value, '查看节点', () => { sourceFilter.value = chosenSource.value; nodeFilter.value = 'all'; openTab('proxies') }),
    },
    actions: [
      ...(local && local.remote !== false ? [ui.action('refresh:' + local.id, '更新订阅', () => changeSubscription('refresh', local.id),
        { disabled: !canAct('subscriptions.import') || !canAct('subscriptions.refresh') })] : []),
      ui.action('manage', '详情与管理', () => openClassic('proxies')),
    ],
    sections: local ? [{ items: [
      { label: '上次成功', value: local.last_success_at ? new Date(local.last_success_at * 1000).toLocaleString() : '—' },
      { label: '已用流量', value: bytes(local.metadata?.used_bytes) },
      { label: '剩余流量', value: bytes(local.metadata?.remaining_bytes) },
    ] }] : [],
  }
  return {
    screen: 'subscriptions', title: '订阅', action: '详情', searchable: true,
    actions: [
      ui.action('import', '订阅管理与导入', () => openClassic('proxies')),
      ...(enrollment.value?.enrolled ? [ui.action('sync', '同步服务器配置', downloadConfig, { disabled: !canAct('config.refresh') })] : []),
    ],
    rows: (['managed','local'] as const).flatMap(scope => (summary?.[scope] || []).map(s => {
      const id = scope + ':' + s.id
      return ui.row(id, displayName(s.name), () => { chosenSource.value = id },
        { detail: s.tags.length + ' 个节点', group: scope === 'managed' ? '服务器订阅' : '本机订阅' })
    })),
    empty: '暂无订阅',
  }
}

function settingsPage(ui: Controls): WorkspacePage {
  return {
    screen: 'settings', title: '设置',
    actions: (['system', 'light', 'dark'] as const).map((mode, index) => ui.action(
      'theme:' + mode, ['跟随系统', '浅色', '深色'][index], () => { theme.value = mode }, { primary: theme.value === mode })),
    sections: [
      { items: [
        ui.item('auto', '自动刷新', () => { autoRefresh.value = !autoRefresh.value }, { checked: autoRefresh.value }),
        ui.item('preferences', '设备设置、更新与导入导出', () => openClassic('settings')),
        ui.item('extensions', '扩展商店', () => openClassic('extensions')),
      ] },
      { title: '网络接入', items: [
        { label: '本机 IPv6', value: ipv6Network.value },
        { label: 'IPv6 接管', value: ipv6Tunnel.value },
        { label: 'TUN 状态', value: status.value?.tun_active ? '已启用' : '未启用或未检测' },
        ui.item('diagnostics', '连接诊断', () => openTool('diagnostics')),
      ] },
    ],
  }
}
function toolsContent(ui: Controls): WorkspacePage {
  switch (page.value) {
    case 'profiles':
      return {
        screen: 'profiles', title: '配置管理', subtitle: displayName(profileName.value),
        hero: { title: stage.value.label, detail: config.value?.config_sync_pending ? '本机修改等待同步' : deviceLabel.value,
          tone: stage.value.state === 'invalid' ? 'bad' : stage.value.state === 'valid' ? 'good' : 'neutral' },
        stats: config.value?.candidate_available ? [
          { label: '入站', value: String(config.value.counts.inbounds) },
          { label: '出站', value: String(config.value.counts.outbounds) },
          { label: '规则', value: String(config.value.counts.rules) },
        ] : [],
        actions: [
          ...(enrollment.value?.enrolled ? [ui.action('sync', '同步配置', downloadConfig, { disabled: !canAct('config.refresh') })] : []),
          ui.action('validate', '校验配置', validateConfig, { disabled: !canAct('config.validate') || !stage.value.canValidate }),
          ui.action('manage', '设备授权与配置详情', () => openClassic('profiles')),
        ],
      }
    case 'activity':
      return {
        screen: 'activity', title: '活动记录',
        actions: [
          ui.action('clear', '清空记录', () => { activities.value = [] }, { disabled: !activities.value.length }),
          ui.action('details', '查看详情', classic),
        ],
        sections: [{ items: activities.value.map(a => ({ label: displayName(a.title), value: a.time, danger: a.failed })) }],
      }
    case 'diagnostics': {
      const diagnostics = tool.value?.workspacePage(ui, classic)
      return {
        ...diagnostics,
        screen: 'diagnostics', title: '连接诊断',
        actions: [
          ...(diagnostics?.actions || []),
          ui.action('health', '健康探测', checkHealth, {
            disabled: !canAct('routing.health.check') || !canAct('routing.health.set') || !status.value?.core_running ||
              !config.value?.health_policy?.enabled || !config.value.candidate_available || config.value.health?.checking,
          }),
        ],
        sections: [{ items: [
          { label: '本机服务', value: serviceLabel.value },
          { label: '内核', value: coreLabel.value },
          { label: '设备授权', value: deviceLabel.value },
          { label: '本机 IPv6', value: ipv6Network.value },
          { label: 'IPv6 接管', value: ipv6Tunnel.value },
        ] }],
      }
    }
    case 'rules':
    case 'connections':
    case 'logs':
      return tool.value?.workspacePage(ui, classic) || { screen: page.value, title: currentPage.value.label, subtitle: '正在加载…' }
    default:
      return { screen: 'extensions', title: currentPage.value.label, actions: [ui.action('open', '打开扩展', classic)] }
  }
}
function toolsIndex(ui: Controls): WorkspacePage {
  if (toolsPage.value) return { ...toolsContent(ui), back: ui.action('back', '工具', () => openTab('tools')) }
  return {
    screen: 'tools', title: '诊断与工具',
    sections: [
      { title: '网络管理', items: [
        ...navigation.filter(n => ['profiles','connections','rules','logs','activity'].includes(n.id)).map(n =>
          ui.item('tool:' + n.id, n.label, () => openTool(n.id), { detail: n.description })),
        ui.item('diagnose', '连接诊断', () => openTool('diagnostics')),
      ] },
      { title: '扩展', items: [
        ui.item('extensions', '扩展商店', () => openClassic('extensions')),
        ...enabledExtensions.value.map(e => ui.item('plugin:' + e.id, displayName(e.name), () => { classic(); openExtension(e.id) })),
      ] },
    ],
  }
}
const workspaceView = computed(() => build(activeTab.value + '/' + page.value, ui => {
  const tabs = workspaceTabs.map(([id, label]) => ui.action('tab:' + id, label, () => openTab(id)))
  const pageView = { home: homePage, routing: routingPage, proxies: proxiesPage, subscriptions: sourcesPage,
    traffic: toolsContent, tools: toolsIndex, settings: settingsPage }[activeTab.value](ui)
  const warning = actionFailed.value || !!status.value?.runtime_error || !!issue.value || !!deviceStateError.value
  const feedback = warning ? '状态需要检查，请在经典界面查看详情' : operation.value ? '正在处理…' : actionNotice.value ? '操作完成' : ''
  return {
    ...pageView, mode: 'workspace', title: pageView.title || currentPage.value.label, locale: 'zh', rows: pageView.rows || [],
    subtitle: [feedback, pageView.subtitle].filter(Boolean).join(' · '),
    tabs, active: tabs[workspaceTabs.findIndex(([id]) => id === activeTab.value)].id,
  }
}))
watch(frame, (element, _, cleanup) => {
  if (!element) return
  const host = mountWorkspace(element, () => workspaceView.value, () => { workspaceAvailable.value = false; classic() })
  const stop = watch(workspaceView, host.update)
  cleanup(() => { stop(); host.destroy() })
}, { flush: 'post' })
</script>

<template>
  <section v-if="workspace" class="nsh-console">
    <div class="nsh-bar">
      <strong>Windows 客户端</strong>
      <span>{{ checkedTime }}</span>
      <button class="secondary-button" @click="classic">经典界面</button>
    </div>
    <div ref="frame" class="nsh-frame"></div>
  </section>
  <div v-show="!workspace" class="app-shell" @keydown.esc="menuOpen = false" data-testid="desktop-app" :data-page="page" :data-service-state="connection === 'online' ? 'connected' : connection === 'checking' ? 'loading' : 'disconnected'" :data-enrolled="enrollment?.enrolled === true ? 'true' : 'false'" :data-candidate="config?.candidate_available === true ? 'true' : 'false'" :data-busy="locked ? 'true' : 'false'" :data-validation="stage.state" :data-phase="status?.phase ?? 'UNKNOWN'" :data-core-running="status?.core_running ? 'true' : 'false'" :data-active-etag="configMetadata?.active_etag ?? ''" :data-telemetry="runtime?.running ? 'ready' : 'waiting'">
    <button v-if="menuOpen" class="nav-scrim" aria-hidden="true" tabindex="-1" @click="menuOpen = false"></button>
    <aside id="app-sidebar" class="sidebar" :class="{ open: menuOpen }">
      <div class="brand">
        <img :src="brandMark" alt="" width="36" height="36" />
        <strong>sb-easy</strong>
        <button ref="menuClose" class="icon-button menu-toggle" aria-label="关闭导航" @click="menuOpen = false"><AppIcon name="close" /></button>
      </div>
      <nav aria-label="主导航">
        <span class="sidebar-label">工作区</span>
        <button v-for="item in navigation.filter(item => ['overview', 'proxies', 'connections', 'logs'].includes(item.id))"
          :key="item.id" :data-testid="'nav-' + item.id" :aria-current="page === item.id ? 'page' : undefined" @click="selectPage(item.id)">
          <AppIcon :name="item.id" />{{ item.label }}
        </button>
        <button class="tools-toggle" data-testid="tools-toggle" :aria-expanded="toolsOpen" aria-controls="advanced-tools" @click="toolsOpen = !toolsOpen">
          配置与工具 <svg viewBox="0 0 24 24"><path d="m7 10 5 5 5-5" /></svg>
        </button>
        <div id="advanced-tools" v-show="toolsOpen">
          <button v-for="item in navigation.filter(item => ['profiles','rules','activity'].includes(item.id))"
            :key="item.id" :data-testid="'nav-' + item.id" :aria-current="page === item.id ? 'page' : undefined" @click="selectPage(item.id)">
            <AppIcon :name="item.id" />{{ item.label }}
          </button>
          <button data-testid="nav-diagnostics" :aria-current="page === 'diagnostics' ? 'page' : undefined" @click="selectPage('diagnostics')"><AppIcon name="diagnostics" />连接诊断</button>
        </div>
        <span class="sidebar-label">扩展</span>
        <button data-testid="nav-extensions" :aria-current="page === 'extensions' ? 'page' : undefined" @click="selectPage('extensions')"><AppIcon name="extensions" />扩展商店</button>
        <button v-for="item in enabledExtensions" :key="item.id" :data-testid="'nav-' + item.id" :aria-current="page === item.id ? 'page' : undefined" @click="openExtension(item.id)">
          <AppIcon :name="item.id" />{{ item.name }}
        </button>
      </nav>
      <div class="sidebar-bottom">
        <button data-testid="nav-settings" :aria-current="page === 'settings' ? 'page' : undefined" @click="selectPage('settings')"><AppIcon name="settings" />设置</button>
        <button class="sidebar-service" @click="selectPage('diagnostics')">
          <AppIcon name="computer" />
          <span><strong>{{ deviceMetadata?.host_name || 'Windows 客户端' }}</strong>
            <small><i class="state-dot" :class="{ ready: connection === 'online' }"></i>服务{{ serviceLabel }}</small>
          </span>
          <AppIcon name="arrow" />
        </button>
      </div>
    </aside>
    <main id="main-content" :inert="menuOpen">
      <header class="page-header">
        <button ref="menuToggle" class="icon-button menu-toggle" aria-label="打开导航" aria-controls="app-sidebar" :aria-expanded="menuOpen" @click="menuOpen = true"><AppIcon name="menu" /></button>
        <div class="page-title">
          <h1>{{ currentPage.label }}</h1>
          <p v-if="page !== 'overview'" class="page-description">{{ currentPage.description }}</p>
        </div>
        <div class="header-actions">
          <button v-if="workspaceAvailable" class="secondary-button" @click="returnToWorkspace">工作台</button>
          <span class="checked-time">上次更新 {{ checkedTime }}</span>
          <button class="icon-button" :aria-label="dark ? '切换到浅色' : '切换到深色'" :title="dark ? '切换到浅色' : '切换到深色'" @click="theme = dark ? 'light' : 'dark'">
            <AppIcon :name="dark ? 'sun' : 'moon'" />
          </button>
          <button class="refresh-button" data-testid="status-refresh" :disabled="locked" @click="refresh"><AppIcon name="refresh" :class="{ spinning: busy }" />刷新</button>
        </div>
      </header>
      <div v-if="issue && connection !== 'host_missing'" class="error-notice" role="alert"><strong>服务通信未完成</strong><span>{{ issue.message }}</span>
        <template v-if="bridge.available && connection === 'offline'">
          <button class="connect-button" data-testid="service-authorize" :disabled="locked" @click="startService">{{ operation === 'service' ? '等待管理员授权与服务启动…' : '授权并启动服务' }}</button>
          <small>启动已安装的后台，并按已保存的自动连接设置运行，无需重启电脑。尚未安装服务时请使用 MSI 安装包。</small>
        </template></div>
      <div v-if="deviceStateError" class="error-notice" role="alert"><strong>设备存储需要修复</strong><span>{{ deviceStateError.message }}</span><code>{{ deviceStateError.code }}</code></div>
      <div v-if="status?.runtime_error" class="error-notice" role="alert"><strong>{{ status.runtime_error.code === 'ROLLED_BACK' ? '已恢复先前配置' : '连接操作需要检查' }}</strong><span>{{ status.runtime_error.message }}</span><code>{{ status.runtime_error.code }}</code></div>
      <div v-if="actionNotice && !(actionFailed && status?.runtime_error && actionNotice.includes(status.runtime_error.message))" class="action-notice" :class="{ failed: actionFailed }" :role="actionFailed ? 'alert' : 'status'">{{ actionNotice }}</div>

      <template v-if="page === 'overview'">
        <aside v-if="subscriptionWarnings.length" class="action-notice" role="status">
          <div v-for="(warning, index) in subscriptionWarnings" :key="index">{{ warning }}</div>
          <button class="text-button" @click="selectPage('proxies')">查看订阅</button>
        </aside>
        <section class="connection-card" :class="{ 'is-running': status?.core_running }" aria-labelledby="connection-title" aria-live="polite" :aria-busy="locked" data-testid="connection-summary">
          <div class="connection-copy">
            <div class="state-kicker"><span class="state-dot" :class="{ ready: status?.core_running }"></span>本机代理</div>
            <h2 id="connection-title">{{ stateLabel }}</h2>
            <p>{{ stateDetail }}</p>
            <div v-if="!needsEnrollment" class="connection-facts">
              <button v-if="supports('mode.set')" :aria-expanded="modeOpen" @click="modeOpen = !modeOpen">
                <AppIcon name="layers" />{{ modeLabel }}<svg viewBox="0 0 24 24"><path d="m7 10 5 5 5-5" /></svg>
              </button>
              <span v-if="status?.tun_active">TUN 已启用</span>
              <span v-if="proxyEndpoint">{{ proxyEndpoint.listen }}:{{ proxyEndpoint.port }}</span>
            </div>
          </div>
          <div class="connection-action">
            <svg class="orbits" aria-hidden="true" viewBox="-220 -160 440 320">
              <circle v-for="r in [90,120,150,180,210]" :key="r" :r="r" />
              <ellipse rx="215" ry="78" transform="rotate(-26)" />
              <ellipse rx="200" ry="94" transform="rotate(24)" />
              <circle class="satellite" cx="-125" cy="-8" r="3" /><circle class="satellite" cx="95" cy="117" r="4" />
              <circle class="satellite" cx="76" cy="-95" r="4" />
            </svg>
            <button v-if="needsEnrollment && supports('enrollment.apply')" class="power-action" :disabled="!canAct('enrollment.apply')" @click="focusEnrollment">
              <AppIcon name="layers" />设备注册
            </button>
            <button v-else-if="!status?.core_running || controls.canStart || operation === 'start'" class="power-action"
              :class="{ 'apply-action': controls.canStop }" data-testid="connection-start" :disabled="!canAct('connection.start') || !controls.canStart" @click="changeConnection('start')">
              <AppIcon v-if="!controls.canStop" name="power" />{{ operation === 'start' ? '正在启动…' : controls.startLabel }}
            </button>
            <button v-if="controls.canStop || operation === 'stop'" class="power-action" data-testid="connection-stop"
              :disabled="!canAct('connection.stop') || !controls.canStop" @click="changeConnection('stop')">
              <AppIcon name="power" />{{ operation === 'stop' ? '正在断开…' : '断开连接' }}
            </button>
          </div>
        </section>
      </template>

      <template v-if="page === 'overview' || page === 'profiles'">
        <UsageModePanel v-if="supports('mode.set') && (page === 'profiles' || modeOpen || needsEnrollment)" :mode="status?.mode ?? (enrollment?.enrolled ? 'managed' : 'unconfigured')" :disabled="!canAct('mode.set')" :running="status?.core_running === true" :managed-available="status?.managed_available === true" :independent-available="status?.independent_available === true" @change="changeMode" @import="selectPage('proxies')" />
        <section v-if="page === 'profiles'" class="config-workflow"><div :class="{ done: enrollment?.enrolled }"><span>01</span><strong>设备授权</strong><p>{{ deviceLabel }}</p></div><div :class="{ done: config?.candidate_available }"><span>02</span><strong>配置同步</strong><p>{{ config?.candidate_available ? '已有下载版本' : '等待下载' }}</p></div><div :class="{ done: stage.state === 'valid' }"><span>03</span><strong>内核校验</strong><p>{{ stage.label }}</p></div><div :class="{ done: status?.core_running }"><span>04</span><strong>启动连接</strong><p>{{ coreLabel }}</p></div></section>
        <section v-if="needsEnrollment" class="device-card" aria-labelledby="enrollment-title">
          <div class="section-heading"><h2 id="enrollment-title">注册这台设备</h2><span>一次性设备授权</span></div>
          <p class="section-description">在管理面板的“设备”页面生成注册链接，然后粘贴到这里。</p>
          <form @submit.prevent="enroll">
            <label class="input-label" for="enrollment-uri">完整注册链接</label>
            <textarea id="enrollment-uri" v-model="enrollmentUri" data-testid="enrollment-uri" rows="3" maxlength="16384" autocomplete="off" autocapitalize="off" :spellcheck="false" :disabled="locked || !!deviceStateError || enrollment?.enrolled === true" placeholder="sbeasy://enroll?server=…&amp;code=…" aria-describedby="enrollment-privacy"></textarea>
            <p id="enrollment-privacy" class="input-hint">链接仅用于这次注册，提交后立即清空，不保存在界面设置中。</p>
            <div v-if="enrollmentPreview.preview" class="server-preview"><span>将注册到</span><strong>{{ enrollmentPreview.preview.serverOrigin }}</strong></div>
            <p v-if="enrollmentPreview.preview && !enrollmentPreview.preview.secure" class="http-notice" role="status">此服务器使用 HTTP，注册码和设备凭据会通过未加密连接传输。请确认这是可信网络中的服务器。</p>
            <p v-if="enrollmentPreview.error" class="validation-error" role="status">{{ enrollmentPreview.error }}</p>
            <div class="form-footer"><button class="primary-button" data-testid="enrollment-submit" :disabled="!canAct('enrollment.apply') || !enrollmentPreview.preview">{{ operation === 'enroll' ? '正在注册…' : '注册设备' }}</button><span v-if="deviceStateError">请先修复设备存储，原有资料不会被覆盖</span><span v-else-if="connection !== 'online'">请先连接本机服务</span><span v-else-if="!supports('enrollment.apply')">当前服务版本不支持设备注册</span></div>
          </form>
        </section>
      </template>

      <template v-if="page === 'overview'">
        <TrafficSummary v-if="!workspace && (status?.mode === 'independent' || enrollment?.enrolled)"
          :sample="runtime" :history="history" :node-count="runningCatalog?.node_count" :running="status?.core_running === true"
          @connections="selectPage('connections')" @proxies="selectPage('proxies')" />
        <p v-if="runtimeIssue" class="input-hint" role="status">流量数据暂不可用 · {{ runtimeIssue }}</p>
        <ServiceRouting v-if="!workspace && routingGroups.length" :groups="routingGroups" :nodes="routingNodes" :disabled="!canAct('routing.set')" :pending="pendingRouting" :live="config?.routing_live === true" @select="setServiceRouting" />
        <div v-if="catalogIssue" class="error-notice" role="alert">{{ catalogIssue }}</div>
        <section v-if="(enrollment?.enrolled || status?.mode === 'independent') && !routingGroups.length" class="panel empty-inline"><p>{{ configIssue || '尚未读取到可用出口，请同步配置或检查服务版本。' }}</p><button class="text-button" @click="selectPage('profiles')">前往配置管理 →</button></section>
        <div v-if="enrollment?.enrolled" class="home-config-link"><span>共享配置 · {{ profileName }}</span><button class="text-button" @click="selectPage('profiles')">管理配置 →</button><button class="text-button" @click="selectPage('rules')">查看规则 →</button></div>
        <TailscalePanel v-if="!workspace" :bridge="bridge" :supported="supports('tailscale.status')" :connected="connection === 'online'" :running="status?.core_running === true" :disabled="locked" :auto-refresh="autoRefresh" :revision="`${configMetadata?.active_etag ?? ''}/${configMetadata?.downloaded_etag ?? ''}`" />
        <HealthSettingsPanel v-if="editorMounted && supports('routing.health.set') && config?.health_policy && config.candidate_available" :policy="config.health_policy" :snapshot="config.health" :groups="routingGroups" :nodes="routingNodes" :disabled="!canAct('routing.health.set')" :running="status?.core_running === true" @save="saveHealthPolicy" @automatic="saveAutomaticGroup" @check="checkHealth" />
        <LocalGroupEditor v-if="editorMounted && supports('routing.group_save') && config?.candidate_available" :groups="routingGroups" :nodes="routingNodes" :disabled="!canAct('routing.group_save')" :pending="pendingRouting" @save="saveLocalGroup" @remove="removeLocalGroup" />
      </template>

      <template v-else-if="page === 'proxies'">
        <SubscriptionsPanel v-if="editorMounted" :summary="subscriptionSummary" :independent="status?.mode === 'independent'" :disabled="!canAct('subscriptions.import')" :busy="operation === 'subscription'" :filter="sourceFilter" @filter="sourceFilter = $event" @add="input => changeSubscription('add', '', input)" @refresh="id => changeSubscription('refresh', id)" @remove="id => changeSubscription('remove', id)" />
        <div class="content-toolbar nodes-toolbar"><div class="segments" aria-label="配置来源"><button :class="{ active: catalogSource === 'active' }" @click="catalogSource = 'active'">当前运行</button><button :class="{ active: catalogSource === 'candidate' }" @click="catalogSource = 'candidate'">已下载配置</button></div><label v-if="!compact" class="search-box"><AppIcon name="search" /><input v-model="search" placeholder="搜索节点或协议" aria-label="搜索节点" /></label>
          <button class="secondary-button" @click="selectPage('diagnostics')"><AppIcon name="diagnostics" />测速与路由测试</button>
        </div>
        <div class="data-source-line"><span>{{ sourceLabel }} · <code>{{ shortVersion(catalog?.etag) }}</code></span><span v-if="catalog">{{ catalog.node_count }} 个出站</span></div>
        <div v-if="catalogIssue" class="error-notice" role="alert">{{ catalogIssue }}</div>
        <p v-if="runtimeIssue" class="input-hint" role="status">实时节点状态暂不可用 · {{ runtimeIssue }}</p>
        <div v-if="!catalog" class="panel empty-state"><AppIcon :name="page" /><h2>{{ catalogSource === 'active' ? '尚无运行配置' : '还没有下载配置' }}</h2><p>{{ catalogSource === 'active' ? '启动连接后可查看实际生效的节点与规则，也可以先查看已下载配置。' : '导入本机订阅，或注册设备并同步配置后，可在这里查看节点与路由规则。' }}</p><button class="secondary-button" @click="catalogSource === 'active' && inspection?.candidate ? catalogSource = 'candidate' : selectPage('profiles')">{{ catalogSource === 'active' && inspection?.candidate ? '查看已下载配置' : '前往配置管理' }}</button></div>
        <template v-else-if="!workspace">
          <section v-if="groups.length" class="proxy-groups"><article v-for="group in groups" :key="group.tag" class="panel group-card"><div class="section-heading"><span class="group-icon"><AppIcon name="proxies" /></span><span class="status-tag">{{ nodeKind(group.type) }}</span></div><h2>{{ group.tag }}</h2><p>当前出口</p><strong>{{ group.selected || '由内核自动选择' }}</strong><span class="group-count">{{ group.member_count }} 个成员 · {{ catalogSource === 'active' && runtime ? '内核实时状态' : '配置初始值' }}</span></article></section>
          <div class="section-heading node-heading"><h2>节点列表 <span>{{ filteredNodes.length }}</span></h2><div class="segments"><button :class="{ active: nodeFilter === 'all' }" @click="nodeFilter = 'all'">全部</button><button :class="{ active: nodeFilter === 'nodes' }" @click="nodeFilter = 'nodes'">节点</button><button :class="{ active: nodeFilter === 'groups' }" @click="nodeFilter = 'groups'">代理组</button></div></div>
          <button v-if="hasDirectory" class="secondary-button" :aria-pressed="compact" @click="toggle">{{ compact ? '返回标准列表' : 'NSH 紧凑视图' }}</button>
          <p v-if="directoryFailed" class="input-hint" role="status">紧凑视图加载失败，已恢复标准列表。</p>
          <template v-if="compact">
            <section v-if="selectedRow && detailNode" class="panel" aria-live="polite">
              <h3>{{ nodeLabel(detailNode.tag) || '未命名出站' }}</h3>
              <p>{{ nodeKind(detailNode.type) }} · {{ detailNode.delay ? detailNode.delay + ' ms' : '未测速' }}</p>
              <p v-if="detailNode.member_count">共 {{ detailNode.member_count }} 个成员 · {{ detailNode.members.join('、') }}</p>
              <button class="text-button" @click="selectedRow = ''">收起详情</button>
            </section>
            <NshDirectory :snapshot="directoryNodes" @choose="selectedRow = $event" @fallback="fallback" />
          </template>
          <div v-else class="node-grid"><article v-for="(node, index) in filteredNodes" :key="`${node.tag}-${index}`" class="node-card" :class="{ 'default-node': node.tag === catalog.final }"><div class="node-avatar"><AppIcon :name="node.member_count ? 'layers' : 'globe'" /></div><div class="node-copy"><h3>{{ nodeLabel(node.tag) || '未命名出站' }}</h3><span>{{ nodeKind(node.type) }} · {{ sourceMap.get(node.tag)?.name ?? '其他 / 未知来源' }}<b v-if="node.tag === catalog.final">默认出口</b></span></div><span class="node-delay" :class="{ measured: node.delay }"><AppIcon v-if="node.delay" name="signal" />{{ node.delay ? `${node.delay} ms` : '未测速' }}</span><details v-if="node.members.length"><summary>查看组成员</summary><ul><li v-for="member in node.members" :key="member">{{ member }}</li></ul><p v-if="node.member_count > node.members.length">另有 {{ node.member_count - node.members.length }} 个成员</p></details></article></div>
          <div v-if="!filteredNodes.length" class="panel empty-inline"><p>没有匹配的节点</p><button class="text-button" @click="search = ''; nodeFilter = 'all'; sourceFilter = ''">清除筛选</button></div><p class="collection-note">可在“连接概览”切换出口，在“连接诊断”测量延迟。</p><p v-if="catalog.node_count > catalog.nodes.length" class="collection-note">配置包含 {{ catalog.node_count }} 个出站，当前最多展示 1024 个。</p>
        </template>

      </template>

      <template v-else-if="page === 'profiles'">
        <section v-if="enrollment?.enrolled" class="device-card" aria-labelledby="device-title">
          <div class="section-heading"><h2 id="device-title">{{ deviceMetadata?.host_name || '已注册设备' }}</h2><span class="status-tag">已授权</span></div>
          <dl class="diagnostic-list compact"><div><dt>管理服务器</dt><dd>{{ deviceMetadata?.server_origin || '尚未读取' }}</dd></div><div><dt>配置 Profile</dt><dd>{{ profileName }}</dd></div></dl>
          <div v-if="!confirmForget" class="form-footer"><button class="text-button danger-text" :disabled="!canAct('enrollment.forget') || !controls.canForget" @click="confirmForget = true">忘记此设备</button><span v-if="!controls.canForget">请先断开连接</span></div>
          <div v-else class="forget-confirm" role="group" aria-labelledby="forget-title"><h3 id="forget-title">清除此电脑上的注册信息？</h3><p>本地设备凭据和已下载配置将被清除。再次注册需要在管理面板生成新的注册链接。</p><div class="confirmation-actions"><button class="secondary-button" :disabled="locked" @click="confirmForget = false">保留设备</button><button class="danger-button" data-testid="enrollment-forget-confirm" :disabled="!canAct('enrollment.forget') || !controls.canForget" @click="forget">{{ operation === 'forget' ? '正在清除…' : '确认忘记设备' }}</button></div></div>
        </section>

        <section v-if="enrollment?.enrolled || status?.mode === 'independent'" class="device-card" aria-labelledby="config-title" data-testid="candidate-summary">
          <div class="section-heading"><h2 id="config-title">{{ status?.mode === 'independent' ? '独立配置' : '服务器配置' }}</h2><button v-if="enrollment?.enrolled" class="secondary-button" data-testid="config-refresh" :disabled="!canAct('config.refresh')" @click="downloadConfig">{{ operation === 'sync' ? '正在下载…' : '下载最新配置' }}</button></div>
          <p v-if="config?.config_base_version" class="input-hint">基础配置 {{ config.config_base_version }} · 个性化配置 {{ config.config_patch_version || '继承默认' }} · {{ config.config_sync_pending ? '本机修改等待同步' : '已同步到服务器' }}</p>
          <div v-if="config?.config_sync_pending && supports('config.resolve')" class="confirmation-actions"><button class="secondary-button" :disabled="locked" @click="resolveConfig(false)">采用服务器配置</button><button class="secondary-button" :disabled="locked" @click="resolveConfig(true)">保留本机修改并同步</button></div>
          <div class="config-stage"><span class="status-tag" :class="{ pending: configMetadata?.candidate_available && stage.state !== 'valid' }">{{ stage.label }}</span><p>{{ stage.detail }}</p></div>
          <dl class="diagnostic-list compact"><div><dt>候选配置版本</dt><dd><code>{{ configMetadata?.downloaded_etag || '尚未下载' }}</code></dd></div><div><dt>当前激活版本</dt><dd><code>{{ configMetadata?.active_etag || '无 · 尚未激活' }}</code></dd></div><div v-if="configMetadata?.last_good_etag"><dt>上次可用版本</dt><dd><code>{{ configMetadata.last_good_etag }}</code></dd></div><div><dt>规则来源</dt><dd>{{ configMetadata?.rule_source || '尚未读取' }}</dd></div><div><dt>Profile</dt><dd>{{ profileName }}</dd></div></dl>
          <div v-if="config?.candidate_available" class="config-counts" aria-label="候选配置摘要"><span><strong>{{ config.counts.inbounds }}</strong> 入站</span><span><strong>{{ config.counts.outbounds }}</strong> 出站</span><span><strong>{{ config.counts.rules }}</strong> 路由规则</span></div>
          <div class="form-footer"><button class="secondary-button" data-testid="config-validate" :disabled="!canAct('config.validate') || !stage.canValidate" @click="validateConfig">{{ operation === 'validate' ? '正在校验…' : stage.state === 'valid' ? '重新校验配置' : '校验配置' }}</button><span v-if="config?.validation">sing-box {{ config.validation.core_version }}</span></div>
          <p v-if="stage.state === 'invalid' && config?.validation?.error" class="validation-error" role="alert">{{ config.validation.error.message }} <code>{{ config.validation.error.code }}</code></p>
          <p v-if="configIssue" class="validation-error" role="status">配置摘要暂不可用：{{ configIssue }}</p>
          <p v-if="!supports('config.refresh')" class="input-hint">当前服务版本不支持配置下载。</p>
          <p v-if="!supports('config.validate')" class="input-hint">当前服务版本不支持内核校验。</p>
        </section>

        <section class="panel help-card"><h2>配置生效流程</h2><p>同步只下载新的候选版本，校验通过后在总览点击“启动连接”或“应用新配置”。正在运行的版本会保留到切换成功；新版本启动失败时服务会尝试恢复上次可用版本。</p><button class="text-button" @click="selectPage('overview')">前往连接控制 →</button></section>
      </template>

      <NetworkToolsView ref="tool" :workspace="workspace" v-else-if="page === 'connections' || page === 'rules'" :key="page" :bridge="bridge" :initial-tab="page" standalone />
      <LogsView ref="tool" :workspace="workspace" v-else-if="page === 'logs'" :bridge="bridge" />
      <ExtensionsPanel v-else-if="page === 'extensions'" :bridge="bridge" @changed="extensions = $event" @open="openExtension" />
      <ExtensionView v-else-if="extensionPage" :key="extensionPage.id" :id="extensionPage.id" :bridge="bridge" :server="deviceMetadata?.server_origin ?? ''" @back="selectPage('extensions')" />
      <template v-else-if="page === 'activity'">
        <div class="content-toolbar"><span class="data-source-line">本次界面会话 · {{ activities.length }} 条记录</span><button class="secondary-button" :disabled="!activities.length" @click="activities = []">清空记录</button></div><section class="panel activity-panel"><div v-for="item in activities" :key="item.id" class="activity-row" :class="{ failed: item.failed }"><time>{{ item.time }}</time><span class="activity-marker"><AppIcon :name="item.failed ? 'activity' : 'check'" /></span><div><h3>{{ item.title }}</h3><p>{{ item.detail }}</p></div></div><div v-if="!activities.length" class="empty-state"><AppIcon name="activity" /><h2>还没有活动记录</h2><p>配置同步、连接启停与状态变化会记录在这里。</p></div></section><p class="collection-note">记录只保留在当前界面内存中，最多 100 条；关闭窗口后清空。内核运行记录请查看“运行日志”。</p>
      </template>

      <template v-else-if="page === 'settings'">
        <ManagementSettingsPanel v-if="editorMounted" :value="status?.management" :disabled="!canAct('management.settings.set')" :pending="operation === 'management'" @change="changeManagement" />
        <UpdatesPanel v-if="editorMounted && supports('updates.status')" :bridge="bridge" :disabled="locked" @busy="preferencesBusy" />
        <section class="panel settings-panel"><div class="section-heading"><h2>扩展商店</h2><button class="secondary-button" @click="selectPage('extensions')">浏览扩展 →</button></div><p class="input-hint">流量采集等高级能力按需安装，基础代理不依赖扩展。</p><button v-if="captureEnabled" class="text-button" @click="selectPage('capture')">打开流量采集 →</button></section>
        <section class="panel settings-panel" aria-labelledby="ipv6-title">
          <div class="section-heading"><h2 id="ipv6-title">IPv6 支持</h2><span class="status-tag">最近检查 {{ checkedTime }}</span></div>
          <div class="setting-row"><div><h3>本机 IPv6 网络</h3><p>检查可用网卡上的公网地址与默认路由，不代表已通过互联网连通测试。</p></div><strong>{{ ipv6Network }}</strong></div>
          <div class="setting-row"><div><h3>IPv6 代理接管</h3><p>检查运行中的 TUN 网卡路由；具体流量仍按分流规则决定直连或代理。</p></div><strong>{{ ipv6Tunnel }}</strong></div>
          <div class="setting-row"><div><h3>节点 IPv6 出口</h3><p>本机没有公网 IPv6 也可以由代理节点连接 IPv6 网站，但需节点本身支持。</p></div><strong>尚未实测</strong></div>
          <p class="input-hint">启用双栈需要配置 IPv6 TUN 地址和路由，并验证节点出口。当前检测不会修改网络设置，也不等同于完整的防泄露测试。</p>
          <button class="text-button" @click="selectPage('diagnostics')">查看连接诊断 →</button>
        </section>
        <section class="panel settings-panel"><div class="section-heading"><h2>外观与显示</h2><AppIcon name="settings" /></div><div class="setting-row"><div><h3>主题</h3><p>选择喜欢的外观，或跟随 Windows。</p></div><div class="segments" aria-label="主题选择"><button v-for="item in [{ id: 'system', label: '跟随系统' }, { id: 'light', label: '浅色' }, { id: 'dark', label: '深色' }] as const" :key="item.id" :data-testid="`theme-${item.id}`" :class="{ active: theme === item.id }" @click="theme = item.id">{{ item.label }}</button></div></div><div class="setting-row"><div><h3>自动刷新</h3><p>流量每 2 秒、服务状态每 15 秒更新；窗口隐藏时暂停。</p></div><button class="toggle" role="switch" :aria-checked="autoRefresh" :class="{ enabled: autoRefresh }" aria-label="自动刷新" @click="autoRefresh = !autoRefresh"><span></span></button></div><p class="input-hint">显示偏好保存在此电脑；活动记录和设备凭据不会存入界面设置。</p></section>
        <section class="panel settings-panel"><div class="section-heading"><h2>网络接入</h2><span class="status-tag" :class="{ pending: !status?.tun_active }">{{ status?.tun_active ? 'TUN 已启用' : '按下发配置启动' }}</span></div><div class="setting-row"><div><h3>TUN 虚拟网卡</h3><p>由服务器配置决定是否启用，需要具有管理员权限的服务。</p></div><strong>{{ status?.tun_active ? '运行中' : '未启用' }}</strong></div><div class="setting-row"><div><h3>本地代理</h3><p>将支持代理的应用设置为此端口，流量才会经过内核。</p></div><code>{{ proxyEndpoint ? `${proxyEndpoint.listen}:${proxyEndpoint.port}` : '未配置' }}</code></div><div class="setting-row"><div><h3>Windows 系统代理</h3><p>当前使用 TUN 或应用内代理设置；系统代理开关尚未接入。</p></div><span class="muted">未接管</span></div></section>
        <section class="panel settings-panel"><div class="section-heading"><h2>关于 sb-easy</h2><span class="preview-badge">Windows 开发预览</span></div><div class="environment-row"><span>本机服务</span><code>{{ hello?.service_version ?? '尚未读取' }}</code></div><div class="environment-row"><span>sing-box</span><code>{{ config?.validation?.core_version ?? '尚未读取' }}</code></div><div class="environment-row"><span>设备名称</span><strong>{{ deviceMetadata?.host_name ?? '尚未注册' }}</strong></div><div class="environment-row"><span>管理服务</span><code>{{ deviceMetadata?.server_origin ?? '尚未注册' }}</code></div><button class="text-button" @click="selectPage('diagnostics')">查看连接诊断 →</button><button class="text-button manage-device" @click="selectPage('profiles')">管理设备授权 →</button></section>
      </template>
      <template v-else>
        <DiagnosticUploadPanel v-if="editorMounted && page === 'diagnostics' && diagnosticTarget"
          :key="JSON.stringify(diagnosticTarget)" :target="diagnosticTarget" :bridge="bridge" />
        <RoutingDiagnostics ref="tool" :workspace="workspace" :groups="routingGroups" :compare="hello?.features?.candidate_probe === true && config?.routing_live === true" :can-fix="canAct('routing.set')" @fix="(id, tag) => setServiceRouting(id, 'node', tag)" :bridge="bridge" :connected="status?.core_running === true" :disabled="locked" :can-probe="supports('routing.probe')" :can-delay="supports('routing.delay')" :nodes="routingNodes" @busy="probeBusy" />
        <section class="diagnostics-card" aria-labelledby="diagnostics-title">
          <div class="section-heading"><h2 id="diagnostics-title">连接状态</h2><span>最近检查 {{ checkedTime }}</span></div>
          <dl class="diagnostic-list">
            <div><dt>本机管理会话</dt><dd>{{ bridge.available ? '已建立本机会话' : '请从托盘打开网页' }}</dd></div>
            <div><dt>本机服务</dt><dd>{{ serviceLabel }}</dd></div>
            <div><dt>协议版本</dt><dd>{{ hello ? `v${hello.protocol_version}` : '尚未协商' }}</dd></div>
            <div><dt>服务版本</dt><dd>{{ hello?.service_version ?? '尚未读取' }}</dd></div>
            <div><dt>设备授权</dt><dd>{{ deviceLabel }}</dd></div>
            <div><dt>运行阶段</dt><dd><code>{{ status?.phase ?? '尚未读取' }}</code></dd></div>
            <div v-if="deviceStateError"><dt>设备存储错误</dt><dd><code>{{ deviceStateError.code }}</code></dd></div>
            <div><dt>本机启动条件</dt><dd>{{ status ? status.connection_available ? '内核和候选配置可用' : '尚未就绪' : '尚未读取' }}</dd></div>
            <div><dt>TUN 状态</dt><dd>{{ status?.tun_active === true ? '已启用' : status?.tun_active === false ? '未启用' : '服务尚未提供' }}</dd></div>
            <div><dt>本机 IPv6</dt><dd>{{ ipv6Network }}</dd></div>
            <div><dt>IPv6 接管</dt><dd>{{ ipv6Tunnel }}</dd></div>
            <div><dt>节点 IPv6 出口</dt><dd>尚未实测</dd></div>
            <div><dt>互联网连通性</dt><dd>尚未检测</dd></div>
            <div v-if="status?.runtime_error"><dt>运行错误</dt><dd><code>{{ status.runtime_error.code }}</code></dd></div>
          </dl>
          <div v-if="issue" class="diagnostic-error"><span>最近通信结果</span><code>{{ issue.code }}</code><p>{{ issue.message }}</p></div>
          <section class="help-card"><h3>离线诊断记录</h3><p>此测试版自动保存内核调试日志，记录 DNS、分流出口、连接错误及启动/停止过程，重启后仍保留，最多约 16 MB。</p><p>测试失败时先右键托盘图标，选择“导出诊断包（离线）”，或运行安装目录中的 <strong>Export-Diagnostics.cmd</strong>，再恢复其他代理。诊断包保存在桌面，不需要联网；包含访问域名、IP 和节点名称，凭据已过滤，不包含原始配置。</p></section>
          <details v-if="hello" class="protocol-details"><summary>服务支持的操作</summary><ul><li v-for="method in hello.supported_methods" :key="method"><code>{{ method }}</code></li></ul></details>
        </section>
</template>
      <PreferencesPanel v-if="hasOpenedSettings && supports('preferences.export')" v-show="page === 'settings'" :sync-enabled="!workspace && page === 'settings' && supports('preferences.sync')" :bridge="bridge" :disabled="locked" :configured="enrollment?.enrolled === true || status?.mode === 'independent'" :running="status?.core_running === true" @busy="preferencesBusy" @applied="refresh" />
      <footer class="page-footer"><span><i :class="{ ready: connection === 'online' }"></i>{{ deviceMetadata?.host_name || 'Windows 客户端' }} · 服务 {{ serviceLabel }}</span><span>最近检查 {{ checkedTime }} · {{ autoRefresh ? '自动刷新' : '手动刷新' }}</span></footer>
    </main>
  </div>
</template>

<style scoped>
.nsh-console { height:100vh; height:100dvh; display:flex; flex-direction:column }
.nsh-bar { display:flex; align-items:center; gap:14px; padding:6px 16px; border-bottom:1px solid var(--border); background:var(--surface) }
.nsh-bar strong { margin-right:auto }
.nsh-bar span { font-size:.8rem; color:var(--muted) }
.nsh-frame { flex:1; min-height:0 }
</style>

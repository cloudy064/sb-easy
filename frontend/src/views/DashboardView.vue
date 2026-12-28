<template>
  <div class="dashboard">
    <div class="page-header flex-between">
      <div>
        <h2>{{ zh ? '网络概览' : 'Network overview' }}</h2>
        <p class="text-muted text-sm" v-if="updated">
          {{ zh ? '更新于' : 'Updated at' }} {{ updated }} · {{ zh ? '每 30 秒自动刷新' : 'Refreshes every 30 seconds' }}
        </p>
      </div>
      <div class="flex-center gap-3">
        <button class="btn-secondary" :disabled="busy" @click="load()">
          <Icon name="refresh" :size="16" :class="{ rotating:busy }" />{{ t('action.refresh') }}
        </button>
        <button class="btn-primary" @click="router.push('/devices?add=1')"><Icon name="plus" :size="18"/>{{ t('devices.add.device') }}</button>
      </div>
    </div>
    <div v-if="failed" role="alert" class="failed">{{ t('page.dashboard.failed') }} {{ summary ? (zh ? '已保留上次数据。' : 'Showing the last available data.') : '' }}</div>
    <div v-if="!summary && busy" class="loading-center"><div class="spinner"></div></div>
    <template v-if="summary">
      <div class="metrics">
        <section class="system">
          <img src="../assets/network.svg" alt="" />
          <span class="server-label">{{ zh ? '中心服务' : 'Control center' }}</span>
          <h3><i class="dot" :class="{ unknown: failed }"></i>{{ failed ? (zh ? '状态未知' : 'Unknown') : (zh ? '运行中' : 'Running') }}</h3>
          <span class="version">sb-easy &nbsp; v{{ summary.version }}</span>
        </section>
        <RouterLink v-for="item in metrics" :key="item.path" :to="item.path" class="card metric">
          <div class="flex-center"><span class="tile" :class="item.icon"><Icon :name="item.icon" :size="18" /></span>{{ item.label }}
            <Icon name="next" :size="15" class="jump" />
          </div>
          <strong>{{ fmt(item.value) }}</strong>
          <div class="metric-meta"><i class="dot" v-if="item.icon==='devices' && item.detail"></i>{{ item.description }}</div>
        </RouterLink>
      </div>
      <div class="insights">
        <section class="card distribution">
          <header><h3>{{ zh ? '节点延迟分布' : 'Node latency' }}</h3>
            <RouterLink to="/proxies">{{ zh ? '去测速' : 'Test nodes' }} <Icon name="arrow" :size="15"/></RouterLink>
          </header>
          <div class="chart">
            <div class="donut" :style="{ background: ring }" aria-hidden="true">
              <div><strong>{{ fmt(summary.node_count) }}</strong><small>{{ zh ? '全部节点' : 'Total nodes' }}</small></div>
            </div>
            <div class="legend">
              <div v-for="slice in slices" :key="slice.key">
                <i :style="{backgroundColor:slice.color}"></i>
                <span>{{ slice.label }}</span><b>{{ fmt(slice.value) }}</b>
              </div>
            </div>
          </div>
        </section>

        <section class="card ranking">
          <header>
            <h3>{{ zh ? '低延迟节点' : 'Lowest latency' }}</h3>
            <RouterLink to="/proxies">{{ zh ? '全部节点' : 'All nodes' }} <Icon name="next" :size="15" /></RouterLink>
          </header>
          <div v-if="!summary.fastest_nodes.length" class="empty-preview">
            <Icon name="net" :size="32"/>
            <span>{{ zh ? '还没有节点测速记录' : 'No latency measurements yet' }}</span>
            <RouterLink :to="summary.node_count ? '/proxies' : '/subscriptions?add=1'">
              {{ summary.node_count ? (zh ? '打开节点页' : 'Open nodes') : t('subs.add') }} <Icon name="arrow" :size="15"/>
            </RouterLink>
          </div>
          <ol v-else>
            <li v-for="(node,i) in summary.fastest_nodes" :key="node.id">
              <span class="place">{{ i + 1 }}</span>
              <span class="truncate" :title="node.tag">{{ node.tag }}</span>
              <span class="protocol">{{ node.node_type }}</span>
              <div class="bar"><i :style="{width: Math.min(100, node.latency / scale * 100) + '%',background:latencyColor(node.latency)}"></i></div>
              <b :style="{ color:latencyColor(node.latency) }">{{ fmt(node.latency) }} <small>ms</small></b>
            </li>
          </ol>
        </section>
      </div>
      <section class="card recent">
        <header>
          <h3>{{ zh ? '设备状态' : 'Device status' }}</h3>
          <RouterLink to="/devices">{{ zh ? '全部设备' : 'All devices' }} <Icon name="next" :size="15" /></RouterLink>
        </header>
        <div class="device-row labels">
          <span>{{ zh ? '设备名称' : 'Device' }}</span><span class="platform">{{ zh ? '平台' : 'Platform' }}</span>
          <span>{{ zh ? '连接状态' : 'Status' }}</span><span>{{ zh ? '最近上报' : 'Last seen' }}</span>
        </div>
        <RouterLink v-for="host in summary.recent_devices" :key="host.id" :to="'/devices/' + encodeURIComponent(host.id)" class="device-row">
          <div class="flex-center gap-3">
            <span class="tile"><Icon :name="host.id === 'self' ? 'server' : /android|ios/i.test(host.platform) ? 'phone' : 'monitor'" :size="17" /></span>
            <strong class="truncate">{{ host.id === 'self' && host.name === 'This server' && zh ? '本机服务器' : host.name }}</strong>
          </div>
          <span class="platform truncate">{{ host.id === 'self' ? (zh ? '服务端' : 'Server') : host.platform || '—' }}</span>
          <span class="state" :class="{ online:host.online }"><i class="dot"></i>
            {{ host.online ? t('devices.filter.online') : t('devices.filter.offline') }}</span>
          <span class="last">{{ lastSeen(host) }}</span>
          <Icon name="next" :size="16"/>
        </RouterLink>
        <div v-if="!summary.recent_devices.length" class="empty-preview">{{ t('devices.empty') }}</div>
      </section>
    </template>
  </div>
</template>

<script setup lang="ts">
import { useWorkspace, displayName } from '../composables/workspace'
import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import Icon from '../components/Icon.vue'
import { useI18n } from '../composables/i18n'
import { usePolling } from '../composables/polling'
import client from '../api/client'
import { parseServerTimestamp } from '../api/time'

interface DevicePreview {
  id: string
  name: string
  online: boolean
  platform: string
  last_seen: string | null
}
interface DashboardSummary {
  version: string
  device_count: number
  online_device_count: number
  node_count: number
  protocol_count: number
  subscription_count: number
  enabled_subscription_count: number
  latency: Record<'fast' | 'normal' | 'high' | 'dead' | 'untested', number>
  fastest_nodes: {id:string; node_type:string; tag:string; latency:number}[]
  recent_devices: DevicePreview[]
}
const router = useRouter()
const { t, locale } = useI18n()
const zh = computed(() => locale.value === 'zh')
const summary = ref<DashboardSummary>()
const updated = ref('')
const failed = ref(false)
const busy = ref(false)
const fmt = (value:number) => value.toLocaleString(locale.value, {maximumFractionDigits:1})
function lastSeen(host: DevicePreview) {
  if (host.id === 'self') return zh.value ? '本机' : 'Local'
  if (!host.last_seen) return '—'
  const time = parseServerTimestamp(host.last_seen)
  return Number.isNaN(time) ? '—' : new Date(time).toLocaleString(locale.value,{ month:'short',day:'numeric',hour:'2-digit',minute:'2-digit',hour12:false })
}
const load = usePolling(30_000, async (_, signal) => {
  busy.value = true
  try {
    const { data } = await client.get<DashboardSummary>('/system/dashboard', { signal })
    if (!data?.latency || !Array.isArray(data.recent_devices)) throw new Error('Incomplete dashboard summary')
    summary.value = data
    updated.value = new Date().toLocaleTimeString(locale.value, {hour12:false})
    failed.value = false
  } catch {
    if (!signal.aborted) failed.value = true
  } finally {
    busy.value = false
  }
})

const metrics = computed(() => {
  const s = summary.value
  if (!s) return []
  return [
    { path:'/devices', icon:'devices', label:zh.value ? '设备总数' : 'Devices', value:s.device_count, detail:s.online_device_count,
      description:fmt(s.online_device_count) + (zh.value ? ' 台在线' : ' online') },
    { path:'/proxies', icon:'nodes', label:zh.value ? '代理节点' : 'Proxy nodes', value:s.node_count,
      description:fmt(s.protocol_count) + (zh.value ? ' 种协议' : ' protocols') },
    { path:'/subscriptions', icon:'subs', label:zh.value ? '订阅来源' : 'Subscriptions', value:s.subscription_count,
      description:fmt(s.enabled_subscription_count) + (zh.value ? ' 个已启用' : ' enabled') },
  ]
})
const tiers = [
  ['fast','#365cf5','< 200 ms'], ['normal','#35bca3','200–499 ms'], ['high','#efa437','≥ 500 ms'],
  ['dead','#e0647e',''], ['untested','var(--paper-border-hover)',''],
] as const
const slices = computed(() => tiers.map(([key,color,label]) => ({
  key, color, label:label || t('proxies.tier.' + key), value:summary.value?.latency[key] ?? 0,
})))
const ring = computed(() => {
  const total = summary.value?.node_count ?? 0
  if (!total) return 'var(--paper-border)'
  let end = 0
  const stops = slices.value.filter(s => s.value).map(s => {
    const start = end
    end += s.value / total * 100
    return s.color + ' ' + start + '% ' + end + '%'
  })
  return 'conic-gradient(' + stops.join(',') + ')'
})
const scale = computed(() => Math.max(100, ...summary.value?.fastest_nodes.map(node => node.latency) ?? []))
function latencyColor(ms:number) { return ms < 200 ? 'var(--ok)' : ms < 500 ? 'var(--warn)' : 'var(--bad)' }

useWorkspace((ui, _, text) => ({
  screen: 'home',
  hero: {
    title: failed.value ? text('概览加载失败','Overview unavailable') : text('网络状态','Network status'),
    detail: updated.value, tone: failed.value ? 'bad' : busy.value ? 'busy' : 'good',
    action: ui.action('refresh', text('刷新','Refresh'), load, { disabled: busy.value }),
  },
  stats: metrics.value.map(m => ({ label: m.label, value: fmt(m.value) })),
  sections: [
    { items: metrics.value.map(m => ui.item('metric:' + m.path, m.label, () => router.push(m.path), { value: m.description })) },
    { title: text('最近上报','Recent devices'), items: (summary.value?.recent_devices || []).map(d =>
      ui.item('host:' + d.id, displayName(d.name), () => router.push('/devices/' + encodeURIComponent(d.id)),
        { detail: lastSeen(d), value: d.online ? text('在线','Online') : text('离线','Offline') })) },
    { title: text('低延迟节点','Fastest nodes'), items: (summary.value?.fastest_nodes || []).map(n =>
      ({ label: displayName(n.tag), detail: displayName(n.node_type), value: n.latency + ' ms' })) },
  ],
}))
</script>

<style scoped>
.dashboard { --gap:clamp(14px,1.35vw,22px) }
.page-header p { margin-top:5px; font-size:.79rem }
.rotating { animation:spin 1s linear infinite }
.failed { color:var(--bad); background:var(--bad-bg); padding:12px; border-radius:10px; margin-bottom:14px }
.metrics,.insights { display:grid; gap:var(--gap); margin-bottom:var(--gap) }
.metrics { grid-template-columns:minmax(278px,1.6fr) repeat(3,minmax(0,1fr)) }
.system { position:relative; isolation:isolate; overflow:hidden; border-radius:var(--radius-lg); color:#fff; background:linear-gradient(118deg,#2447dc,#4066fc 60%,#5086ff); box-shadow:0 6px 16px #365cf51a; display:flex; flex-direction:column; justify-content:center; align-items:flex-start; gap:10px; padding:22px }
.system img { position:absolute; right:-3%; width:60%; max-height:109%; z-index:-1; mask-image:linear-gradient(to right, transparent, black 26%) }
.system .dot.unknown { color:#ffcd87 }
.server-label,.version { font-size:.8rem; color:#e3ebff }
.system h3 { font-size:1.56rem; color:white; display:flex; align-items:center; gap:10px }
.dot { display:inline-block; border-radius:50%; width:7px; height:7px; background:currentColor; flex-shrink:0 }
.system .dot { width:9px; height:9px; color:#63f1c3; box-shadow:0 0 0 4px #baffed29 }
.metric { padding:18px 21px; color:var(--ink-secondary); transition:box-shadow .15s, border-color .15s }
.metric:hover { box-shadow:var(--paper-shadow-hover); border-color:var(--accent-dim) }
.metric .flex-center { gap:9px; font-weight:550; font-size:.84rem }
.tile { flex:none; width:32px; height:32px; display:grid; place-items:center; border-radius:9px; color:var(--ink-secondary); background:var(--paper-bg) }
.devices { color:var(--accent); background:var(--accent-subtle) }
.nodes { color:var(--ok); background:var(--ok-bg) }
.subs { color:#a074ee; background:#9866e91b }
.jump { margin-left:auto; color:var(--ink-placeholder) }
.metric strong { display:block; font-size:1.95rem; line-height:1.2; margin:12px 0 6px; font-weight:670; color:var(--ink-primary); letter-spacing:-.035em }
.metric-meta { display:flex; align-items:center; gap:6px; color:var(--ink-muted); font-size:.78rem }
.metric-meta .dot { color:var(--ok) }
.insights { grid-template-columns:minmax(0,.9fr) minmax(0,1.1fr) }
header { display:flex; align-items:center; justify-content:space-between; gap:10px; margin-bottom:18px }
header a,.empty-preview a { display:inline-flex; align-items:center; gap:4px; font-size:.8rem; font-weight:540 }
.chart { display:flex; flex:1; gap:clamp(18px,2.4vw,45px); align-items:center; justify-content:center; padding:10px 1% 12px }
.distribution,.ranking { display:flex; flex-direction:column }
.donut { display:grid; place-items:center; width:46%; max-width:192px; border-radius:50%; aspect-ratio:1 }
.donut div { display:grid; place-content:center; text-align:center; width:72%; aspect-ratio:1; background:var(--paper-surface); border-radius:50% }
.donut strong { font-size:clamp(1.32rem,2.2vw,2rem); line-height:1.35; letter-spacing:-.025em }
.donut small { color:var(--ink-muted); font-size:.75rem }
.legend { flex:1; display:grid; gap:15px; max-width:240px }
.legend div { display:flex; align-items:center; gap:9px; color:var(--ink-secondary); font-size:.815rem }
.legend i { width:9px; height:9px; border-radius:3px }
.legend b { margin-left:auto; color:var(--ink-primary); font-weight:630 }
ol { margin:0; list-style:none; display:grid; gap:9px; flex:1 }
li { display:grid; grid-template-columns:20px minmax(0,1fr) 84px minmax(40px,19%) 74px; align-items:center; gap:10px; font-size:.83rem; font-weight:530 }
.place,.protocol,.labels { color:var(--ink-muted); font-size:.74rem; font-weight:450 }
.place { display:grid; place-items:center; width:20px; height:20px; border-radius:6px; background:var(--paper-bg) }
li:nth-child(-n+3) .place { color:var(--accent); background:var(--accent-subtle); font-weight:600 }
li b { text-align:right; font-weight:600 }
li small { font-size:.73rem; font-weight:450 }
.bar { height:5px; border-radius:8px; background:var(--paper-muted); overflow:hidden }
.bar i { display:block; height:100%; min-width:3px; border-radius:inherit }
.empty-preview { flex:1; display:flex; flex-direction:column; align-items:center; justify-content:center; gap:12px; color:var(--ink-muted); font-size:.85rem; min-height:170px }
.recent { padding:0; overflow:hidden }
.recent header { padding:19px 22px; margin:0 }
.device-row { display:grid; align-items:center; gap:15px; grid-template-columns:minmax(0,1.6fr) 1fr 1fr 1fr 16px; border-top:1px solid var(--paper-border); padding:12px 22px; color:var(--ink-secondary); font-size:.83rem }
.device-row strong { font-weight:550; color:var(--ink-primary) }
.device-row > div { min-width:0 }
.device-row:hover:not(.labels) { background:var(--paper-bg) }
.platform { text-transform:capitalize }
.labels { padding-block:9px; background:var(--paper-bg); color:var(--ink-muted); font-size:.77rem }
.state { display:flex; align-items:center; gap:6px; color:var(--ink-muted) }
.state.online { color:var(--ok) }
.last { white-space:nowrap; color:var(--ink-muted); font-size:.76rem }
@media(max-width:1160px) {
  .metrics { grid-template-columns:minmax(235px,1.45fr) repeat(3,minmax(0,1fr)) }
  .metric { padding:16px }
  .insights { grid-template-columns:1fr 1.2fr }
  .chart { gap:16px; padding:0 }
  .donut { width:41% }
  .legend div { font-size:.77rem; gap:6px }
  .bar { display:none }
  li { grid-template-columns:20px minmax(0,1fr) 78px 72px }
}
@media(max-width:1020px) and (min-width:901px), (max-width:815px) {
  .metrics { grid-template-columns:1fr 1fr }
  .insights { grid-template-columns:100% }
  .chart { gap:7%; padding:9px 0 }
  .system h3 { font-size:1.3rem }
  .legend { gap:14px }
  .legend div { font-size:.82rem }
}
@media(max-width:600px) {
  .system { grid-column:1/-1; padding:17px 20px; gap:6px }
  .system img { right:0; width:50% }
  .metrics { grid-template-columns:repeat(3,minmax(0,1fr)); gap:10px }
  .tile { height:29px; width:29px }
  .metric { padding:12px 9px; text-align:center }
  .metric .flex-center { flex-direction:column; gap:5px; font-size:.75rem }
  .jump { display:none }
  .metric strong { font-size:1.38rem; margin:6px 0 4px }
  .metric-meta { font-size:.7rem; justify-content:center }
  .page-header .flex-center { width:100%; justify-content:space-between }
  .page-header button { padding:7px 12px; font-size:.81rem }
  .legend div { font-size:.75rem }
  .device-row { padding:12px 15px; grid-template-columns:minmax(0,1fr) auto 15px; gap:4px 10px }
  .platform,.labels { display:none }
  .last { grid-row:2; padding-left:41px; grid-column:1/3 }
  .recent header { padding:16px }
  li { gap:6px; grid-template-columns:19px minmax(0,1fr) 77px 60px }
  .protocol { font-size:.68rem }
}
</style>

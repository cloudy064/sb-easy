<template>
  <section class="card lite-summary" data-testid="lite-status">
    <div class="head">
      <strong>{{ model || 'Lite' }} · {{ zh ? '轻量网关' : 'Lite gateway' }}</strong>
      <span v-if="seen" :title="seen">{{ zh ? '最近上报' : 'Last report' }} {{ localTime }}</span>
    </div>
    <div v-if="data" class="metrics">
      <div><span>{{ zh ? '接管方式' : 'Ingress' }}</span><b>{{ data.ingress?.toUpperCase() || '—' }}</b></div>
      <div><span>{{ zh ? '分流模式' : 'Routing' }}</span><b>{{ label(data.mode) }}</b></div>
      <div><span>{{ zh ? '默认出口' : 'Default outbound' }}</span><b>{{ data.node || '—' }}</b></div>
      <div><span>{{ zh ? '常驻内存' : 'Resident memory' }}</span><b>{{ data.rss_kib ? (data.rss_kib / 1024).toFixed(1) + ' MiB' : '—' }}</b></div>
      <div><span>{{ zh ? '温度传感器 0' : 'Thermal zone 0' }}</span><b>{{ data.temperature_mc ? (data.temperature_mc / 1000).toFixed(1) + ' °C' : '—' }}</b></div>
      <div><span>{{ zh ? '运行时间' : 'Uptime' }}</span><b>{{ uptime }}</b></div>
      <div><span>{{ zh ? '内核重启' : 'Restarts' }}</span><b>{{ data.restarts ?? '—' }}</b></div>
      <div><span>{{ zh ? '升级状态' : 'Update' }}</span><b>{{ label(data.update) }}{{ data.sequence ? ' · #' + data.sequence : '' }}</b></div>
    </div>
    <p v-if="!data">{{ zh ? '等待设备上报运行状态' : 'Waiting for the first runtime report' }}</p>
    <p v-else-if="data.network === 'bypass'" role="alert">{{ zh ? '网关内核已停止。设备已请求恢复系统转发，请检查接入设备的出口。' : 'Engine stopped. System forwarding was requested. Check the client connection.' }}</p>
    <p v-else-if="data.network === 'inactive'" role="alert">{{ zh ? '网关内核未运行，请检查配置和设备网络。' : 'Engine stopped. Check gateway settings and connectivity.' }}</p>
    <p v-else-if="data.ingress === 'mixed'">{{ zh ? '仅提供手动代理，未接管热点流量。' : 'Explicit proxy only. Hotspot forwarding is off.' }}</p>
    <p v-else>{{ zh ? '热点转发范围由设备本地的网卡列表决定。请从连接热点的设备核验出口。' : 'The local interface list controls hotspot coverage. Verify routing from a connected client.' }}</p>
  </section>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from '../composables/i18n'

type Summary = { ingress?: string; mode?: string; node?: string; update?: string; network?: string; uptime?: number;
  rss_kib?: number; temperature_mc?: number; restarts?: number; sequence?: number }
const props = defineProps<{data?: Summary; model?: string; seen?: string}>()
const { locale } = useI18n()
const zh = computed(() => locale.value === 'zh')
const localTime = computed(() => {
  const ms = Date.parse(props.seen || '')
  return Number.isNaN(ms) ? props.seen : new Date(ms).toLocaleString(zh.value ? 'zh-CN' : 'en')
})
const labels: Record<string, [string,string]> = {
  direct:['全部直连','Direct'], proxy:['统一出口','Single outbound'], rules:['按规则分流','Rules'],
  factory:['随包版本','Bundled'], downloading:['正在下载','Downloading'], staged:['待试运行','Staged'],
  trial:['试运行','Trial'], committed:['已升级','Installed'], failed:['下载或验证失败','Download or verification failed'],
  unprovisioned:['缺少更新源或公钥','Missing source or key'], reverted:['已回退','Rolled back'], invalid:['设置无效','Invalid settings'],
}
function label(key?:string) {
  return key && Object.prototype.hasOwnProperty.call(labels, key) ? labels[key][zh.value ? 0 : 1] : '—'
}
const uptime = computed(() => {
  const seconds = props.data?.uptime
  if (seconds == null) return '—'
  if (seconds < 60) return seconds + ' s'
  return Math.floor(seconds / 3600) + ' h ' + Math.floor(seconds % 3600 / 60) + ' min'
})
</script>

<style scoped>
.lite-summary { margin:1rem 0; min-width:0; }
.head,.metrics { display:flex; gap:.6rem; flex-wrap:wrap; justify-content:space-between; align-items:center; }
.metrics { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:1rem .75rem; margin:1.1rem 0; }
span,p { font-size:.8rem; color:var(--ink-muted); }
b { display:block; font-weight:550; margin-top:.25rem; font-variant-numeric:tabular-nums; overflow-wrap:anywhere; }
p { margin:.65rem 0 0; }
p[role=alert] { color:var(--danger, #b42318); }
@media(max-width:780px) { .metrics {grid-template-columns:repeat(2,minmax(0,1fr))} }
</style>

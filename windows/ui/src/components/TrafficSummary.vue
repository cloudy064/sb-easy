<script setup lang="ts">
import { computed } from 'vue'
import AppIcon from './AppIcon.vue'
import { bytes, graphPoints } from '../lib/dashboard'
import type { RuntimeSummary } from '../lib/protocol'

const props = defineProps<{
  sample: RuntimeSummary | null
  running: boolean
  history: { up: number; down: number }[]
  nodeCount?: number
}>()
defineEmits<{ connections: []; proxies: [] }>()
const ready = computed(() => props.running && props.sample?.running)
const speeds = computed(() => (['down', 'up'] as const).map(key => {
  const series = props.history.map(item => item[key])
  return {
    key, label: key === 'up' ? '上传速率' : '下载速率',
    total: key === 'up' ? props.sample?.upload_total : props.sample?.download_total,
    latest: series[series.length - 1],
    points: series.length > 1 ? graphPoints(series, Math.max(...series)) : '',
  }
}))
</script>

<template>
  <section class="traffic-metrics panel" aria-label="实时流量">
    <article v-for="item in speeds" :key="item.key" :class="item.key">
      <span><AppIcon :name="item.key" />{{ item.label }}</span>
      <strong>{{ ready ? bytes(item.latest) : '—' }}<small v-if="ready && item.latest !== undefined">/s</small></strong>
      <p>{{ ready ? '累计 ' + bytes(item.total) : running ? '正在读取' : '连接后开始统计' }}</p>
      <svg v-if="ready && item.points" viewBox="0 0 600 116" preserveAspectRatio="none" aria-hidden="true">
        <polyline :points="item.points" vector-effect="non-scaling-stroke" />
      </svg>
    </article>
    <button @click="$emit('connections')">
      <span><AppIcon name="connections" />活动连接</span>
      <strong>{{ ready ? sample?.connection_count : '—' }}</strong>
      <span class="more">查看连接<AppIcon name="arrow" /></span>
    </button>
    <button @click="$emit('proxies')">
      <span><AppIcon name="proxies" />配置节点</span>
      <strong>{{ nodeCount ?? '—' }}</strong>
      <span class="more">管理节点<AppIcon name="arrow" /></span>
    </button>
  </section>
</template>

<style scoped>
.traffic-metrics { display:grid; grid-template-columns:repeat(4,1fr); margin:18px 0 30px; padding:20px 0; }
.traffic-metrics > * { position:relative; display:grid; align-content:start; justify-items:start; min-width:0; padding:0 clamp(12px,2vw,30px); }
.traffic-metrics > * + * { border-left:1px solid var(--border); }
button { border:0; color:var(--ink); background:transparent; font:inherit; }
button:hover strong { color:var(--accent); }
span { display:flex; align-items:center; gap:7px; font-size:13px; color:var(--secondary); }
span svg { color:var(--accent); }
strong { font-size:clamp(20px,2vw,28px); font-weight:650; font-variant-numeric:tabular-nums; margin:10px 0 4px; letter-spacing:-.035em; }
small { font-size:13px; color:var(--muted); margin-left:2px; font-weight:450; }
p, .more { line-height:20px; font-size:12px; color:var(--secondary); }
.more { color:var(--accent); }
.more svg { width:14px; }
article > svg { position:absolute; bottom:2px; right:10%; width:28%; height:21px; color:var(--accent); }
.up svg { color:var(--violet); }
@media (max-width:1130px) { article > svg { display:none; } }
@media (max-width:850px) {
  .traffic-metrics { grid-template-columns:1fr 1fr; row-gap:20px; }
  .traffic-metrics > :nth-child(3) { border:0; }
}
</style>

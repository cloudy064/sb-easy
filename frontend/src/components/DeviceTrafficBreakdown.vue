<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { formatBytes } from '../api/realtime'
import { useI18n } from '../composables/i18n'
import { trafficGroups, type TrafficDimension, type TrafficSource } from '../lib/trafficAnalysis'

const props = defineProps<{ rows: unknown[]; source: TrafficSource; reportedCount?: number }>()
const { text } = useI18n()
const by = ref<TrafficDimension>(props.source === 'domains' ? 'destination' : 'outbound')
const active = computed(() => props.source === 'connections')
const groups = computed(() => trafficGroups(props.rows, props.source, by.value))
const hasLabels = computed(() => groups.value.some(row => row.label !== null))
const peak = computed(() => groups.value[0]?.total || 0)
const limit = ref(5)
watch(by, () => { limit.value = 5 })
const bytes = (n: number | null) => n === null ? '—' : formatBytes(n)
</script>

<template>
  <section class="card breakdown mb-4">
    <div class="heading">
      <h3>{{ active ? text('活跃连接流量', 'Active connection traffic') : text('域名记录流量', 'Reported domain traffic') }}</h3>
      <div class="buttons" role="group" :aria-label="text('流量分组', 'Group traffic by')">
        <button type="button" :aria-pressed="by === 'outbound'" @click="by = 'outbound'">{{ text('节点 / 出站', 'Node / outbound') }}</button>
        <button type="button" :aria-pressed="by === 'destination'" @click="by = 'destination'">{{ text('域名 / IP', 'Domain / IP') }}</button>
        <button v-if="active" type="button" :aria-pressed="by === 'application'" @click="by = 'application'">{{ text('应用', 'Application') }}</button>
      </div>
    </div>
    <p class="caption">{{ active
      ? text('按本次上报的活跃连接累计字节排序。连接关闭后会移出列表。', 'Ranked by cumulative bytes of active connections in this report. Closed connections drop out.')
      : text('仅汇总设备上报的域名记录。包含已结束的连接，统计周期由设备决定。', 'Only domain records sent by the device are counted. They can include closed connections and cover a device-specific period.') }}</p>
    <p v-if="active && reportedCount !== undefined && reportedCount > rows.length" class="caption">
      {{ text('已收到连接明细', 'Connection details received') }} {{ rows.length }} / {{ reportedCount }}
    </p>
    <p v-if="!hasLabels" class="unavailable">
      {{ by === 'application' ? text('本次未上报进程或应用名称，无法按应用汇总。', 'No process or application names were reported.')
        : text('本次未上报这类明细，无法分组。', 'This report has no details for this grouping.') }}
    </p>
    <template v-else>
      <ol>
        <li v-for="row in groups.slice(0, limit)" :key="row.label ?? ''">
          <div class="identity">
            <strong>{{ row.label ?? text('未识别', 'Unknown') }}</strong>
            <span>{{ row.connections ?? '—' }} {{ text('条连接', 'connections') }}</span>
          </div>
          <div class="values">
            <span>↓ {{ bytes(row.download) }}</span><span>↑ {{ bytes(row.upload) }}</span>
            <strong>{{ bytes(row.total) }}</strong>
          </div>
          <div class="track" aria-hidden="true"><div :style="{width: peak && row.total !== null ? (row.total / peak * 100) + '%' : '0'}" /></div>
        </li>
      </ol>
      <p v-if="groups.some(row => row.total === null || row.connections === null)" class="caption">
        {{ text('“—” 表示该组部分计数缺失或不可用。', 'A dash indicates missing or unusable counters in that group.') }}
      </p>
      <div v-if="groups.length > 5" class="more">
        <button v-if="limit < groups.length" class="btn-secondary btn-sm" @click="limit += 20">{{ text('查看更多', 'Show more') }} · {{ limit }} / {{ groups.length }}</button>
        <button v-if="limit > 5" class="btn-secondary btn-sm" @click="limit = 5">{{ text('收起', 'Collapse') }}</button>
      </div>
    </template>
  </section>
</template>

<style scoped>
.breakdown { padding: 1.1rem 1.25rem; min-width: 0; }
.heading, .buttons, .identity, .values, .more { display: flex; flex-wrap: wrap; gap: .5rem; align-items: center; }
.heading { justify-content: space-between; gap: .75rem; }
h3 { font-size: .95rem; margin: 0; }
.buttons { gap: .25rem; }
.buttons button { border: 1px solid var(--paper-border); border-radius: var(--radius-sm); background: transparent; color: var(--ink-secondary); padding: .45rem .7rem; font-size: .78rem; cursor: pointer; }
.buttons button[aria-pressed=true] { background: var(--accent-subtle); border-color: var(--accent); color: var(--accent); }
.caption, .unavailable { margin: .6rem 0 0; color: var(--ink-muted); line-height: 1.55; font-size: .77rem; }
.unavailable { padding: .8rem 0; text-align: center; }
ol { padding: 0; margin: .7rem 0 0; list-style: none; }
li { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: .38rem 1rem; padding: .42rem 0; font-size: .8rem; }
.identity strong { overflow-wrap: anywhere; }
.identity span, .values span { color: var(--ink-muted); font-size: .72rem; }
.values { font-variant-numeric: tabular-nums; gap: .85rem; }
.values strong { min-width: 5.2rem; text-align: right; }
.track { background: var(--paper-bg); border-radius: 3px; grid-column: 1 / -1; }
.track div { height: 4px; border-radius: 3px; background: var(--accent); }
.more { margin-top: .75rem; }
@media (max-width: 680px) {
  .breakdown { padding: .85rem; }
  li { grid-template-columns: minmax(0, 1fr); padding: .6rem 0; }
  .identity, .values { justify-content: space-between; gap: .4rem; }
  .values strong { min-width: 0; }
  .buttons button { min-height: 40px; padding: .4rem .6rem; }
}
</style>

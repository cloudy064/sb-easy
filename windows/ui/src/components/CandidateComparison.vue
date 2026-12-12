<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { BridgeError, type NativeBridge } from '../lib/bridge'
import { comparisonUrl, probeAdvice, quality, qualityText, siteResult } from '../lib/health'
import type { RoutingGroup } from '../lib/protocol'

const props = defineProps<{
  bridge: NativeBridge; groups: RoutingGroup[]; nodes: { tag: string; label?: string }[]
  url: string; disabled: boolean; canFix: boolean
}>()
const emit = defineEmits<{ busy: [value: boolean]; fix: [group: string, tag: string] }>()
type Row = { tag: string; message: string; elapsed?: number; samples: (number | null)[]; ok: boolean }
const automatic = computed(() => props.groups.filter(g => g.editable && g.mode === 'automatic' &&
  g.automatic_candidates?.length && g.automatic_candidates.length <= 32))
const id = ref('')
watch(automatic, groups => {
  if (!groups.some(g => g.id === id.value)) id.value = groups[0]?.id ?? ''
}, { immediate: true })
const group = computed(() => automatic.value.find(g => g.id === id.value))
const candidates = computed(() => group.value?.automatic_candidates ?? [])
const url = computed(() => comparisonUrl(props.url))
const running = ref(false), stopping = ref(false), finished = ref(false), message = ref('')
const rows = ref<Row[]>([])
const history = new Map<string, (number | null)[]>()
const ranked = computed(() => [...rows.value].sort((a, b) =>
  Number(b.ok) - Number(a.ok) || (quality(b.samples).score ?? -1) - (quality(a.samples).score ?? -1) ||
  (a.elapsed ?? Infinity) - (b.elapsed ?? Infinity)))
const best = computed(() => finished.value && ranked.value[0]?.ok ? ranked.value[0].tag : null)
let generation = 0
watch(() => JSON.stringify([url.value, id.value, candidates.value]), () => {
  ++generation
  history.clear()
  rows.value = []
  finished.value = false
  message.value = ''
})
onBeforeUnmount(() => { ++generation })

function label(tag: string) { return props.nodes.find(node => node.tag === tag)?.label || tag }
async function compare() {
  if (props.disabled || running.value || !group.value || !url.value) return
  const version = generation
  running.value = true
  stopping.value = finished.value = false
  rows.value = []
  message.value = ''
  emit('busy', true)
  try {
    // One bounded request at a time. The service rechecks group membership
    // on each request and releases the operation lock in between.
    for (const tag of candidates.value) {
      if (stopping.value || version !== generation) break
      const samples = history.get(tag) ?? []
      try {
        const result = await props.bridge.request('routing.probe', {
          group: id.value, target: tag, url: url.value, timeout_ms: 5000,
        }, { timeoutMs: 15000 })
        if (version !== generation) return
        if (result.target !== tag || result.evidence.process_scope !== 'candidate-request')
          throw new Error('未能确认测速节点')
        const ok = result.success && result.http_status >= 200 && result.http_status < 300
        const recent = [...samples.slice(-9), ok ? result.elapsed_ms : null]
        history.set(tag, recent)
        const prefix = result.http_status ? 'HTTP ' + result.http_status + ' · ' : ''
        rows.value.push({ tag, ok, samples: recent, elapsed: result.elapsed_ms, message: prefix + siteResult(result) })
      } catch (error) {
        if (version !== generation) return
        if (!(error instanceof BridgeError) || error.code !== 'ROUTING_NODE_UNAVAILABLE') {
          message.value = '服务未能确认测试结果，已停止比较。请检查连接或刷新分组后再试。'
          return
        }
        rows.value.push({ tag, ok: false, samples: [], message: probeAdvice(error.code) })
      }
    }
    if (version !== generation) return
    if (stopping.value) message.value = '已停止，保留已完成的结果。'
    else {
      finished.value = true
      if (!best.value) message.value = '没有候选返回 2xx 响应。请检查目标网址和访问权限，当前出口保持不变。'
    }
  } finally {
    running.value = false
    emit('busy', false)
  }
}
function fix(tag: string) {
  if (!props.canFix || !finished.value || !candidates.value.includes(tag)) return
  if (window.confirm('将“' + group.value?.label + '”固定到“' + label(tag) + '”？此操作会退出自动模式并重新连接，现有连接可能中断。'))
    emit('fix', id.value, tag)
}
</script>

<template>
  <section class="compare" aria-label="候选节点对比">
    <h3>比较本组候选节点</h3>
    <p v-if="!automatic.length" class="input-hint">先在“连接概览”的“出口健康与自动选择”中保存自动候选节点。</p>
    <template v-else>
      <p class="input-hint">用上方 HTTPS 网址逐个测试。只发 HEAD 请求，去除查询参数和片段，不跟随跳转，不切换出口。请使用不含账号或密钥的公开地址。</p>
      <div class="tools">
        <select v-model="id" aria-label="比较分流组" :disabled="disabled || running">
          <option v-for="item in automatic" :key="item.id" :value="item.id">{{ item.label }} · {{ item.automatic_candidates?.length }} 个候选</option>
        </select>
        <button v-if="!running" type="button" class="secondary-button" :disabled="disabled || !url" @click="compare">开始对比</button>
        <button v-else type="button" class="secondary-button" :disabled="stopping" @click="stopping = true">{{ stopping ? '当前请求完成后停止' : '停止' }} · {{ rows.length }} / {{ candidates.length }}</button>
      </div>
      <p v-if="!url" class="diagnostic-error">请填写有效的 HTTPS 网址。</p>
      <p v-if="message" role="status" class="input-hint">{{ message }}</p>
      <p v-if="best" role="status" class="suggestion">推荐 {{ label(best) }} · 本次响应正常，当前出口未改变</p>
      <div v-for="row in ranked" :key="row.tag" class="result">
        <div><strong>{{ label(row.tag) }}</strong> <small v-if="row.tag === group?.outbound">当前出口</small><div>{{ row.message }}</div></div>
        <div><strong v-if="row.elapsed !== undefined">{{ row.elapsed }} ms</strong><div>{{ qualityText(row.samples) }}</div></div>
        <button v-if="finished && row.ok" type="button" class="text-button" :disabled="!canFix" @click="fix(row.tag)">设为固定</button>
      </div>
      <p v-if="rows.length" class="input-hint">按当前页面同一目标最近 10 次的 2xx 响应率、延迟和波动评分。网站限制访问会影响该网址得分，不代表节点离线。登录和实际业务仍需在应用中确认。</p>
    </template>
  </section>
</template>

<style scoped>
.compare { padding-top: 16px; border-top: 1px solid var(--border); }
.compare h3 { margin: 0; font-size: 14px; }
.tools { display: flex; gap: 10px; flex-wrap: wrap; }
select { flex: 1; min-width: 0; padding: 10px; border: 1px solid var(--border); border-radius: 8px; background: var(--surface); color: var(--ink); }
.result { display: grid; grid-template-columns: minmax(0,1fr) auto 75px; align-items: center; gap: 12px; padding: 12px 0; border-bottom: 1px solid var(--border); color: var(--secondary); font-size: 12px; line-height: 1.6; overflow-wrap: anywhere; }
.result strong { color: var(--ink); font-size: 13px; }
.suggestion { font-size: 13px; font-weight: 600; overflow-wrap: anywhere; }
@media(max-width: 560px) { .result { grid-template-columns: minmax(0,1fr) auto; } .result button { justify-self: start; } }
</style>

<template>
  <details class="rollout card">
    <summary>{{ text('分批应用设备设置', 'Stage device changes') }}</summary>
    <p class="text-sm text-muted">{{ text('先让一台设备试用，确认生效后再继续。只修改选中设备的差异，保留共享配置。已保存的修改和旧版本保存在服务器，离开页面会结束本次操作。', 'Try one device first. Continue after it confirms the change. Only selected devices receive overrides. Leaving this page ends the session. Saved changes and history stay on the server.') }}</p>
    <fieldset v-if="!plan.length" :disabled="busy">
      <div class="picker">
        <label>{{ text('试用设备', 'Pilot device') }}
          <select v-model="pilot" @change="others = others.filter(id => id !== pilot)">
            <option value="" disabled>{{ text('请选择', 'Select a device') }}</option>
            <option v-for="h in eligible" :key="h.id" :value="h.id">{{ h.name }}</option>
          </select>
        </label>
        <label>{{ text('后续每批设备数', 'Devices per later batch') }}
          <select v-model="size"><option v-for="n in [1, 3, 5, 10]" :key="n" :value="n">{{ n }}</option></select>
        </label>
      </div>
      <div class="targets" v-if="pilot">
        <label v-for="h in eligible.filter(h => h.id !== pilot)" :key="h.id">
          <input type="checkbox" v-model="others" :value="h.id" />{{ h.name }}
        </label>
      </div>
      <label>{{ text('增量配置（JSON）', 'Changes (JSON)') }}
        <textarea spellcheck="false" rows="5" v-model="input" placeholder='{ "log": { "level": "warn" } }' />
      </label>
      <p class="text-xs text-muted">{{ text('可修改 log、dns 和 route。对象按字段合并，数组整体替换，null 删除继承字段。请勿加入设备凭据。', 'Use log, dns or route. Objects merge by field, arrays replace the list, and null deletes an inherited field. Exclude device credentials.') }}</p>
      <button class="btn-secondary btn-sm" :disabled="!pilot || !input.trim()" @click="prepare">{{ text('预览影响', 'Preview changes') }}</button>
    </fieldset>
    <template v-else>
      <div class="entries" aria-live="polite">
        <div class="entry" v-for="(row,i) in plan" :key="row.id">
          <span><b>{{ i === 0 ? text('试用', 'Pilot') : '#' + Math.ceil(i / size) }}</b> · {{ row.name }}</span>
          <span class="fields">{{ row.paths.join(', ') || text('内容相同', 'Unchanged') }}</span>
          <span v-if="row.failed" class="problem">{{ row.failed }}</span>
          <span v-else-if="row.sent" class="badge" :class="'badge-' + stage(row)[2]">{{ stage(row)[locale === 'zh' ? 0 : 1] }}</span>
          <span v-else>{{ row.paths.length ? text('未发布', 'Not sent') : text('跳过', 'Skipped') }}</span>
        </div>
      </div>
      <p v-if="plan.some(row => row.before.agent_settings_initialized === false)" class="text-sm">
        {{ text('部分设备尚未初始化运行设置。写入后将使用服务器设置，未同步的本机旧设置不会再自动导入。', 'Some devices have not initialized runtime settings. Saving uses the server settings and disables automatic import of old local preferences.') }}
      </p>
      <details><summary>{{ text('核对修改内容', 'Review changes') }}</summary><pre>{{ input }}</pre></details>
      <p v-if="!plan[0].paths.length" class="problem">{{ text('试用设备没有变化，请重新选择。', 'Choose a pilot that will receive a change.') }}</p>
      <p v-else-if="complete" role="status">{{ text('全部已确认生效。', 'All changes confirmed.') }}</p>
      <div class="actions">
        <button v-if="next.length" class="btn-primary btn-sm" :disabled="busy || !ready" @click="publish">
          {{ plan[0].sent ? text('应用下一批', 'Apply next batch') : text('仅应用到试用设备', 'Apply to pilot only') }}
          · {{ next.length }}
        </button>
        <button class="btn-secondary btn-sm" v-if="sent.length" :disabled="busy" @click="checkStatus">{{ text('刷新状态', 'Refresh status') }}</button>
        <button class="btn-secondary btn-sm" :disabled="busy" @click="reset">{{ text('结束本次操作', 'End session') }}</button>
      </div>
      <p class="text-xs text-muted">{{ text('上一批未全部生效时会暂停。若发布失败，请核对设备详情，必要时通过版本历史恢复。结束操作不会撤回已保存的修改。', 'Further batches pause until all prior changes are confirmed. On failure, inspect device details and restore from history if needed. Ending a session does not undo saved changes.') }}</p>
    </template>
    <p v-if="statusError" role="alert" class="problem">{{ text('无法确认运行状态，已暂停。', 'Paused. Unable to verify running state.') }}</p>
    <p v-if="error" role="alert" class="problem">{{ error }}</p>
    <p v-if="busy" role="status">{{ text('正在核对设备，请稍候…', 'Checking devices…') }}</p>
  </details>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, ref, shallowRef } from 'vue'
import { useI18n } from '../composables/i18n'
import { usePolling } from '../composables/polling'
import client from '../api/client'
import type { Host } from '../types'
import { batchPatch, changes, devicePath, deviceWrite, overlay, sameVersion, type DeviceState, type Settings } from '../lib/configChanges'
import { progress, stages, type DeviceReceipt } from '../lib/receipts'

interface Item {
  id: string; name: string; before: DeviceState; patch: Settings; paths: string[]
  sent?: DeviceState; failed?: string
}
const props = defineProps<{ hosts: Host[] }>()
const { text, locale } = useI18n()
const eligible = computed(() => props.hosts.filter(h => h.enabled && !h.capabilities.is_self))
const input = ref(''), pilot = ref(''), others = ref<string[]>([]), size = ref(3)
const plan = ref<Item[]>([]), busy = ref(false), error = ref('')
const statusError = ref(false)
const receipts = shallowRef(new Map<string, DeviceReceipt>())
const sent = computed(() => plan.value.filter(item => item.sent))
const next = computed(() => plan.value.filter(row => !row.sent && row.paths.length).slice(0, sent.value.length ? size.value : 1))
const state = (item: Item) => progress(receipts.value.get(item.id), item.sent?.etag)
const stage = (item: Item) => stages[state(item)]
const ready = computed(() => !!plan.value[0]?.paths.length && !plan.value.some(r => r.failed) && sent.value.every(r => state(r) === 'applied'))
const complete = computed(() => ready.value && !next.value.length)
const controller = new AbortController()
const { signal } = controller
onBeforeUnmount(() => controller.abort())
let sequence = 0
function reset() {
  ++sequence
  plan.value = []
  statusError.value = false
  receipts.value = new Map()
  error.value = ''
}
const load = async (id: string) => {
  const { data } = await client.get<DeviceState>(devicePath(id), { signal })
  // Avoid retaining the full rendered config, which may contain node credentials.
  const { base_version, patch_version, agent_settings, agent_settings_initialized, patch, etag } = data
  return { base_version, patch_version, agent_settings, agent_settings_initialized, patch, etag }
}
async function prepare() {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    let patch: Settings
    try { patch = batchPatch(input.value) } catch {
      error.value = text('请提供包含 log、dns 或 route 对象的有效 JSON。', 'Enter valid JSON with log, dns or route objects.')
      return
    }
    const list: Item[] = []
    for (const id of [pilot.value, ...others.value]) {
      const h = eligible.value.find(h => h.id === id)
      if (!h) throw new Error()
      const before = await load(id)
      const after = overlay(before.patch, patch)
      list.push({ id, name: h.name, before, patch: after, paths: changes(before.patch, after).map(change => change.path) })
    }
    plan.value = list
  } catch { error.value = text('无法准备预览，请核对设备和配置。', 'Cannot prepare preview. Check selected devices and settings.') }
  finally { busy.value = false }
}
async function checkStatus() {
  const current = ++sequence
  try {
    const { data } = await client.get<{ hosts: DeviceReceipt[] }>('/observability', { signal })
    if (current !== sequence) return false
    statusError.value = false
    receipts.value = new Map(data.hosts.map(h => [h.host_id, h]))
    return true
  } catch {
    if (current === sequence) {
      receipts.value = new Map()
      statusError.value = true
    }
    return false
  }
}
usePolling(5000, async () => { await checkStatus() }, () => !busy.value && sent.value.length > 0 && !complete.value)
async function publish() {
  if (busy.value || !ready.value || !next.value.length) return
  busy.value = true
  error.value = ''
  const batch = next.value
  let target: Item | undefined
  try {
    if (sent.value.length && (!await checkStatus() || !ready.value)) return
    // Recheck the pilot and every target before the first write. Each PUT
    // additionally checks both versions atomically at the center.
    for (const row of [...sent.value, ...batch]) {
      target = row
      if (!eligible.value.some(h => h.id === row.id) || !sameVersion(await load(row.id), row.sent || row.before))
        throw new Error('conflict')
    }
    for (const row of batch) {
      target = row
      const { data } = await client.put<DeviceState>(devicePath(row.id), deviceWrite(row.before, row.patch), { signal })
      row.sent = { ...deviceWrite(data, data.patch), etag: data.etag }
    }
    await checkStatus()
  } catch (e: any) {
    const conflict = e.message === 'conflict' || e.response?.status === 409
    if (target) target.failed = conflict ? text('版本已变化', 'Revision changed') : text('保存结果待核对', 'Save unconfirmed')
    error.value = text('发布已停止。请核对已保存的设备，结束本次操作后重新预览。', 'Stopped. Check saved changes, then end this session and preview again.')
  } finally { busy.value = false }
}
</script>

<style scoped>
.rollout {margin-bottom:1rem; padding:1rem 1.15rem}
summary {cursor:pointer; font-weight:600}
p,fieldset,.actions,.entries,details {margin-top:.75rem}
fieldset {padding:0; border:0; min-width:0}
label {font-size:.84rem}
.picker,.targets,.actions {display:flex; align-items:center; gap:.65rem 1rem; flex-wrap:wrap}
select {display:block; margin-top:.25rem}
.targets {margin:.75rem 0; max-height:12rem; overflow:auto}
.targets label {display:flex; align-items:center; gap:.3rem}
input[type=checkbox] {width:auto}
textarea,pre {display:block; width:100%; margin:.45rem 0; font: .83rem/1.5 var(--font-mono); white-space:pre-wrap; overflow-wrap:anywhere}
.entry {display:flex; align-items:center; gap:.5rem 1rem; flex-wrap:wrap; font-size:.83rem; border-bottom:1px solid var(--paper-border); padding:.55rem 0}
.fields {flex:1 1 12rem; color:var(--ink-muted); overflow-wrap:anywhere}
.problem {color:var(--danger, #bc354b)}
</style>

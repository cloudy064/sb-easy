<template>
  <details class="rollout card">
    <summary>{{ text('分批应用设备设置', 'Stage device changes') }}</summary>
    <p class="text-sm text-muted">{{ text('先让一台设备试用，确认生效后再继续。只修改选中设备的差异，保留共享配置。可加密保存进度，离开后手动继续。', 'Try one device first. Continue after it confirms the change. Only selected devices receive overrides. Save progress with a passphrase to resume later.') }}</p>
    <div class="checkpoint" v-if="!plan.length && slot?.envelope">
      <p>{{ text('此账号有一项已加密的分批任务。恢复后会重新核对设备版本，需手动继续。', 'This account has a saved task. Resuming checks versions and waits for your next action.') }}</p>
      <label>{{ text('任务口令', 'Task passphrase') }}<input type="password" autocomplete="off" v-model="password" :disabled="busy" /></label>
      <div class="actions">
        <button class="btn-secondary btn-sm" :disabled="busy || !password" @click="openTask">{{ text('恢复任务', 'Resume task') }}</button>
        <button class="btn-secondary btn-sm" :disabled="busy" @click="removeTask">{{ text('删除已存进度', 'Delete saved progress') }}</button>
      </div>
    </div>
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
          <span><b>{{ i === 0 ? text('试用', 'Pilot') : row.paths.length ? '#' + (batchIds.get(row.id)! - 1) : '—' }}</b> · {{ row.name }}</span>
          <span class="fields">{{ row.paths.join(', ') || text('内容相同', 'Unchanged') }}</span>
          <span v-if="row.failed" class="problem">{{ row.failed }}</span>
          <span v-else-if="row.rolledBack" class="badge" :class="'badge-' + stage(row)[2]">{{ text('回退', 'Rollback') }} · {{ stage(row)[locale === 'zh' ? 0 : 1] }}</span>
          <span v-else-if="row.sent" class="badge" :class="'badge-' + stage(row)[2]">{{ stage(row)[locale === 'zh' ? 0 : 1] }}</span>
          <span v-else>{{ row.paths.length ? text('未发布', 'Not sent') : text('跳过', 'Skipped') }}</span>
        </div>
      </div>
      <p v-if="plan.some(row => row.before.agent_settings_initialized === false)" class="text-sm">
        {{ text('部分设备尚未初始化运行设置。写入后将使用服务器设置，未同步的本机旧设置不会再自动导入。', 'Some devices have not initialized runtime settings. Saving uses the server settings and disables automatic import of old local preferences.') }}
      </p>
      <details><summary>{{ text('核对修改内容', 'Review changes') }}</summary><pre>{{ input }}</pre></details>
      <div class="checkpoint" v-if="slot && !saving && !slot.envelope">
        <label>{{ text('任务口令（可选，至少 12 字节）', 'Optional task passphrase (at least 12 bytes)') }}<input type="password" v-model="password" autocomplete="new-password" :disabled="busy" /></label>
        <p class="text-xs">{{ text('保存后每台设备写入完成都会加密同步进度。口令不上传，遗失无法恢复。', 'Save once to encrypt progress after each write. The passphrase stays here and cannot be recovered.') }}</p>
        <button class="btn-secondary btn-sm" :disabled="busy || !password" @click="enableSave">{{ text('加密保存进度', 'Save encrypted progress') }}</button>
      </div>
      <p v-else-if="saving" class="text-sm">{{ text('已启用加密续做，关闭页面前请等当前操作完成。', 'Saving encrypted progress. Wait for the current operation before closing.') }}</p>
      <p v-else class="text-sm">{{ text('仅本页有效。请先处理已有存档或刷新后再尝试保存。', 'This task is temporary. Check for an existing task or refresh before saving.') }}</p>
      <p v-if="!plan[0].paths.length" class="problem">{{ text('试用设备没有变化，请重新选择。', 'Choose a pilot that will receive a change.') }}</p>
      <p v-else-if="complete" role="status">{{ text('全部已确认生效。', 'All changes confirmed.') }}</p>
      <div class="actions">
        <button v-if="next.length && !reverting" class="btn-primary btn-sm" :disabled="busy || !ready" @click="publish">
          {{ plan[0].sent ? text('应用下一批', 'Apply next batch') : text('仅应用到试用设备', 'Apply to pilot only') }}
          · {{ next.length }}
        </button>
        <button class="btn-secondary btn-sm" v-if="lastBatch.length" :disabled="busy || paused" @click="rollback">{{ text('回退上一批', 'Revert last batch') }} · {{ lastBatch.length }}</button>
        <button class="btn-secondary btn-sm" v-if="sent.length" :disabled="busy" @click="checkStatus">{{ text('刷新状态', 'Refresh status') }}</button>
        <button class="btn-secondary btn-sm" :disabled="busy" @click="reset">{{ text('结束本次操作', 'End session') }}</button>
      </div>
      <p v-if="reverting" class="text-sm">{{ text('已进入回退流程。只能继续回退或结束，设备仍需上报结果。', 'Rollback started. You can revert earlier batches or end the session. Check device receipts.') }}</p>
      <p class="text-xs text-muted">{{ text('上一批未全部生效时会暂停。若发布失败，请核对设备详情，必要时通过版本历史恢复。结束操作不会撤回已保存的修改。', 'Further batches pause until all prior changes are confirmed. On failure, inspect device details and restore from history if needed. Ending a session does not undo saved changes.') }}</p>
    </template>
    <p v-if="statusError" role="alert" class="problem">{{ text('无法确认运行状态，已暂停。', 'Paused. Unable to verify running state.') }}</p>
    <p v-if="error" role="alert" class="problem">{{ error }}</p>
    <p v-if="busy" role="status">{{ text('正在核对设备，请稍候…', 'Checking devices…') }}</p>
  </details>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, shallowRef } from 'vue'
import { useI18n } from '../composables/i18n'
import { usePolling } from '../composables/polling'
import client from '../api/client'
import type { Host } from '../types'
import { batchPatch, devicePath, deviceWrite, sameVersion, type DeviceState, type Settings } from '../lib/configChanges'
import { progress, stages, type DeviceReceipt } from '../lib/receipts'

import { checkpoint, clearSlot, item, readSlot, resume, type Item, type Slot } from '../lib/rollout'

const slot = shallowRef<Slot>()
const password = ref(''), saving = ref(false), paused = ref(false)
const props = defineProps<{ hosts: Host[] }>()
const { text, locale } = useI18n()
const eligible = computed(() => props.hosts.filter(h => h.enabled && !h.capabilities.is_self))
const input = ref(''), pilot = ref(''), others = ref<string[]>([]), size = ref(3)
const plan = ref<Item[]>([]), busy = ref(false), error = ref('')
const statusError = ref(false)
const receipts = shallowRef(new Map<string, DeviceReceipt>())
const sent = computed(() => plan.value.filter(item => item.sent))
const batchIds = computed(() => new Map(plan.value.filter(row => row.paths.length)
  .map((row,i) => [row.id, 1 + Math.ceil(i / size.value)])))
const next = computed(() => {
  const waiting = plan.value.filter(row => !row.sent && row.paths.length)
  if (!waiting.length) return []
  const batch = batchIds.value.get(waiting[0].id)
  return waiting.filter(row => batchIds.value.get(row.id) === batch)
})
const reverting = computed(() => plan.value.some(r => r.rolledBack))
const lastBatch = computed(() => {
  const active = sent.value.filter(r => !r.rolledBack)
  return active.filter(r => r.batch === active[active.length-1]?.batch)
})
const state = (item: Item) => progress(receipts.value.get(item.id), (item.rolledBack ?? item.sent)?.etag)
const stage = (item: Item) => stages[state(item)]
const ready = computed(() => !paused.value && !reverting.value && !!plan.value[0]?.paths.length && !plan.value.some(r => r.failed) && sent.value.every(r => state(r) === 'applied'))
const complete = computed(() => ready.value && !next.value.length)
const controller = new AbortController()
const { signal } = controller
onBeforeUnmount(() => { controller.abort(); password.value = '' })
onMounted(async () => {
  try { slot.value = await readSlot(signal) }
  catch { error.value = text('无法读取已存进度，本次仅在当前页面生效。', 'Saved progress unavailable. This session is temporary.') }
})
async function save() {
  if (!saving.value || !slot.value) return
  try { slot.value = await checkpoint(slot.value, password.value, input.value, size.value, plan.value, signal) }
  catch {
    paused.value = true
    error.value = text('保存进度失败，已暂停。已写入的设备请逐台核对，刷新后检查存档版本。', 'Progress save failed. Paused. Check written devices and refresh to inspect saved progress.')
  }
}
async function enableSave() {
  if (busy.value || !slot.value || slot.value.envelope || plan.value.some(r => r.failed)) return
  busy.value = true
  try {
    slot.value = await checkpoint(slot.value, password.value, input.value, size.value, plan.value, signal)
    saving.value = true
    error.value = ''
  } catch {
    error.value = text('保存失败。请检查 HTTPS、口令长度、存储空间或存档冲突。', 'Save failed. Check HTTPS, passphrase length, available space and task revision.')
  } finally { busy.value = false }
}
async function openTask() {
  if (busy.value || !slot.value?.envelope) return
  busy.value = true
  try {
    const saved = await resume(slot.value.envelope, password.value, new Map(eligible.value.map(h => [h.id,h.name])), load, signal)
    input.value = saved.input
    size.value = saved.size
    plan.value = saved.items
    saving.value = true
    error.value = ''
    await checkStatus()
  } catch {
    error.value = text('无法恢复。请核对口令、设备权限和版本。没有写入任何设备。', 'Could not resume. Check the passphrase, access and device versions. No changes made.')
  } finally { busy.value = false }
}
async function removeTask() {
  if (busy.value || !slot.value?.envelope || !confirm(text('删除进度？已经应用的设置保持不变。','Delete progress? Applied changes will remain.'))) return
  busy.value = true
  try { slot.value = await clearSlot(slot.value, signal); password.value = ''; error.value = '' }
  catch { error.value = text('无法删除，请刷新后核对。','Could not delete. Refresh to check the version.') }
  finally { busy.value = false }
}
let sequence = 0
function reset() {
  ++sequence
  plan.value = []
  password.value = input.value = pilot.value = ''
  others.value = []
  saving.value = paused.value = false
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
      list.push(item(id, h.name, before, patch))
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
  const batchNumber = batchIds.value.get(batch[0].id)!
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
    // Claim the saved revision before any device write. A second tab, or a
    // deleted checkpoint, must stop here even if device versions still match.
    await save()
    if (paused.value) return
    for (const row of batch) {
      target = row
      const { data } = await client.put<DeviceState>(devicePath(row.id), deviceWrite(row.before, row.patch), { signal })
      row.sent = { ...deviceWrite(data, data.patch), etag: data.etag }
      row.batch = batchNumber
      await save()
      if (paused.value) return
    }
    await checkStatus()
  } catch (e: any) {
    const conflict = e.message === 'conflict' || e.response?.status === 409
    if (target) target.failed = conflict ? text('版本已变化', 'Revision changed') : text('保存结果待核对', 'Save unconfirmed')
    error.value = text('发布已停止。请核对已保存的设备，结束本次操作后重新预览。', 'Stopped. Check saved changes, then end this session and preview again.')
  } finally { busy.value = false }
}
async function rollback() {
  const batch = lastBatch.value
  if (busy.value || paused.value || !batch.length ||
      !confirm(text('回退以下设备的本次改动？开始回退后将停止后续发布。', 'Revert changes on these devices and stop further rollout?') + '\n' + batch.map(r => r.name).join(', '))) return
  busy.value = true
  error.value = ''
  try {
    const live = new Map<string,DeviceState>()
    for (const row of batch) {
      if (!eligible.value.some(h => h.id === row.id)) throw new Error()
      const current = await load(row.id)
      if (!row.sent || !sameVersion(current, row.sent)) throw new Error()
      live.set(row.id, current)
    }
    await save()
    if (paused.value) return
    for (const row of batch) {
      const { data } = await client.put<DeviceState>(devicePath(row.id), deviceWrite(live.get(row.id)!, row.before.patch), { signal })
      row.rolledBack = { ...deviceWrite(data, data.patch), etag: data.etag }
      await save()
      if (paused.value) return
    }
    await checkStatus()
  } catch {
    paused.value = true
    error.value = text('回退已停止。请核对版本和设备详情，已完成的回退会保留。', 'Rollback stopped. Check versions and device details. Completed reversions remain in place.')
  } finally { busy.value = false }
}
</script>

<style scoped>
.rollout {margin-bottom:1rem; padding:1rem 1.15rem}
.checkpoint {padding:.75rem; margin-top:.75rem; background:var(--paper-bg); border-radius: .5rem}
.checkpoint label {display:grid; max-width:26rem; gap:.4rem}
.checkpoint button {margin-top:.5rem}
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

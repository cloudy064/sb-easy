<template>
  <section class="revisions">
    <button class="btn-secondary btn-sm" :disabled="busy" :aria-expanded="open" @click="toggle">
      {{ open ? text('收起版本历史', 'Hide versions') : text('版本历史', 'Version history') }}
    </button>
    <div v-if="open" class="body">
      <p v-if="error" class="problem" role="alert">{{ error }}</p>
      <p v-if="message" role="status">{{ message }}</p>
      <p v-if="busy">{{ text('处理中…', 'Working…') }}</p>
      <p v-else-if="!records.length && !error" class="text-muted">{{ text('暂无旧版本。下次修改时会保留当前版本。', 'No earlier versions yet. The next change will archive the current version.') }}</p>
      <template v-if="records.length">
        <select v-model="selected" :disabled="busy" :aria-label="text('历史版本', 'Earlier version')" @change="compare">
          <option :value="0" disabled>{{ text('按归档时间选择版本', 'Choose a version by archive time') }}</option>
          <option v-for="item in records" :key="item.id" :value="item.id">
            {{ new Date(item.saved_at).toLocaleString() }} · {{ item.version }} · #{{ item.id }}
          </option>
        </select>
        <template v-if="preview">
          <p class="text-sm">{{ hostId
            ? text('恢复本设备的差异和运行设置，保留现行共享配置。', 'Restore overrides and runtime settings for this device under the current shared default.')
            : text('恢复共享配置会影响所有继承这些字段的设备。', 'Restoring the shared default affects all devices inheriting the changed fields.') }}</p>
          <p class="text-xs text-muted">{{ text('当前 → 恢复后。敏感值隐藏，数组显示条数。', 'Current → restored. Values are masked by default. Arrays show item counts.') }}</p>
          <ul>
            <li v-for="(row,i) in preview.rows" :key="i"><code>{{ row.path }}</code>
              {{ action(row.kind) }} · {{ row.before }} → {{ row.after }}</li>
          </ul>
          <p v-if="!preview.rows.length">{{ text('内容相同，无需恢复。', 'Already identical.') }}</p>
          <p v-if="disabled">{{ text('请先处理未保存的修改。', 'Resolve your pending changes first.') }}</p>
          <button class="btn-primary btn-sm" :disabled="disabled || busy || !preview.rows.length" @click="restore">{{ text('恢复此版本', 'Restore this version') }}</button>
        </template>
      </template>
    </div>
  </section>
</template>

<script setup lang="ts">
import { computed, ref, shallowRef } from 'vue'
import client from '../api/client'
import { useI18n } from '../composables/i18n'
import { changes, devicePath, deviceWrite, profileFields, type Change, type DeviceState } from '../lib/configChanges'
import type { ConfigProfile } from '../types'

interface Entry { id: number; version: number; saved_at: number }
const props = defineProps<{ hostId?: string; disabled?: boolean }>()
const emit = defineEmits<{ restored: [] }>()
const { text } = useI18n()
const open = ref(false), busy = ref(false), error = ref(''), message = ref('')
const selected = ref(0), records = ref<Entry[]>([])
const preview = shallowRef<{ rows: Change[]; body: unknown }>()
const endpoint = computed(() => props.hostId ? devicePath(props.hostId) : '/config/default')
const history = computed(() => props.hostId ? '/hosts/' + encodeURIComponent(props.hostId) + '/config-history' : '/config/default/history')
const action = (kind: Change['kind']) => ({ add: text('新增', 'Add'), remove: text('删除', 'Remove'), edit: text('修改', 'Change') })[kind]
async function run(fn: () => Promise<void>) {
  if (busy.value) return
  busy.value = true
  error.value = message.value = ''
  try { await fn() } catch (e: any) {
    error.value = e.response?.status === 409
      ? text('服务器已变化，恢复已停止。请重新选择版本并核对。', 'The server changed. Restore stopped. Select a version again.')
      : text('操作未能确认，请重新加载版本历史并核对。', 'Unable to confirm the operation. Reload version history to check.')
    selected.value = 0
    preview.value = undefined
  } finally { busy.value = false }
}
function toggle() {
  open.value = !open.value
  selected.value = 0
  preview.value = undefined
  records.value = []
  if (open.value) void run(async () => { records.value = (await client.get<Entry[]>(history.value)).data })
}
function compare() {
  preview.value = undefined
  void run(async () => {
    const [{data: now}, {data: archived}] = await Promise.all([
      client.get(endpoint.value), client.get(history.value, { params: { id: selected.value } }),
    ])
    if (props.hostId) {
      const current: DeviceState = now
      const fields = (d: DeviceState) => ({ patch: d.patch, agent_settings: d.agent_settings })
      preview.value = { rows: changes(fields(current), fields(archived)),
        body: deviceWrite(current, archived.patch, archived.agent_settings) }
    } else {
      const profile = profileFields(archived.profile as ConfigProfile)
      preview.value = { rows: changes(profileFields(now.profile), profile), body: { base_version: now.base_version, profile } }
    }
  })
}
function restore() {
  if (!preview.value || props.disabled || !window.confirm(text('确认将所选历史版本保存为新版本？', 'Save the selected version as a new revision?'))) return
  const body = preview.value.body
  void run(async () => {
    await client.put(endpoint.value, body)
    selected.value = 0
    preview.value = undefined
    records.value = []
    message.value = text('恢复版本已保存。请在设备详情核对实际运行状态。', 'Restored on the server. Verify the running version on the device.')
    emit('restored')
    records.value = (await client.get<Entry[]>(history.value)).data
  })
}
</script>

<style scoped>
.revisions {margin-top:.9rem}
.body {font-size:.84rem; margin-top:.75rem; display:grid; gap:.65rem; justify-items:start; min-width:0}
select {max-width:100%}
ul {margin:0; padding-left:1.2rem; max-height:14rem; overflow:auto; width:100%; overflow-wrap:anywhere}
li {padding:.2rem 0}
.problem {color:var(--danger, #bc354b)}
</style>

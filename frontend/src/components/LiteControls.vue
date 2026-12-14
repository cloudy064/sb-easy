<template>
  <fieldset class="lite-controls" :disabled="disabled || !settings" data-testid="lite-controls">
    <legend>{{ zh ? 'Lite 网关设置' : 'Lite gateway settings' }}</legend>
    <p v-if="!settings" role="alert">{{ zh ? '请先修正下方的设备运行设置。' : 'Fix the runtime settings below before editing.' }}</p>
    <template v-else>
      <div class="controls">
        <label>
          <span>{{ zh ? '分流模式' : 'Routing' }}</span>
          <select :value="lite.mode || 'rules'" data-testid="lite-mode" @change="setMode">
            <option value="rules">{{ zh ? '按规则分流' : 'Follow rules' }}</option>
            <option value="proxy" :disabled="!canProxy">{{ zh ? '统一出口' : 'Single outbound' }}</option>
            <option value="direct" :disabled="!hasDirect">{{ zh ? '全部直连' : 'Direct only' }}</option>
          </select>
        </label>
        <label v-for="group in selectors" :key="group.tag">
          <span>{{ group.tag }}</span>
          <select :value="choice(group.tag)" data-testid="lite-selector" :disabled="lite.mode === 'direct'"
            @change="setChoice(group.tag, $event)">
            <option value="">{{ zh ? '跟随默认' : 'Inherit' }} · {{ group.default || group.outbounds[0] }}</option>
            <option v-if="choice(group.tag) && !group.outbounds.includes(choice(group.tag))"
              :value="choice(group.tag)" disabled>{{ zh ? '节点已移除' : 'Removed' }} · {{ choice(group.tag) }}</option>
            <option v-for="tag in group.outbounds" :key="tag" :value="tag">
              {{ tag === 'auto' ? (zh ? '自动选择可用节点' : 'Automatic') : tag }}
            </option>
          </select>
        </label>
      </div>
      <p v-if="lite.mode === 'direct'" class="warning">
        {{ zh ? '设备将直接联网。已选节点会保留，切回分流模式后生效。' : 'Traffic goes directly to the internet. Your selection is kept for when you switch back.' }}
      </p>
      <p v-else-if="lite.mode === 'proxy'">
        {{ zh ? '忽略普通分流规则，统一使用默认出口。请选择需要的节点。' : 'Use the default outbound for all traffic. Choose the intended node.' }}
      </p>
      <p v-else-if="!selectors.length">
        {{ zh ? '当前配置没有可切换的节点组。可在设备管理中分配节点。' : 'No selector in the current configuration. Assign nodes from device management.' }}
      </p>
      <p v-if="orphaned.length" class="warning">
        {{ zh ? '已移除的分组' : 'Removed groups' }} · {{ orphaned.join(', ') }}
        <button class="btn-secondary btn-sm" type="button" @click="clearMissing">{{ zh ? '清除旧选择' : 'Clear stale choices' }}</button>
      </p>
      <details>
        <summary>{{ zh ? '签名升级' : 'Signed updates' }}</summary>
        <p>{{ zh ? '设备只接受本地已信任的签名。先在设备配置更新源和公钥，再填写对应的发布序号。留空表示不请求升级。' : 'Provision the update source and signing key on the device first. Enter its release number or leave empty to request no update.' }}</p>
        <label class="release">
          <span>{{ zh ? '目标发布序号' : 'Requested release' }}</span>
          <input ref="releaseInput" :value="lite.release ?? ''" type="number" step="1" min="1" max="2147483647"
            data-testid="lite-release" @input="setRelease" />
        </label>
      </details>
      <p>{{ zh ? '保存后，网关会在下次同步时尝试应用。下方的设备差异和运行设置会一起保存。' : 'The gateway will apply changes on its next sync. Saving includes the patch and runtime settings below.' }}</p>
      <button class="btn-primary btn-sm" type="button" data-testid="lite-save" :disabled="!dirty" @click="$emit('save')">
        {{ zh ? '保存网关设置' : 'Save gateway settings' }}
      </button>
    </template>
  </fieldset>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'
import { useI18n } from '../composables/i18n'

const props = defineProps<{ config: Record<string, unknown>; modelValue: string; disabled: boolean; dirty: boolean }>()
const emit = defineEmits<{ (e: 'update:modelValue', value: string): void; (e: 'save'): void }>()
const { locale } = useI18n()
const zh = computed(() => locale.value === 'zh')
type Dict = Record<string, unknown>
type Selector = { tag: string; outbounds: string[]; default?: string }
const object = (value: unknown): value is Dict => value !== null && typeof value === 'object' && !Array.isArray(value)
const settings = computed(() => {
  try {
    const data: unknown = JSON.parse(props.modelValue)
    if (!object(data) || (data.lite !== undefined && !object(data.lite)) ||
        (data.selector_selections !== undefined && !object(data.selector_selections))) return null
    return data
  } catch { return null }
})
const lite = computed(() => (settings.value?.lite || {}) as Dict)
const choices = computed(() => (settings.value?.selector_selections || {}) as Record<string, string>)
const choice = (tag: string) => Object.prototype.hasOwnProperty.call(choices.value, tag) ? choices.value[tag] : ''
const releaseInput = ref<HTMLInputElement | null>(null)
defineExpose({ valid: () => releaseInput.value?.reportValidity() ?? true })
const nodes = computed(() => (Array.isArray(props.config.outbounds) ? props.config.outbounds : []).filter(object))
const selectors = computed(() => nodes.value.filter(n => n.type === 'selector' && typeof n.tag === 'string'
  && Array.isArray(n.outbounds) && n.outbounds.every((t: unknown) => typeof t === 'string')) as Selector[])
const orphaned = computed(() => Object.keys(choices.value).filter(tag => !selectors.value.some(s => s.tag === tag)))
const hasDirect = computed(() => nodes.value.some(n => n.type === 'direct' && n.tag === 'direct'))
const canProxy = computed(() => {
  const tag = object(props.config.route) && props.config.route.final
  return nodes.value.some(n => (tag && tag !== 'direct' ? n.tag === tag : n.tag === 'Proxy' || n.tag === 'auto') && n.type !== 'direct')
})
function edit(key: string, value: Dict) {
  if (!settings.value) return
  const next = { ...settings.value }
  if (Object.keys(value).length) next[key] = value
  else delete next[key]
  emit('update:modelValue', JSON.stringify(next, null, 2))
}
function setMode(event: Event) {
  const mode = (event.target as HTMLSelectElement).value
  const next = { ...lite.value }
  if (mode === 'rules') delete next.mode
  else next.mode = mode
  edit('lite', next)
}
function setChoice(tag: string, event: Event) {
  const selected = (event.target as HTMLSelectElement).value
  const next = { ...choices.value, [tag]: selected }
  if (!selected) delete next[tag]
  edit('selector_selections', next)
}
function clearMissing() {
  const next = { ...choices.value }
  for (const tag of orphaned.value) delete next[tag]
  edit('selector_selections', next)
}
function setRelease(event: Event) {
  const input = event.target as HTMLInputElement
  if (!input.checkValidity()) { input.reportValidity(); return }
  const next = { ...lite.value }
  if (input.value) next.release = Number(input.value)
  else delete next.release
  edit('lite', next)
}
</script>

<style scoped>
.lite-controls { min-width:0; margin:1rem 0; padding:1rem; border:1px solid var(--paper-border); border-radius:12px; }
legend { padding:0 .45rem; font-weight:600; }
.controls { display:grid; grid-template-columns:repeat(auto-fit,minmax(min(100%,12rem),1fr)); gap:.8rem; }
label { min-width:0; display:grid; gap:.4rem; font-size:.85rem; }
select,input { max-width:100%; min-width:0; width:100%; }
p { color:var(--ink-muted); margin:.7rem 0; font-size:.82rem; line-height:1.6; }
.warning { color:var(--warning, #b56c12); }
details { margin-top:.8rem; font-size:.85rem; }
summary { cursor:pointer; }
.release { max-width:18rem; }
</style>

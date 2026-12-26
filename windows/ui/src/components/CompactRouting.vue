<script setup lang="ts">
import { computed, ref } from 'vue'
import NshDirectory from './NshDirectory.vue'
import { choiceKey, nodeChoices, type Choice, type RoutingNode } from '../lib/nodeChoices'
import type { RoutingGroup } from '../lib/protocol'

const props = defineProps<{ groups: RoutingGroup[]; nodes: RoutingNode[]; defaultExit?: string; disabled: boolean }>()
const emit = defineEmits<{
  select: [group: string, mode: Choice['mode'], node?: string]
  fallback: []
}>()
const selectedGroup = ref('')
const group = computed(() => props.groups.find(item => item.id === selectedGroup.value) ?? props.groups[0])
const choices = computed(() => nodeChoices({
  nodes: props.nodes, editable: group.value.editable, allowServer: !group.value.local,
  allowDefault: group.value.id !== 'default', defaultExit: props.defaultExit, server: group.value.server_outbound,
}))
const current = computed(() => choiceKey(group.value.mode, group.value.outbound))
// Bind each ID to the service. Late clicks from another group cannot switch this one.
function scoped(key: string) { return JSON.stringify([group.value.id, key]) }
const snapshot = computed(() => ({
  title: group.value.label,
  action: '切换',
  selected: scoped(current.value),
  rows: choices.value.map(choice => ({
    id: scoped(choice.key),
    name: choice.label || choice.tag,
    detail: choice.type,
    group: choice.source || (choice.mode === 'node' ? '其他节点' : '跟随设置'),
    disabled: props.disabled || choice.key === current.value,
  })),
}))
function choose(id: string) {
  if (props.disabled) return
  const option = choices.value.find(item => scoped(item.key) === id)
  if (!option || option.key === current.value) return
  emit('select', group.value.id, option.mode, option.mode === 'node' ? option.tag : undefined)
}
</script>

<template>
  <div class="panel">
    <label>选择服务
      <select :value="group.id" @change="selectedGroup = ($event.target as HTMLSelectElement).value">
        <option v-for="item in groups" :key="item.id" :value="item.id">{{ item.label }}</option>
      </select>
    </label>
    <p class="input-hint">当前出口 {{ group.outbound || '未指定' }} · {{ group.editable ? '选择后自动保存' : group.reason }}</p>
    <NshDirectory :snapshot="snapshot" @choose="choose" @fallback="emit('fallback')" />
  </div>
</template>

<style scoped>
label { display: flex; align-items: center; gap: 12px; }
select { min-width: 0; max-width: 70%; color: var(--ink); background: var(--surface); padding: 8px; border: 1px solid var(--border); border-radius: 8px; }
</style>

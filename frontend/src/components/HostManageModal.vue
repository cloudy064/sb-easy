<template>
  <div class="modal-overlay" @click.self="$emit('close')">
    <div class="modal modal-wide">
      <h3>{{ t('hosts.edit') }} — {{ host.name }}</h3>

      <div class="hm-body">
        <!-- Settings -->
        <div class="section-block">
          <h4>{{ t('hosts.name') }}</h4>
          <div class="form-group"><input v-model="f.name" required placeholder="e.g. edge-hk-01" /></div>
          <p class="text-xs text-muted">{{ locale === 'zh' ? '使用共享 Default 基础配置；设备专属修改在设备详情的配置 patch 中保存。旧 Profile 会在首次同步时迁移为设备差异。' : 'Uses the shared Default. Save device changes as a patch in device details. Existing profiles migrate on first sync.' }}</p>
          <div class="cap-checks">
            <label class="chk"><input type="checkbox" v-model="f.runs_singbox" :disabled="host.capabilities.is_self" /> {{ t('hosts.cap.singbox') }}</label>
          </div>
          <button v-if="host.capabilities.is_wg_member && host.wg_address && !host.capabilities.is_self"
            class="btn-secondary btn-sm" @click="store.downloadWgConfig(host)">
            {{ locale === 'zh' ? '下载 WireGuard 配置' : 'Download WireGuard config' }}
          </button>
          <div class="form-group"><label>{{ t('hosts.clash') }}</label><input v-model="f.clash_api" placeholder="http://100.64.0.10:9090" /></div>
        </div>

        <p v-if="host.capabilities.is_self" class="text-sm text-muted">{{ t('tailscale.center') }}</p>
        <TailscaleSettings v-else v-model="tailscale" />

        <div v-if="selectedNodes" class="section-block">
          <h4>{{ t('hosts.proxies') }}</h4>
          <p class="text-xs text-muted" style="margin-top:-0.3rem">{{ t('hosts.proxies.hint') }}</p>
          <div class="proxy-pick">
            <label v-for="n in nodesStore.nodes" :key="n.id" class="proxy-pick-item">
              <input type="checkbox" :value="n.id" v-model="selectedNodes" />
              <span class="truncate">{{ n.tag }}</span>
              <span class="text-xs text-muted">{{ n.node_type }}</span>
            </label>
            <p v-if="nodesStore.nodes.length === 0" class="text-sm text-muted">No proxies yet.</p>
          </div>
          <div class="flex-between">
            <span class="text-xs text-muted">{{ selectedNodes.length === 0 ? t('hosts.proxies.all') : selectedNodes.length + ' selected' }}</span>
            <button class="btn-ghost btn-xs" @click="saveOutbounds">{{ t('action.save') }} {{ t('hosts.proxies') }}</button>
          </div>
        </div>

        <div v-if="!host.capabilities.is_self" class="section-block">
          <h4>{{ t('hosts.install') }}</h4>
          <p class="text-xs text-muted" style="margin-top:-0.3rem">{{ t('hosts.install.hint') }}</p>
          <div class="cmd-box" v-if="installCommand"><code>{{ installCommand }}</code></div>
          <div class="flex-center gap-2" style="justify-content:flex-end;margin-top:.5rem">
            <button class="btn-ghost btn-xs" @click="revealInstall">{{ installCommand ? 'Refresh' : t('hosts.install') }}</button>
            <button v-if="installCommand" class="btn-ghost btn-xs" @click="copyInstall">{{ copied ? t('action.copied') : t('action.copy') }}</button>
          </div>
        </div>
      </div>

      <p v-if="saveError" class="save-error" role="alert">{{ saveError }}</p>
      <div class="modal-actions hm-actions">
        <div class="flex-center gap-2">
          <button v-if="!host.capabilities.is_self" class="btn-danger btn-sm" @click="doDelete">{{ t('action.delete') }}</button>
        </div>
        <div class="flex-center gap-2">
          <button class="btn-secondary" @click="$emit('close')">{{ t('action.close') }}</button>
          <button class="btn-primary" :disabled="saving" @click="save">{{ t('action.save') }}</button>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { isAxiosError } from 'axios'
import TailscaleSettings from './TailscaleSettings.vue'
import { tailscaleForm, tailscaleUpdate } from '../lib/tailscale'
import { useI18n } from '../composables/i18n'
import { useHostsStore } from '../stores/hosts'
import { useProxyNodesStore } from '../stores/proxyNodes'
import type { Host } from '../types'

const props = defineProps<{ host: Host }>()
const emit = defineEmits<{ (e: 'close'): void; (e: 'saved'): void }>()

const { t, locale } = useI18n()
const store = useHostsStore()
const nodesStore = useProxyNodesStore()

const selectedNodes = ref<string[] | null>(null)
const installCommand = ref('')
const copied = ref(false)
const saving = ref(false)
const saveError = ref('')
const tailscale = ref(tailscaleForm(props.host.tailscale))

const f = ref({
  name: props.host.name,
  runs_singbox: props.host.capabilities.runs_singbox ?? true,
  clash_api: props.host.clash_api ?? '',
})

onMounted(async () => {
  try {
    const [ids] = await Promise.all([store.getOutbounds(props.host.id), nodesStore.fetchNodes()])
    selectedNodes.value = ids
  } catch {
    saveError.value = locale.value === 'zh' ? '无法加载代理分配。' : 'Could not load proxy assignments.'
  }
})

async function save() {
  if (saving.value) return
  saveError.value = ''
  if (!f.value.name.trim()) {
    saveError.value = t('hosts.name.required')
    return
  }
  if (!props.host.capabilities.is_self && tailscale.value.enabled && !f.value.runs_singbox) {
    saveError.value = t('tailscale.requires_singbox')
    return
  }
  saving.value = true
  try {
    await store.updateHost(props.host.id, {
      name: f.value.name.trim(),
      capabilities: { ...props.host.capabilities, runs_singbox: f.value.runs_singbox },
      clash_api: f.value.clash_api,
      ...(props.host.capabilities.is_self ? {} : { tailscale: tailscaleUpdate(tailscale.value) }),
    })
    tailscale.value.auth_key = ''
    emit('saved')
  } catch (error) {
    saveError.value = isAxiosError(error) && typeof error.response?.data?.error === 'string'
      ? error.response.data.error
      : error instanceof Error ? error.message : t('hosts.save.failed')
  } finally {
    saving.value = false
  }
}

async function saveOutbounds() {
  if (!selectedNodes.value) return
  await store.setOutbounds(props.host.id, selectedNodes.value)
}

async function revealInstall() {
  const enrollment = await store.createEnrollment(props.host.id)
  installCommand.value = buildCommand(enrollment.server, enrollment.code)
  copied.value = false
}
function buildCommand(server: string, code: string) {
  const base = server.startsWith('http') ? server : `http://${server}:51821`
  return `SB_EASY_SERVER=${base} AGENT_ENROLLMENT_CODE=${code} sb-easy-agent`
}
function copyInstall() {
  navigator.clipboard?.writeText(installCommand.value)
  copied.value = true
  setTimeout(() => (copied.value = false), 1500)
}

async function doDelete() {
  await store.deleteHost(props.host.id)
  emit('saved')
}
</script>

<style scoped>
.modal-wide { max-width: 640px; width: 94vw; }
.hm-body { max-height: 60vh; overflow-y: auto; padding-right: 0.25rem; }
.section-block { border: 1px solid var(--paper-border); border-radius: var(--radius-sm); padding: 0.9rem; margin-bottom: 1rem; }
.section-block h4 { font-size: 0.8rem; font-weight: 650; color: var(--ink-primary); margin: 0 0 0.6rem; }
.cap-checks { display: flex; gap: 1.25rem; margin-bottom: 0.85rem; }
.chk { display: flex; align-items: center; gap: 0.5rem; font-size: 0.82rem; color: var(--ink-secondary); }
.chk input { width: auto; }
.cmd-box { background: var(--paper-bg); border: 1px solid var(--paper-border); border-radius: var(--radius-sm); padding: 0.75rem; margin-top: 0.5rem; font-family: var(--font-mono); font-size: 0.72rem; word-break: break-all; color: var(--ink-primary); }
.proxy-pick { max-height: 240px; overflow-y: auto; display: flex; flex-direction: column; gap: 2px; margin: 0.5rem 0; }
.proxy-pick-item { display: flex; align-items: center; gap: 0.6rem; padding: 0.4rem 0.5rem; border-radius: var(--radius-sm); font-size: 0.84rem; }
.proxy-pick-item:hover { background: var(--paper-bg); }
.proxy-pick-item input { width: auto; }
.hm-actions { display: flex; justify-content: space-between; align-items: center; }
.save-error { color: var(--bad); background: var(--bad-bg); padding: .65rem; border-radius: var(--radius-sm); font-size: .82rem; }
</style>

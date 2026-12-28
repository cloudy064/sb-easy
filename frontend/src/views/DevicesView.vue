<template>
  <div>
    <div class="page-header flex-between">
      <div>
        <h2>{{ t('page.devices.title') }}</h2>
        <p class="text-sm text-muted" style="margin-top:0.25rem">{{ t('page.devices.desc') }}</p>
      </div>
      <div v-if="auth.isAdmin" class="flex-center gap-3">
        <button class="btn-primary" @click="openEnrollment"><Icon name="plus" :size="18"/>{{ t('devices.add.device') }}</button>
      </div>
    </div>

    <details v-if="auth.isAdmin && hostsStore.hosts.length" class="rollout card" @toggle="rolloutRequested = true">
      <summary>{{ text('分批应用设备设置', 'Stage device changes') }}</summary>
      <!-- Keep the editor mounted after first opening, including unsaved progress. -->
      <DeviceRollout v-if="rolloutRequested" :hosts="hostsStore.hosts" />
    </details>

    <NshList :snapshot="deviceSnapshot" @choose="openDevice">
      <!-- Platform and runtime are device metadata, not separate device types. -->
      <div class="filters mb-5">
        <div class="filter-row">
          <label class="search">
            <Icon name="search" :size="17" />
            <input type="search" v-model.trim="search" :placeholder="locale === 'zh' ? '搜索设备名称或平台' : 'Find a device or platform'" />
          </label>
          <div class="seg">
            <button class="seg-btn" :class="{ active: statusFilter === 'all' }" @click="statusFilter = 'all'">{{ t('devices.filter.all') }}<span class="seg-count">{{ statusCounts.all }}</span></button>
            <button class="seg-btn" :class="{ active: statusFilter === 'online' }" @click="statusFilter = 'online'">{{ t('devices.filter.online') }}<span class="seg-count">{{ statusCounts.online }}</span></button>
            <button class="seg-btn" :class="{ active: statusFilter === 'offline' }" @click="statusFilter = 'offline'">{{ t('devices.filter.offline') }}<span class="seg-count">{{ statusCounts.offline }}</span></button>
          </div>
        </div>
      </div>

      <div v-if="loading" class="loading-center"><div class="spinner"></div></div>

      <div v-else-if="devices.length === 0" class="empty-state">
        <span class="empty-icon">+</span>
        <p>{{ allDevices.length ? (locale === 'zh' ? '没有符合筛选条件的设备' : 'No matching devices') : t('devices.empty') }}</p>
      </div>

      <div v-else class="device-grid">
        <article v-for="d in visibleDevices" :key="d.id" class="card device-card">
          <div class="device-top">
            <span class="device-symbol" :class="{ connected:online(d) }">
              <Icon :name="d.capabilities.is_self ? 'server' : /ios|android/i.test(d.capabilities.platform || '') ? 'phone' : 'monitor'" :size="21"/>
            </span>
            <div class="device-info">
              <h3 class="device-name">
                <router-link :to="'/devices/' + encodeURIComponent(d.id)" class="device-name-link truncate">
                  {{ locale === 'zh' && d.capabilities.is_self && d.name === 'This server' ? '本机服务器' : d.name }}
                </router-link>
                <span v-if="d.config_drift" class="badge badge-red" :title="t('hosts.drift.hint')">{{ t('hosts.drift') }}</span>
              </h3>
              <p class="subtitle truncate">
                <span :class="{ connected:online(d) }">● {{ hostStatus(d) }}</span>
                <span v-if="d.capabilities.platform === 'lite'"> · Lite · {{ d.capabilities.model || d.capabilities.architecture }}</span>
                <span v-else-if="d.capabilities.platform"> · {{ d.capabilities.platform }}</span>
                <span v-if="d.tailscale?.enabled"> · {{ d.tailscale.hostname || 'Tailscale' }}</span>
              </p>
            </div>
            <label v-if="auth.isAdmin" class="toggle">
              <input type="checkbox" :aria-label="d.name" :checked="d.enabled" @change="toggle(d)" />
              <span class="slider"></span>
            </label>
          </div>
          <dl class="device-stats">
            <dt>{{ t('devices.host.proxies') }}</dt>
            <dd>{{ d.assigned_outbounds ? d.assigned_outbounds + ' ' + t('devices.host.proxies.n') : t('devices.host.proxies.all') }}</dd>
            <dt>sing-box</dt><dd class="truncate">{{ singboxState(d) || '—' }}</dd>
            <template v-if="d.capabilities.platform === 'lite'">
              <dt>sb-easy Lite</dt><dd class="truncate">{{ liteVersion(d) }} · {{ d.capabilities.architecture }}</dd>
            </template>
            <template v-else><dt>Clash API</dt><dd class="truncate" :title="d.clash_api || ''">{{ d.clash_api || '—' }}</dd></template>
          </dl>
          <DeviceReceipts v-if="commandIds.has(d.id)" :host-id="d.id" :focus-id="commandIds.get(d.id)" compact
            :host-name="d.name" :can-operate="auth.isAdmin || d.access?.operate" @queued="commandIds.set(d.id, $event)" />
          <!-- Actions -->
          <div class="device-actions">
            <router-link :to="'/devices/' + encodeURIComponent(d.id)">{{ locale === 'zh' ? '详情' : 'Details' }} <Icon name="next" :size="14" /></router-link>
            <button v-if="!d.capabilities.is_self && (auth.isAdmin || d.access?.operate)" class="btn-ghost btn-sm" :disabled="sending.has(d.id)" @click="cmd(d, 'reload')">{{ t('hosts.reload') }}</button>
            <button v-if="!d.capabilities.is_self && (auth.isAdmin || d.access?.operate)" class="btn-ghost btn-sm" :disabled="sending.has(d.id)" @click="cmd(d, 'restart')">{{ t('hosts.restart') }}</button>
            <button v-if="auth.isAdmin && !d.capabilities.is_self" class="btn-ghost btn-sm" @click="openQrCenter(d)">{{ t('devices.qr.open') }}</button>
            <button v-if="auth.isAdmin" class="btn-ghost btn-sm" @click="manageHost = d">{{ t('hosts.edit') }}</button>
            <button v-if="auth.isAdmin && !d.capabilities.is_self" class="btn-danger btn-sm" @click="deleteTarget = d">{{ t('action.delete') }}</button>
          </div>
        </article>
      </div>

      <button v-if="!loading && visibleDevices.length < devices.length"
        ref="moreButton" type="button" class="btn-secondary more-devices" @click="showMore">
        {{ text('显示更多设备', 'Show more devices') }} · {{ visibleDevices.length }} / {{ devices.length }}
      </button>
    </NshList>

    <!-- One enrollment flow for every managed device. The device reports its
         platform only after it has redeemed the shared one-time code. -->
    <div v-if="enrollment" class="modal-overlay" @click.self="enrollment = null">
      <div class="modal enrollment-modal">
        <template v-if="!enrollment.authorization">
          <h3>{{ t('device.enroll.title') }}</h3>
          <p class="text-sm text-muted enrollment-lead">{{ t('device.enroll.hint') }}</p>
          <form @submit.prevent="createDeviceEnrollment">
            <div class="form-group">
              <label>{{ t('device.enroll.name') }}</label>
              <input v-model.trim="enrollment.name" required :placeholder="t('device.enroll.name.placeholder')" />
            </div>
            <p class="text-sm text-muted">{{ locale === 'zh' ? '新设备继承共享 Default。注册后可在设备详情中添加个性化 patch。' : 'New devices inherit the shared Default. Add a device patch after enrollment.' }}</p>
            <TailscaleSettings v-model="enrollment.tailscale" />
            <p v-if="enrollment.error" class="text-sm enrollment-error" role="alert">{{ enrollment.error }}</p>
            <div class="modal-actions">
              <button type="button" class="btn-secondary" @click="enrollment = null">{{ t('action.cancel') }}</button>
              <button type="submit" class="btn-primary" :disabled="enrollment.creating">
                {{ enrollment.creating ? t('device.enroll.creating') : t('device.enroll.create') }}
              </button>
            </div>
          </form>
        </template>
        <template v-else>
          <h3>{{ t('device.enroll.ready') }}</h3>
          <p class="text-sm text-muted enrollment-lead">{{ t('device.enroll.scan') }}</p>
          <div class="qr-kind-label sb-easy-kind">{{ t('devices.qr.sbeasy.badge') }}</div>
          <div class="enrollment-layout">
            <img :src="deviceQrSrc" :alt="t('device.enroll.qr.alt')" class="enrollment-qr" />
            <div class="enrollment-info">
              <div class="enrollment-meta">
                <span>{{ t('device.enroll.server') }}</span>
                <strong>{{ enrollment.authorization.server }}</strong>
              </div>
              <div class="enrollment-meta">
                <span>{{ t('device.enroll.expires') }}</span>
                <strong>{{ enrollmentExpiry(enrollment.authorization.expires_at) }}</strong>
              </div>
              <label class="text-sm">{{ t('device.enroll.native') }}</label>
              <div class="cmd-box"><code>{{ enrollmentCommand }}</code></div>
              <label class="text-sm">{{ t('device.enroll.manual') }}</label>
              <textarea readonly rows="3" :value="enrollment.authorization.enrollment_uri"></textarea>
              <button class="btn-secondary btn-sm" @click="copyEnrollment(enrollment.authorization.enrollment_uri)">{{ t('action.copy') }}</button>
              <section class="lite-enrollment">
                <strong>{{ locale === 'zh' ? 'Lite 无屏网关' : 'Headless Lite gateway' }}</strong>
                <p>{{ locale === 'zh' ? '安装并重启后，将注册文件保存到电脑上的 Lite 工具目录，在此目录运行下方命令。请替换设备序列号。' : 'After installation and reboot, save the file next to device.py on your computer. Replace SERIAL and run the command there.' }}</p>
                <button class="btn-secondary btn-sm" data-testid="lite-bootstrap" @click="downloadLite(enrollment.authorization)">
                  {{ locale === 'zh' ? '下载 Lite 注册文件' : 'Download Lite enrollment' }}
                </button>
                <code>python3 device.py -s SERIAL configure --bootstrap bootstrap.json</code>
              </section>
            </div>
          </div>
          <div class="modal-actions">
            <button class="btn-secondary" @click="enrollment = null">{{ t('action.close') }}</button>
            <button class="btn-primary" @click="openEnrollment"><Icon name="plus" :size="18"/>{{ t('device.enroll.another') }}</button>
          </div>
        </template>
      </div>
    </div>

    <!-- One QR center, with protocol-specific payloads kept explicit. -->
    <div v-if="qr" class="modal-overlay" @click.self="qr = null">
      <div class="modal qr-center-modal">
        <div class="qr-center-head">
          <div>
            <h3>{{ t('devices.qr.title') }} &mdash; {{ qr.name }}</h3>
            <p class="text-sm text-muted">{{ t('devices.qr.subtitle') }}</p>
          </div>
          <button class="btn-ghost btn-sm" @click="qr = null">{{ t('action.close') }}</button>
        </div>

        <div class="qr-tabs" role="tablist" :aria-label="t('devices.qr.title')">
          <button class="qr-tab" :class="{ active: qr.mode === 'sbeasy' }" role="tab" :aria-selected="qr.mode === 'sbeasy'" @click="selectQrMode('sbeasy')">
            {{ t('devices.qr.tab.sbeasy') }}
          </button>
          <button class="qr-tab" :class="{ active: qr.mode === 'singbox' }" role="tab" :aria-selected="qr.mode === 'singbox'" @click="selectQrMode('singbox')">
            {{ t('devices.qr.tab.singbox') }}
          </button>
        </div>

        <section class="qr-panel">
          <template v-if="qr.mode === 'sbeasy'">
            <div class="qr-kind-label sb-easy-kind">{{ t('devices.qr.sbeasy.badge') }}</div>
            <h4>{{ t('devices.qr.sbeasy.title') }}</h4>
            <p class="text-sm text-muted qr-explanation">{{ t('devices.qr.sbeasy.desc') }}</p>
          </template>
          <template v-else>
            <div class="qr-kind-label singbox-kind">SING-BOX</div>
            <h4>{{ t('devices.qr.singbox.title') }}</h4>
            <p class="text-sm text-muted qr-explanation">{{ t('devices.qr.singbox.desc') }}</p>
            <div class="qr-flow">
              <span>{{ t('devices.qr.flow.scan') }}</span><b>→</b>
              <span>{{ t('devices.qr.flow.authorize') }}</span><b>→</b>
              <span>{{ t('devices.qr.flow.sync') }}</span>
            </div>
          </template>

          <div :class="qr.mode === 'singbox' ? 'singbox-enrollment-card' : 'qr-registration'">
            <template v-if="qr.mode === 'singbox'">
              <div class="qr-kind-label sb-easy-kind">{{ t('devices.qr.sbeasy.badge') }}</div>
              <h5>{{ t('devices.qr.singbox.enroll.title') }}</h5>
            </template>
            <div v-if="qr.enrollment" class="qr-result-layout">
              <img :src="qrSrc" :alt="t('device.enroll.qr.alt')" class="enrollment-qr" />
              <div class="qr-result-copy">
                <div class="enrollment-meta">
                  <span>{{ t('device.enroll.expires') }}</span>
                  <strong>{{ enrollmentExpiry(qr.enrollment.expires_at) }}</strong>
                </div>
                <label class="text-sm">{{ t('device.enroll.manual') }}</label>
                <textarea readonly rows="4" :value="qr.enrollment.enrollment_uri"></textarea>
                <button class="btn-secondary btn-sm" @click="copyEnrollment(qr.enrollment.enrollment_uri)">{{ t('action.copy') }}</button>
              <button class="btn-secondary btn-sm" data-testid="lite-bootstrap" @click="downloadLite(qr.enrollment)">
                {{ locale === 'zh' ? '下载 Lite 注册文件' : 'Download Lite enrollment' }}
              </button>
              </div>
            </div>
            <div v-else class="qr-empty-action">
              <p>{{ t(qr.mode === 'singbox' ? 'devices.qr.singbox.enroll.hint' : 'devices.qr.sbeasy.generate.hint') }}</p>
              <button class="btn-primary" :disabled="qr.creating" @click="createQrEnrollment">
                {{ qr.creating ? t('device.enroll.creating') : t('devices.qr.sbeasy.generate') }}
              </button>
            </div>
          </div>
          <p v-if="qr.mode === 'singbox'" class="text-sm qr-protocol-warning">{{ t('devices.qr.singbox.compat') }}</p>
        </section>

        <p v-if="qr.error" class="text-sm qr-error">{{ qr.error }}</p>
      </div>
    </div>

    <!-- Delete confirm -->
    <div v-if="deleteTarget" class="modal-overlay" @click.self="deleteTarget = null">
      <div class="modal">
        <h3>{{ t('action.delete') }} &ldquo;{{ deleteTarget.name }}&rdquo;?</h3>
        <p class="text-sm text-muted">
          {{ t('hosts.delete.hint') }}
        </p>
        <div class="modal-actions">
          <button class="btn-secondary" @click="deleteTarget = null">{{ t('action.cancel') }}</button>
          <button class="btn-danger" @click="doDelete">{{ t('action.delete') }}</button>
        </div>
      </div>
    </div>

    <HostManageModal v-if="manageHost" :host="manageHost" @close="manageHost = null" @saved="onManageSaved" />

    <div v-if="toast" class="toast"><div class="toast-item" :class="toastClass">{{ toast }}</div></div>
  </div>
</template>

<script setup lang="ts">
import { useWorkspace, displayName } from '../composables/workspace'
import { ref, computed, defineAsyncComponent } from 'vue'
import { useVisibleRows } from '../composables/visibleRows'
import NshList from '../components/NshList.vue'
import Icon from '../components/Icon.vue'
import { useRouter } from 'vue-router'
import { useI18n } from '../composables/i18n'
import { usePolling } from '../composables/polling'
import { useAuthStore } from '../stores/auth'
import { useHostsStore } from '../stores/hosts'
import { tailscaleForm, tailscaleUpdate } from '../lib/tailscale'
import { isAxiosError } from 'axios'
import { hostOnline as online } from '../lib/hostStatus'
import type { AgentEnrollment, Host } from '../types'

const DeviceRollout = defineAsyncComponent(() => import('../components/DeviceRollout.vue'))
const DeviceReceipts = defineAsyncComponent(() => import('../components/DeviceReceipts.vue'))
const HostManageModal = defineAsyncComponent(() => import('../components/HostManageModal.vue'))
const TailscaleSettings = defineAsyncComponent(() => import('../components/TailscaleSettings.vue'))
const rolloutRequested = ref(false)
const { t, locale, text } = useI18n()
const hostsStore = useHostsStore()
const auth = useAuthStore()

const manageHost = ref<Host | null>(null)
async function onManageSaved() {
  manageHost.value = null
  await hostsStore.fetchHosts()
}

function liteVersion(host: Host): string {
  try { return JSON.parse(host.singbox_state || '{}').app_version || host.capabilities.app_version || '—' }
  catch { return host.capabilities.app_version || '—' }
}

function downloadLite(data: AgentEnrollment) {
  const { server, code } = data
  if (!code || /[?#@\\\s]/.test(server) || !(/^https:\/\/[^/]+/.test(server) || /^http:\/\/(127\.0\.0\.1|\[::1\]):[0-9]+(\/|$)/.test(server))) {
    notify(locale.value === 'zh' ? '请先为管理中心配置 HTTPS 地址。' : 'Configure an HTTPS public server URL first.', false)
    return
  }
  const blob = new Blob([JSON.stringify({ server, code })], { type: 'application/json' })
  const link = document.createElement('a')
  link.href = URL.createObjectURL(blob)
  link.download = 'bootstrap.json'
  link.click()
  setTimeout(() => URL.revokeObjectURL(link.href), 1000)
  notify(locale.value === 'zh' ? '注册文件包含一次性注册码，请妥善保管，注册后删除。' : 'Keep this one-time code private. Delete the file after registration.')
}

function singboxState(d: Host): string {
  if (!d.singbox_state) return ''
  try {
    const st = JSON.parse(d.singbox_state)
    const dot = st.running === true ? '● running' : st.running === false ? '○ stopped' : ''
    return [dot, st.version].filter(Boolean).join(' ')
  } catch {
    return ''
  }
}

const statusFilter = ref<'all' | 'online' | 'offline'>('all')
const loading = ref(false)
function newEnrollment() {
  return {
    name: '',
    creating: false,
    tailscale: tailscaleForm(),
    error: '',
    authorization: null as AgentEnrollment | null,
    hostId: '',
  }
}
const enrollment = ref<ReturnType<typeof newEnrollment> | null>(null)
function openEnrollment() {
  enrollment.value = newEnrollment()
}
const router = useRouter()
if (auth.isAdmin && router.currentRoute.value.query.add === '1') {
  openEnrollment()
  router.replace('/devices')
}
const deleteTarget = ref<Host | null>(null)
type QrMode = 'sbeasy' | 'singbox'
const qr = ref<{
  id: string
  name: string
  mode: QrMode
  enrollment: AgentEnrollment | null
  creating: boolean
  error: string
} | null>(null)
function qrSource(value: AgentEnrollment | null | undefined) {
  return value ? `data:image/svg+xml;charset=utf-8,${encodeURIComponent(value.qr_svg)}` : ''
}
const deviceQrSrc = computed(() => qrSource(enrollment.value?.authorization))
const qrSrc = computed(() => qrSource(qr.value?.enrollment))
const enrollmentCommand = computed(() => {
  const auth = enrollment.value?.authorization
  return auth ? `SB_EASY_SERVER=${auth.server} AGENT_ENROLLMENT_CODE=${auth.code} sb-easy-agent` : ''
})

async function createDeviceEnrollment() {
  const dialog = enrollment.value
  if (!dialog?.name || dialog.creating) return
  dialog.creating = true
  dialog.error = ''
  try {
    const settings = { name: dialog.name, tailscale: tailscaleUpdate(dialog.tailscale) }
    if (!dialog.hostId) {
      const host = await hostsStore.createHost({
        ...settings,
        profile_id: 'default',
        capabilities: { runs_singbox: true, is_self: false },
      })
      dialog.hostId = host.id
    } else {
      await hostsStore.updateHost(dialog.hostId, settings)
    }
    if (enrollment.value !== dialog) return
    dialog.authorization = await hostsStore.createEnrollment(dialog.hostId)
    dialog.tailscale.auth_key = ''
  } catch (error) {
    dialog.error = isAxiosError(error) && typeof error.response?.data?.error === 'string'
      ? error.response.data.error
      : error instanceof Error ? error.message : t('device.enroll.failed')
  } finally {
    dialog.creating = false
  }
}
async function copyEnrollment(uri: string) {
  await navigator.clipboard.writeText(uri)
  notify(t('action.copied'))
}

function openQrCenter({ id, name }: Host) {
  qr.value = { id, name, mode: 'sbeasy', enrollment: null, creating: false, error: '' }
}
function selectQrMode(mode: QrMode) {
  if (!qr.value) return
  qr.value.mode = mode
  qr.value.error = ''
}
async function createQrEnrollment() {
  const dialog = qr.value
  if (!dialog || dialog.creating) return
  dialog.creating = true
  dialog.error = ''
  try {
    dialog.enrollment = await hostsStore.createEnrollment(dialog.id)
  } catch (error) {
    dialog.error = error instanceof Error ? error.message : t('device.enroll.failed')
  } finally {
    dialog.creating = false
  }
}
const toast = ref('')
const toastClass = ref('toast-success')

function notify(msg: string, ok = true) {
  toast.value = msg
  toastClass.value = ok ? 'toast-success' : 'toast-error'
  setTimeout(() => (toast.value = ''), 2200)
}

function byStatus(list: Host[]): Host[] {
  if (statusFilter.value === 'online') return list.filter((d) => online(d))
  if (statusFilter.value === 'offline') return list.filter((d) => !online(d))
  return list
}

const allDevices = computed(() => hostsStore.hosts)
const search = ref('')
const devices = computed(() => {
  const query = search.value.toLowerCase()
  const rows = byStatus(allDevices.value)
  return query ? rows.filter(d => [d.name, d.capabilities.platform, d.tailscale?.hostname]
    .some(v => v?.toLowerCase().includes(query))) : rows
})
const { visible: visibleDevices, moreButton, showMore } = useVisibleRows(devices, [search, statusFilter], 24)

function deviceSnapshot() {
  return {
    title: t('page.devices.title'), locale: locale.value, action: text('详情', 'Details'),
    rows: allDevices.value.map(d => ({
      id: d.id, name: d.name, group: d.capabilities.platform || text('未知平台', 'Unknown platform'),
      detail: hostStatus(d) + (d.enabled ? '' : text(' · 已停用', ' · Disabled')),
    })),
  }
}
function openDevice(id: string) {
  if (allDevices.value.some(d => d.id === id)) router.push('/devices/' + encodeURIComponent(id))
}

const statusCounts = computed(() => {
  const base = allDevices.value
  const on = base.filter((d) => online(d)).length
  return { all: base.length, online: on, offline: base.length - on }
})

usePolling(10_000, async (initial, signal) => {
  if (initial) loading.value = true
  try {
    await hostsStore.fetchHosts(signal)
  } catch {
    if (initial && !signal.aborted) notify(locale.value === 'zh' ? '无法加载设备。' : 'Could not load devices.', false)
  } finally {
    if (initial) loading.value = false
  }
})

// ── online / status helpers ──
function hostStatus(d: Host): string {
  if (d.capabilities.is_self) return t('hosts.status.local')
  if (!d.last_seen) return t('hosts.status.never')
  return online(d) ? t('hosts.status.online') : t('hosts.status.offline')
}

// ── toggle ──
async function toggle(d: Host) {
  await hostsStore.updateHost(d.id, { enabled: !d.enabled })
}

// ── host commands ──
const commandIds = ref(new Map<string, string>())
const sending = ref(new Set<string>())
async function cmd(d: Host, command: 'reload' | 'restart') {
  if (sending.value.has(d.id)) return
  sending.value.add(d.id)
  try {
    const queued = await hostsStore.enqueueCommand(d.id, command)
    commandIds.value.set(d.id, queued.id)
  } catch (error) {
    notify(t(isAxiosError(error) && error.response?.status === 409 ? 'hosts.cmd.active' : 'hosts.cmd.failed'), false)
  } finally { sending.value.delete(d.id) }
}

async function doDelete() {
  const d = deleteTarget.value
  if (!d) return
  await hostsStore.deleteHost(d.id)
  deleteTarget.value = null
}

function enrollmentExpiry(value: string) { return new Date(value.replace(' ', 'T') + 'Z').toLocaleString() }

useWorkspace((ui, classic) => ({
  screen: 'devices', action: text('详情','Details'), searchable: true,
  actions: [
    ...(['all','online','offline'] as const).map((filter, index) =>
      ui.action('show:' + filter, [text('全部','All'), text('在线','Online'), text('离线','Offline')][index] +
        ' ' + statusCounts.value[filter], () => { statusFilter.value = filter }, { primary: statusFilter.value === filter })),
    ...(auth.isAdmin ? [ui.action('enroll', t('devices.add.device'), () => { classic(); openEnrollment() })] : []),
  ],
  rows: byStatus(allDevices.value).map(d => ui.row('device:' + d.id, displayName(d.name), () => openDevice(d.id), {
    group: displayName(d.capabilities.platform), detail: hostStatus(d) + (d.enabled ? '' : text(' · 已停用',' · Disabled')),
  })),
  empty: loading.value ? text('加载中…','Loading…') : text('暂无设备','No devices'),
}))
</script>

<style scoped>
.more-devices { display:block; margin:1.5rem auto }
.rollout { margin-bottom:1rem; padding:1rem 1.15rem }
.rollout summary { cursor:pointer; font-weight:600 }
.seg { display: inline-flex; gap: 2px; background: var(--paper-bg); border: 1px solid var(--paper-border); border-radius: var(--radius-sm); padding: 3px; }
.seg-btn {
  background: transparent; border: none; color: var(--ink-secondary);
  font-size: 0.8rem; font-weight: 550; padding: 0.35rem 0.85rem; border-radius: calc(var(--radius-sm) - 2px);
  cursor: pointer; display: inline-flex; align-items: center; gap: 0.4rem; transition: transform 0.1s;
}
.seg-btn:active { transform: scale(0.95); }
.seg-btn.active { background: var(--paper-surface); color: var(--accent); box-shadow: var(--paper-shadow); }
.seg-count { font-family: var(--font-mono); font-size: 0.66rem; opacity: 0.7; }

.filter-row { display:flex; gap:12px; flex-wrap:wrap; align-items:center; justify-content:space-between }
.search { position:relative; width:min(340px,100%) }
.search svg { position:absolute; left:13px; top:12px; color:var(--ink-muted) }
.search input[type=search] { padding-left:39px }
.device-grid { display:grid; grid-template-columns:repeat(auto-fill,minmax(min(100%,345px),1fr)); gap:17px }
.device-card { padding:20px; display:flex; flex-direction:column; gap:17px }
.device-top,.device-actions,.device-name,.device-actions a { display:flex; align-items:center }
.device-top { gap:12px }
.device-symbol { display:grid; place-items:center; width:42px; height:42px; flex:none; color:var(--ink-muted); background:var(--paper-muted); border-radius:12px }
.device-symbol.connected { background:var(--accent-subtle); color:var(--accent) }
.device-info { flex:1; min-width:0 }
.device-name { font-size:1rem; gap:5px }
.device-name-link { color:var(--ink-primary) }
.device-name-link:hover { color:var(--accent) }
.subtitle { font-size:.765rem; margin-top:4px; color:var(--ink-muted) }
.subtitle .connected { color:var(--ok) }
.device-stats { display:grid; gap:9px; grid-template-columns:auto minmax(0,1fr); font-size:.82rem; color:var(--ink-muted) }
.device-stats dd { text-align:right; color:var(--ink-secondary) }
.device-actions { gap:3px; flex-wrap:wrap; padding-top:13px; margin-top:auto; border-top:1px solid var(--paper-border) }
.device-actions a { margin-right:auto; font-size:.81rem }
.device-actions button { padding-inline:7px }
@media(max-width:600px){
  .search { width:100% }
  .device-card { padding:16px }
  .seg { width:100%; justify-content:space-between }
  .seg-btn { flex:1; padding-inline:4px }
}
.enrollment-modal { width: min(760px, calc(100vw - 2rem)); }
.enrollment-lead { margin: 0.45rem 0 1.25rem; line-height: 1.55; }
.enrollment-layout { display: grid; grid-template-columns: 260px 1fr; gap: 1.5rem; align-items: start; margin-top: 1rem; }
.enrollment-qr { width: 260px; max-width: 100%; border: 1px solid var(--paper-border); border-radius: var(--radius-sm); background: white; padding: 0.5rem; }
.enrollment-info { display: flex; flex-direction: column; gap: 0.7rem; min-width: 0; }
.enrollment-info textarea { width: 100%; resize: vertical; font-family: var(--font-mono); font-size: 0.72rem; }
.cmd-box { background: var(--paper-bg); border: 1px solid var(--paper-border); border-radius: var(--radius-sm); padding: 0.75rem; font-family: var(--font-mono); font-size: 0.72rem; overflow-wrap: anywhere; color: var(--ink-primary); }
.lite-enrollment { display:grid; gap:.55rem; padding:.85rem; border-radius:var(--radius-sm); background:var(--accent-subtle); font-size:.82rem; }
.lite-enrollment p { color:var(--ink-secondary); margin:0; line-height:1.55; }
.lite-enrollment button { justify-self:start; }
.lite-enrollment code { overflow-wrap:anywhere; font-size:.75rem; }
.enrollment-meta { display: flex; flex-direction: column; gap: 0.15rem; }
.enrollment-meta span { color: var(--ink-muted); font-size: 0.68rem; text-transform: uppercase; letter-spacing: .04em; }
.enrollment-meta strong { font-size: .82rem; overflow-wrap: anywhere; }
.qr-kind-label {
  display: inline-flex; width: fit-content; align-items: center; padding: .25rem .55rem;
  border-radius: 999px; font-family: var(--font-mono); font-size: .62rem;
  font-weight: 750; letter-spacing: .045em;
}
.sb-easy-kind { color: var(--accent); background: color-mix(in srgb, var(--accent) 12%, transparent); border: 1px solid color-mix(in srgb, var(--accent) 30%, transparent); }
.singbox-kind { color: #7952a8; background: #f0e9fa; border: 1px solid #ddcdf2; }
.qr-center-modal { width: min(720px, calc(100vw - 2rem)); }
.qr-center-head { display: flex; justify-content: space-between; gap: 1rem; align-items: flex-start; }
.qr-center-head p { margin-top: .35rem; line-height: 1.5; }
.qr-tabs {
  display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 3px;
  margin: 1.25rem 0; padding: 4px; border: 1px solid var(--paper-border);
  border-radius: var(--radius-sm); background: var(--paper-bg);
}
.qr-tab {
  border: 0; border-radius: calc(var(--radius-sm) - 3px); padding: .65rem .7rem;
  color: var(--ink-secondary); background: transparent; font-size: .78rem;
  font-weight: 650; cursor: pointer;
}
.qr-tab.active { color: var(--accent); background: var(--paper-surface); box-shadow: var(--paper-shadow); }
.qr-panel { min-height: 330px; display: flex; flex-direction: column; align-items: flex-start; }
.qr-panel h4 { margin: .75rem 0 .4rem; font-size: 1.05rem; }
.qr-explanation { line-height: 1.6; max-width: 620px; }
.qr-registration { width: 100%; }
.qr-result-layout { width: 100%; display: grid; grid-template-columns: 250px 1fr; gap: 1.35rem; margin-top: 1rem; align-items: start; }
.qr-result-copy { display: flex; flex-direction: column; gap: .65rem; min-width: 0; }
.qr-result-copy textarea { width: 100%; resize: vertical; font-family: var(--font-mono); font-size: .72rem; }
.qr-empty-action {
  width: 100%; margin-top: 1rem; padding: 1rem; border: 1px solid var(--paper-border);
  border-radius: var(--radius-sm); background: var(--paper-bg); line-height: 1.55;
}
.qr-empty-action p { margin: 0 0 .8rem; color: var(--ink-secondary); font-size: .82rem; }
.qr-protocol-warning { width: 100%; margin: .4rem 0 1rem; padding: .7rem .8rem; border-radius: var(--radius-sm); color: #8b4a18; background: #fff3df; border: 1px solid #f1d6a7; line-height: 1.5; }
.qr-flow { display: flex; flex-wrap: wrap; align-items: center; gap: .55rem; margin: 1.2rem 0; }
.qr-flow span { padding: .55rem .7rem; border: 1px solid var(--paper-border); border-radius: var(--radius-sm); background: var(--paper-bg); font-size: .76rem; font-weight: 650; }
.qr-flow b { color: var(--ink-muted); }
.singbox-enrollment-card { width: 100%; margin: .25rem 0 1rem; padding: 1rem; border: 1px solid var(--paper-border); border-radius: var(--radius-sm); background: var(--paper-surface); }
.singbox-enrollment-card h5 { margin: .65rem 0 0; font-size: .92rem; }
.singbox-enrollment-card .qr-result-layout { grid-template-columns: 220px 1fr; }
.qr-error { width: 100%; margin-top: .8rem; color: var(--bad); }
@media (max-width: 680px) {
  .enrollment-layout { grid-template-columns: 1fr; }
  .enrollment-qr { margin: 0 auto; }
  .qr-center-head { align-items: center; }
  .qr-tabs { grid-template-columns: 1fr; }
  .qr-result-layout { grid-template-columns: 1fr; }
  .singbox-enrollment-card .qr-result-layout { grid-template-columns: 1fr; }
  .qr-flow { align-items: stretch; flex-direction: column; width: 100%; }
  .qr-flow b { transform: rotate(90deg); align-self: center; }
}
</style>

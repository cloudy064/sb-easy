<template>
  <div>
    <div class="page-header">
      <h2>{{ t('page.settings.title') }}</h2>
      <p class="text-sm text-muted" style="margin-top:0.25rem">
        {{ text('管理中心的连接、通用设置和备份。', 'Manage center connections, preferences and backups.') }}
      </p>
    </div>

    <div class="section-stack">
      <!-- WireGuard Interface (read-only — managed internally) -->
      <div class="card">
        <div class="flex-between">
          <h3 class="section-title">WireGuard</h3>
          <button class="btn-secondary btn-sm" :aria-expanded="clientsOpen" @click="clientsOpen = !clientsOpen">
            {{ clientsOpen ? text('收起客户端', 'Hide clients') : text('管理客户端', 'Manage clients') }}
          </button>
        </div>
        <p class="text-sm text-muted mb-4">
          Interface lifecycle and iptables rules are handled internally by sb-easy.
          Set these via environment variables at startup.
        </p>
        <div class="settings-grid">
          <div class="form-group"><label>Interface</label><input :value="wg.interface" readonly style="opacity:0.55;cursor:default" /></div>
          <div class="form-group"><label>Listen Port</label><input :value="wg.listen_port" readonly style="opacity:0.55;cursor:default" /></div>
        </div>
        <div class="settings-grid">
          <div class="form-group"><label>Address (CIDR)</label><input :value="wg.address" readonly style="opacity:0.55;cursor:default" /></div>
          <div class="form-group"><label>MTU</label><input :value="wg.mtu" readonly style="opacity:0.55;cursor:default" /></div>
        </div>
        <p class="text-xs text-muted">
          To change these, edit <code>WG_INTERFACE</code>, <code>WG_PORT</code>, <code>WG_ADDRESS</code>,
          <code>WG_MTU</code> environment variables and restart.
        </p>
      </div>

      <ClientsView v-if="clientsOpen" />

      <!-- Sing-box Connection -->
      <div class="card">
        <h3 class="section-title">{{ text('sing-box 连接', 'Sing-box Connection') }}</h3>
        <p class="text-sm text-muted mb-4">{{ text('Clash API 用于测速和查询运行状态。', 'Clash API endpoint for latency testing and status queries.') }}</p>
        <div class="settings-grid">
          <div class="form-group"><label>{{ text('Clash API 地址', 'Clash API URL') }}</label><input v-model="sb.api_url" placeholder="http://10.168.1.5:9090" /></div>
          <div class="form-group"><label>{{ text('API 密钥', 'API Secret') }}</label><input v-model="sb.secret" type="password" :placeholder="text('可选', 'Optional')" /></div>
        </div>
        <p class="text-xs text-muted">{{ text('请在 sing-box 中启用 experimental.clash_api。', 'Enable experimental.clash_api in sing-box.') }}</p>
      </div>

      <!-- General -->
      <div class="card">
        <h3 class="section-title">{{ text('通用设置', 'General') }}</h3>
        <div class="settings-grid">
          <div class="form-group"><label>{{ text('对外主机名', 'External Hostname') }}</label><input v-model="general.external_hostname" placeholder="39.108.98.208" /></div>
          <div class="form-group"><label>{{ text('一次性链接有效期（分钟）', 'One-Time Link Expiry (min)') }}</label><input v-model.number="general.one_time_link_expiry_minutes" type="number" /></div>
        </div>
        <p class="text-xs text-muted">Hostname used as <code>Endpoint</code> in WireGuard client configs.</p>
      </div>

      <!-- Backup & Restore -->
      <WgMigrationPanel />
      <DatabaseBackupPanel />

      <div class="card">
        <h3 class="section-title">{{ text('部分资源导入与导出 · JSON', 'Import and export selected resources · JSON') }}</h3>
        <p class="text-sm text-muted mb-4">
          {{ text('导出节点、订阅、已有的 WireGuard 客户端记录和部分应用设置。此文件不含共享默认配置、设备个性设置或账号。导入会更新匹配记录，保留文件中未列出的记录。',
                  'Exports nodes, subscriptions, existing WireGuard peer records and selected app settings. Shared defaults, device overrides and accounts are excluded. Import updates matching records and preserves entries omitted from the file.') }}
        </p>
        <label class="text-sm"><input v-model="encryptedBackup" type="checkbox" style="width:auto" /> {{ text('加密导出的文件', 'Encrypt exported backup') }}</label>
        <div class="form-group" style="max-width:420px;margin-top:1rem"><label>{{ text('加密导出与导入所用的口令', 'Backup passphrase (for encrypted exports and imports)') }}</label><input v-model="backupPassphrase" type="password" autocomplete="off" /></div>
        <div class="flex-center gap-3">
          <button class="btn-secondary btn-sm" :disabled="backupBusy" @click="exportBackup">{{ text('导出 JSON', 'Export backup') }}</button>
          <button class="btn-secondary btn-sm" :disabled="backupBusy" @click="fileInput?.click()">{{ text('导入 JSON…', 'Import backup…') }}</button>
          <input ref="fileInput" type="file" accept="application/json" style="display:none" @change="importBackup" />
          <span v-if="restoreMsg" class="text-xs text-muted" role="status">{{ restoreMsg }}</span>
        </div>
        <div v-if="pendingBackup" style="margin-top:1rem">
          <p>{{ text(`即将导入 ${pendingBackup.proxy_nodes?.length || 0} 个节点、${pendingBackup.subscriptions?.length || 0} 个订阅、${pendingBackup.wireguard_peers?.length || 0} 条 WireGuard 记录。`,
            `Importing ${pendingBackup.proxy_nodes?.length || 0} nodes, ${pendingBackup.subscriptions?.length || 0} subscriptions and ${pendingBackup.wireguard_peers?.length || 0} WireGuard peers.`) }}</p>
          <button class="btn-primary" :disabled="backupBusy" @click="applyBackup">{{ text('确认导入', 'Apply this backup') }}</button>
          <button class="btn-ghost" @click="pendingBackup = null">{{ text('取消', 'Cancel') }}</button>
        </div>
      </div>

      <div style="display:flex;justify-content:flex-end">
        <button class="btn-primary" @click="saveSettings">
          <svg width="14" height="14" viewBox="0 0 14 14" fill="none" stroke="currentColor" stroke-width="2" style="margin-right:0.4rem">
            <path d="M8 1l5 5v7H1V1h7z" stroke-linejoin="round"/><path d="M9 1v5h5"/>
          </svg>
          {{ text('保存设置', 'Save Settings') }}
        </button>
      </div>
    </div>

    <div v-if="saved" class="toast"><div class="toast-item toast-success">{{ text('已保存设置', 'Settings saved') }}</div></div>
  </div>
</template>

<script setup lang="ts">
import { useI18n } from '../composables/i18n'
import DatabaseBackupPanel from '../components/DatabaseBackupPanel.vue'
const { t, text } = useI18n()
import { ref, onMounted } from 'vue'
import client from '../api/client'
import ClientsView from './ClientsView.vue'
import WgMigrationPanel from '../components/WgMigrationPanel.vue'
import { ARCHIVE_LIMIT, encryptArchive, decryptArchive } from '../lib/secureArchive'

const clientsOpen = ref(false)
const wg = ref({ interface: '—', listen_port: 0, address: '—', mtu: 0 })
const sb = ref({ api_url: 'http://127.0.0.1:9090', secret: '' })
const general = ref({ external_hostname: '', one_time_link_expiry_minutes: 5 })
const saved = ref(false)
const fileInput = ref<HTMLInputElement | null>(null)
const restoreMsg = ref('')
const encryptedBackup = ref(true), backupPassphrase = ref(''), backupBusy = ref(false)
const pendingBackup = ref<any>(null)

onMounted(async () => {
  try {
    const { data } = await client.get('/settings')
    if (data.wireguard_interface) wg.value = { ...wg.value, ...data.wireguard_interface }
    if (data.singbox_connection) sb.value = { ...sb.value, ...data.singbox_connection }
    if (data.general) general.value = { ...general.value, ...data.general }
  } catch {}
})

async function saveSettings() {
  await client.put('/settings', {
    singbox_connection: sb.value,
    general: general.value,
  })
  saved.value = true
  setTimeout(() => (saved.value = false), 2200)
}

async function exportBackup() {
  backupBusy.value = true; restoreMsg.value = ''
  try {
    const { data } = await client.get('/settings/backup')
    const content = encryptedBackup.value ? await encryptArchive(data, backupPassphrase.value, 'backup') : data
    backupPassphrase.value = ''
    const url = URL.createObjectURL(new Blob([JSON.stringify(content, null, 2)], { type: 'application/json' }))
    const link = document.createElement('a'); link.href = url
    link.download = `sb-easy-backup-${new Date().toISOString().slice(0, 10)}${encryptedBackup.value ? '.encrypted' : ''}.json`
    link.click(); URL.revokeObjectURL(url)
  } catch (error: any) { restoreMsg.value = error.response?.data?.error || error.message }
  finally { backupBusy.value = false }
}
async function importBackup(event: Event) {
  const input = event.target as HTMLInputElement, file = input.files?.[0]
  if (!file) return
  backupBusy.value = true; restoreMsg.value = ''; pendingBackup.value = null
  try {
    if (file.size > ARCHIVE_LIMIT) throw new Error(text('文件超过 1 MiB。', 'Backup exceeds 1 MiB'))
    const value = JSON.parse(await file.text())
    const payload: any = value?.format === 'sb-easy.backup' ? await decryptArchive(value, backupPassphrase.value, 'backup') : value
    if (!payload || typeof payload !== 'object' || Array.isArray(payload) || (!Array.isArray(payload.proxy_nodes) && !Array.isArray(payload.subscriptions) && !Array.isArray(payload.wireguard_peers) && !payload.app_settings)) throw new Error(text('文件格式错误。', 'Invalid backup file'))
    pendingBackup.value = payload; backupPassphrase.value = ''
  } catch (error: any) { restoreMsg.value = error.response?.data?.error || error.message }
  finally { input.value = ''; backupBusy.value = false }
}
async function applyBackup() {
  if (!pendingBackup.value) return
  backupBusy.value = true
  try {
    const { data } = await client.post('/settings/restore', pendingBackup.value)
    const result = data.restored || {}
    restoreMsg.value = text(`已导入 ${result.proxy_nodes || 0} 个节点、${result.subscriptions || 0} 个订阅、${result.app_settings || 0} 条设置。`,
      `Restored ${result.proxy_nodes || 0} nodes, ${result.subscriptions || 0} subscriptions, ${result.app_settings || 0} settings.`)
    pendingBackup.value = null
  } catch (error: any) { restoreMsg.value = error.response?.data?.error || error.message }
  finally { backupBusy.value = false }
}

</script>

<style scoped>
.section-title { font-size: 0.95rem; font-weight: 650; margin-bottom: 0.25rem; }
.settings-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 0 1.25rem; }
@media (max-width: 600px) { .settings-grid { grid-template-columns: 1fr; } }
</style>

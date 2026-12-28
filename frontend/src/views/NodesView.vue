<template>
  <div>
    <div class="page-header flex-between">
      <div>
        <h2>{{ t('page.nodes.title') }}</h2>
        <p class="text-sm text-muted" style="margin-top:0.25rem">{{ t('page.nodes.desc') }}</p>
      </div>
      <div class="flex-center gap-3">
        <button class="btn-secondary" @click="testAllNodes" :disabled="anyTesting || !store.nodes.some(n => n.enabled)" :title="t('proxies.test.hint')">
          {{ batchTotal ? t('proxies.test.running') + ' ' + batchDone + '/' + batchTotal : t('proxies.test.all') }}
        </button>
        <button class="btn-secondary" @click="openImport"><Icon name="download" :size="16"/>{{ zh ? '导入' : 'Import' }}</button>
        <button class="btn-primary" @click="showCreate = true"><Icon name="plus" :size="17"/>{{ zh ? '添加节点' : 'Add node' }}</button>
      </div>
    </div>

    <NshList :snapshot="nodeSnapshot" @choose="openNode">
      <!-- Latency-tier stats — click a chip to filter -->
      <div class="stat-bar">
        <button v-for="s in statChips" :key="s.key" class="stat-chip" :class="[s.cls, { active: tierFilter === s.key }]" @click="toggleTier(s.key)">
          <span class="stat-count">{{ s.count }}</span>
          <span class="stat-label">{{ s.label }}</span>
        </button>
      </div>

      <div class="node-filters">
        <input v-model="search" type="search" :placeholder="zh ? '搜索节点名称或服务器' : 'Filter by name or tag...'" />
        <select v-model="filterType"  :aria-label="zh ? '协议' : 'Protocol'">
          <option value="">{{ zh ? '全部协议' : 'All Protocols' }}</option>
          <option value="shadowsocks">Shadowsocks</option>
          <option value="vmess">VMess</option>
          <option value="trojan">Trojan</option>
          <option value="vless">VLESS</option>
          <option value="hysteria2">Hysteria2</option>
          <option value="tuic">TUIC</option>
          <option value="socks">SOCKS5</option>
          <option value="http">HTTP</option>
        </select>
        <select v-model="filterSource"  :aria-label="zh ? '订阅来源' : 'Source'">
          <option value="">{{ zh ? '全部来源' : 'All sources' }}</option>
          <option value="__manual__">{{ zh ? '手动添加' : 'Manual' }}</option>
          <option v-for="s in subs" :key="s.id" :value="s.id">{{ s.name }}</option>
        </select>
        <span class="text-xs text-muted" v-if="store.nodes.length">
          {{ filteredNodes.length }} / {{ store.nodes.length }} {{ zh ? '个节点' : 'nodes' }}
        </span>
      </div>

      <div v-if="store.loading" class="loading-center"><div class="spinner"></div></div>
      <div v-else-if="filteredNodes.length === 0" class="empty-state">
        <span class="empty-icon">···</span>
        <p>{{ store.nodes.length ? (zh ? '没有匹配的节点' : 'No matching nodes') : (zh ? '还没有节点。可以手动添加或从订阅导入。' : 'Add a node or import a subscription to get started.') }}</p>
      </div>

      <div v-else class="card node-list">
        <div class="node-row row-title">
          <span>{{ zh ? '节点与服务器' : 'Node and server' }}</span>
          <span>{{ zh ? '来源' : 'Source' }}</span><span>{{ zh ? '延迟' : 'Latency' }}</span>
          <span>{{ zh ? '启用' : 'Enabled' }}</span><span>{{ zh ? '操作' : 'Actions' }}</span>
        </div>
        <article v-for="node in visibleNodes" :key="node.id" class="node-card node-row">
          <div class="node-info">
            <span :class="['protocol-badge', protocolBadge(node.node_type)]">{{ protocolLabel(node.node_type) }}</span>
            <h3 class="node-tag truncate" :title="node.tag">{{ node.tag }}</h3>
            <span class="node-endpoint truncate">{{ node.server }}:{{ node.server_port }}</span>
            <span v-if="store.dnsErrors.has(node.id)" class="node-dns-error">{{ dnsHint(node.id) }}</span>
          </div>
          <span class="source-badge truncate">{{ sourceLabel(node) }}</span>
            <div class="latency-group">
              <span v-if="node.latency !== null" class="latency-value" :class="latencyColor(node.latency)">{{ node.latency }}<span class="latency-unit">ms</span></span>
              <span v-else-if="node.last_latency_test" class="latency-dead">{{ t('proxies.tier.dead') }}</span>
              <span v-else class="latency-untested">{{ t('proxies.tier.untested') }}</span>
              <button class="latency-test-btn" :disabled="!!batchTotal || testing.has(node.id)" :title="t('proxies.test.one')" :aria-label="t('proxies.test.one') + ' · ' + node.tag" @click="testOne(node)">
                <span v-if="testing.has(node.id)" class="spinner-sm"></span>
                <svg v-else width="13" height="13" viewBox="0 0 18 18" fill="none" stroke="currentColor" stroke-width="1.8">
                  <path d="M15.5 9a6.5 6.5 0 1 1-2-4.7" stroke-linecap="round"/><path d="M15.5 3v3h-3"/>
                </svg>
              </button>
            </div>
          <label class="toggle">
            <input type="checkbox" :aria-label="node.tag" :checked="node.enabled" @change="toggleNode(node)" />
            <span class="slider"></span>
          </label>
          <div class="row-actions">
            <button class="btn-ghost btn-sm" @click="editNode(node)">{{ t('hosts.edit') }}</button>
            <button class="btn-danger btn-sm" @click="confirmDelete(node)">{{ t('action.delete') }}</button>
          </div>
        </article>
      </div>

      <button v-if="!store.loading && visibleNodes.length < filteredNodes.length"
        ref="moreButton" class="btn-secondary more-nodes" @click="showMore">
        {{ t('proxies.showMore') }}
      </button>
    </NshList>

    <!-- Create Dialog -->
    <div v-if="showCreate" class="modal-overlay" @click.self="showCreate = false">
      <div class="modal">
        <h3>{{ zh ? '添加代理节点' : 'Add Proxy Node' }}</h3>
        <form @submit.prevent="doCreate">
          <div class="form-group"><label>{{ zh ? '节点名称' : 'Tag (display name)' }}</label><input v-model="createForm.tag" required placeholder="e.g. HK 01 | IEPL" /></div>
          <div class="form-group"><label>{{ zh ? '协议' : 'Protocol' }}</label>
            <select v-model="createForm.node_type" required>
              <option value="shadowsocks">Shadowsocks</option>
              <option value="vmess">VMess</option>
              <option value="trojan">Trojan</option>
              <option value="vless">VLESS</option>
              <option value="hysteria2">Hysteria2</option>
              <option value="tuic">TUIC</option>
        <option value="socks">SOCKS5</option>
              <option value="http">HTTP</option>
            </select>
          </div>
          <div style="display:grid;grid-template-columns:2fr 1fr;gap:1rem">
            <div class="form-group"><label>{{ zh ? '服务器' : 'Server' }}</label><input v-model="createForm.server" required placeholder="hostname or IP" /></div>
            <div class="form-group"><label>{{ zh ? '端口' : 'Port' }}</label><input v-model.number="createForm.server_port" type="number" required /></div>
          </div>
          <!-- Shadowsocks fields -->
          <template v-if="createForm.node_type === 'shadowsocks'">
            <div style="display:grid;grid-template-columns:1fr 1fr;gap:1rem">
              <div class="form-group"><label>{{ zh ? '加密方法' : 'Method' }}</label><input v-model="ssConfig.method" placeholder="aes-256-gcm" /></div>
              <div class="form-group"><label>{{ zh ? '密码' : 'Password' }}</label><input v-model="ssConfig.password" type="password" autocomplete="new-password" /></div>
            </div>
          </template>
          <!-- VMess / VLESS fields -->
          <template v-if="createForm.node_type === 'vmess' || createForm.node_type === 'vless'">
            <div class="form-group"><label>UUID</label><input v-model="vmConfig.uuid" placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" /></div>
          </template>
          <!-- Trojan / Hysteria2 fields -->
          <template v-if="createForm.node_type === 'trojan' || createForm.node_type === 'hysteria2'">
            <div class="form-group"><label>{{ zh ? '密码' : 'Password' }}</label><input v-model="trConfig.password" type="password" autocomplete="new-password" /></div>
          </template>

          <!-- HTTP proxy fields -->
          <template v-if="['http', 'socks'].includes(createForm.node_type)">
            <div style="display:grid;grid-template-columns:1fr 1fr;gap:1rem">
              <div class="form-group"><label>{{ zh ? '用户名（可选）' : 'Username (optional)' }}</label><input v-model="httpConfig.username" placeholder="username" /></div>
              <div class="form-group"><label>{{ zh ? '密码（可选）' : 'Password (optional)' }}</label><input v-model="httpConfig.password" type="password" autocomplete="new-password" /></div>
            </div>
          </template>

          <!-- Advanced: TLS / transport (not for shadowsocks) -->
          <template v-if="!['shadowsocks', 'socks'].includes(createForm.node_type)">
            <button type="button" class="btn-ghost btn-sm adv-toggle" @click="showAdvanced = !showAdvanced">
              {{ showAdvanced ? '▾' : '▸' }} {{ zh ? '高级设置' : 'Advanced' }} (TLS{{ createForm.node_type === 'http' ? '' : ' / Reality / Transport' }})
            </button>
            <div v-if="showAdvanced" class="adv-box">
              <label class="adv-check">
                <input type="checkbox" v-model="adv.tlsEnabled" /> {{ zh ? '启用 TLS' : 'Enable TLS' }}
              </label>
              <template v-if="adv.tlsEnabled">
                <div style="display:grid;grid-template-columns:1fr 1fr;gap:1rem">
                  <div class="form-group"><label>SNI (server_name)</label><input v-model="adv.sni" placeholder="example.com" /></div>
                  <div class="form-group"><label>{{ zh ? 'uTLS 指纹' : 'uTLS Fingerprint' }}</label><input v-model="adv.fingerprint" placeholder="chrome" /></div>
                </div>
                <div style="display:grid;grid-template-columns:1fr 1fr;gap:1rem">
                  <div class="form-group"><label>{{ zh ? 'ALPN（逗号分隔）' : 'ALPN (comma-sep)' }}</label><input v-model="adv.alpn" placeholder="h2,http/1.1" /></div>
                  <label class="adv-check" style="align-self:center"><input type="checkbox" v-model="adv.insecure" /> {{ zh ? '跳过证书验证' : 'Allow insecure' }}</label>
                </div>
                <div v-if="createForm.node_type !== 'http'" style="display:grid;grid-template-columns:1fr 1fr;gap:1rem">
                  <div class="form-group"><label>Reality public_key</label><input v-model="adv.realityPbk" placeholder="optional" /></div>
                  <div class="form-group"><label>Reality short_id</label><input v-model="adv.realitySid" placeholder="optional" /></div>
                </div>
              </template>
              <div v-if="createForm.node_type !== 'http'" class="form-group"><label>{{ zh ? '传输方式' : 'Transport' }}</label>
                <select v-model="adv.transport">
                  <option value="">None (TCP)</option>
                  <option value="ws">WebSocket</option>
                  <option value="grpc">gRPC</option>
                  <option value="http">HTTP</option>
                </select>
              </div>
              <template v-if="adv.transport === 'ws' || adv.transport === 'http'">
                <div style="display:grid;grid-template-columns:1fr 1fr;gap:1rem">
                  <div class="form-group"><label>Path</label><input v-model="adv.path" placeholder="/" /></div>
                  <div class="form-group"><label>Host header</label><input v-model="adv.wsHost" placeholder="example.com" /></div>
                </div>
              </template>
              <template v-if="adv.transport === 'grpc'">
                <div class="form-group"><label>gRPC service_name</label><input v-model="adv.grpcService" placeholder="GunService" /></div>
              </template>
            </div>
          </template>

          <div class="modal-actions">
            <button type="button" class="btn-secondary" @click="showCreate = false">{{ t('action.cancel') }}</button>
            <button type="submit" class="btn-primary">{{ zh ? '创建节点' : 'Create Node' }}</button>
          </div>
        </form>
      </div>
    </div>

    <!-- Import Dialog -->
    <div v-if="showImport" class="modal-overlay" @click.self="closeImport">
      <div class="modal">
        <h3>{{ zh ? '导入代理节点' : 'Import proxy nodes' }}</h3>
        <p class="text-sm text-muted" style="margin-top:-0.3rem;margin-bottom:1rem">
          {{ zh ? '从配置文件或粘贴的 JSON 中导入节点，自动匹配已有节点。运行中的配置保持不变。' : 'Import a profile or JSON into the node list. Existing nodes are matched by fingerprint. Running configurations stay unchanged.' }}
        </p>

        <div class="seg mb-4">
          <button class="seg-btn" :class="{ active: importSource === 'profile' }" @click="importSource = 'profile'">{{ zh ? '从配置文件导入' : 'From profile' }}</button>
          <button class="seg-btn" :class="{ active: importSource === 'paste' }" @click="importSource = 'paste'">{{ zh ? '粘贴 JSON' : 'Paste JSON' }}</button>
        </div>

        <template v-if="importSource === 'profile'">
          <div class="form-group">
            <label>{{ zh ? '配置文件' : 'Config profile' }}</label>
            <select v-model="importProfileId">
              <option value="" disabled>{{ zh ? '选择配置文件…' : 'Select a profile…' }}</option>
              <option v-for="p in profiles" :key="p.id" :value="p.id">{{ p.name }}</option>
            </select>
          </div>
        </template>
        <template v-else>
          <div class="form-group">
            <label>{{ zh ? 'sing-box 配置或出站数组（JSON）' : 'sing-box config or outbounds array (JSON)' }}</label>
            <textarea v-model="importPaste" rows="8" placeholder='{ "outbounds": [ … ] }  or  [ { "type": "shadowsocks", … } ]' style="width:100%;font-family:var(--font-mono);font-size:0.72rem"></textarea>
          </div>
        </template>

        <div v-if="importResult" class="import-result">
          <span class="badge badge-green">+{{ importResult.added }} added</span>
          <span class="badge badge-gray">{{ importResult.updated }} updated</span>
          <span class="badge badge-gray">{{ importResult.found }} found</span>
          <span v-if="importResult.skipped.length" class="badge badge-gray">{{ importResult.skipped.length }} skipped</span>
          <span v-if="importResult.errors.length" class="badge badge-red">{{ importResult.errors.length }} errors</span>
          <p v-if="importResult.errors.length" class="text-xs" style="margin-top:0.5rem;color:var(--bad)">{{ importResult.errors.join('; ') }}</p>
        </div>

        <div class="modal-actions">
          <button type="button" class="btn-secondary" @click="closeImport">{{ zh ? '关闭' : 'Close' }}</button>
          <button type="button" class="btn-primary" :disabled="importing || (importSource === 'profile' ? !importProfileId : !importPaste.trim())" @click="doImport">
            {{ importing ? (zh ? '正在导入…' : 'Importing…') : (zh ? '导入' : 'Import') }}
          </button>
        </div>
      </div>
    </div>

    <!-- Edit Dialog -->
    <div v-if="editTarget" class="modal-overlay" @click.self="editTarget = null">
      <div class="modal">
        <h3>{{ t('hosts.edit') }} &ldquo;{{ editTarget.tag }}&rdquo;</h3>
        <form @submit.prevent="doUpdate">
          <div class="form-group"><label>{{ zh ? '节点名称' : 'Tag' }}</label><input v-model="editForm.tag" /></div>
          <div class="form-group"><label>{{ zh ? '服务器' : 'Server' }}</label><input v-model="editForm.server" /></div>
          <div class="form-group"><label>{{ zh ? '端口' : 'Port' }}</label><input v-model.number="editForm.server_port" type="number" /></div>
          <div class="modal-actions">
            <button type="button" class="btn-secondary" @click="editTarget = null">{{ t('action.cancel') }}</button>
            <button type="submit" class="btn-primary">{{ t('action.save') }}</button>
          </div>
        </form>
      </div>
    </div>

    <!-- Delete -->
    <div v-if="deleteTarget" class="modal-overlay" @click.self="deleteTarget = null">
      <div class="modal">
        <h3>{{ t('action.delete') }} &ldquo;{{ deleteTarget.tag }}&rdquo;?</h3>
        <p class="text-sm text-muted">{{ zh ? '此操作会永久删除该节点。' : 'This node will be permanently removed from the database.' }}</p>
        <div class="modal-actions">
          <button class="btn-secondary" @click="deleteTarget = null">{{ t('action.cancel') }}</button>
          <button class="btn-danger" @click="doDelete">{{ t('action.delete') }}</button>
        </div>
      </div>
    </div>

    <div v-if="toast" class="toast" role="status"><div class="toast-item">{{ toast }}</div></div>
  </div>
</template>

<script setup lang="ts">
import { useWorkspace, displayName } from '../composables/workspace'
import { useI18n } from '../composables/i18n'
import Icon from '../components/Icon.vue'
import NshList from '../components/NshList.vue'
import { useVisibleRows } from '../composables/visibleRows'
import { ref, reactive, computed, onMounted, onBeforeUnmount, toRaw } from 'vue'
import { useProxyNodesStore } from '../stores/proxyNodes'
import client from '../api/client'
import type { ProxyNode, ConfigProfile, Subscription } from '../types'

const { t, locale } = useI18n()
const zh = computed(() => locale.value === 'zh')
const store = useProxyNodesStore()
const search = ref('')
const filterType = ref('')
const filterSource = ref('')
const subs = ref<Subscription[]>([])
const showCreate = ref(false)

// ── Import ──
const showImport = ref(false)
const importSource = ref<'profile' | 'paste'>('profile')
const importProfileId = ref('')
const importPaste = ref('')
const importing = ref(false)
const importResult = ref<{ found: number; added: number; updated: number; skipped: string[]; errors: string[] } | null>(null)
const profiles = ref<ConfigProfile[]>([])

async function openImport() {
  showImport.value = true
  importResult.value = null
  try {
    const { data } = await client.get('/hosts/profiles')
    profiles.value = Array.isArray(data) ? data : []
  } catch {
    profiles.value = []
  }
}
function closeImport() {
  showImport.value = false
  importPaste.value = ''
  importResult.value = null
}
async function doImport() {
  importing.value = true
  try {
    const body = importSource.value === 'profile'
      ? { profile_id: importProfileId.value }
      : { config: importPaste.value }
    importResult.value = await store.importNodes(body)
  } catch (e: any) {
    importResult.value = { found: 0, added: 0, updated: 0, skipped: [], errors: [e?.response?.data?.error || 'Import failed'] }
  } finally {
    importing.value = false
  }
}
const editTarget = ref<ProxyNode | null>(null)
const deleteTarget = ref<ProxyNode | null>(null)

const createForm = ref({ tag: '', node_type: 'shadowsocks', server: '', server_port: 443 })
const ssConfig = ref({ method: 'aes-256-gcm', password: '' })
const vmConfig = ref({ uuid: '' })
const trConfig = ref({ password: '' })
const httpConfig = ref({ username: '', password: '' })
const editForm = ref({ tag: '', server: '', server_port: 443 })

const showAdvanced = ref(false)
const adv = ref({
  tlsEnabled: false, sni: '', fingerprint: '', alpn: '', insecure: false,
  realityPbk: '', realitySid: '',
  transport: '', path: '/', wsHost: '', grpcService: '',
})

function buildTls() {
  if (!adv.value.tlsEnabled) return undefined
  const tls: any = { enabled: true }
  if (adv.value.sni) tls.server_name = adv.value.sni
  if (adv.value.insecure) tls.insecure = true
  if (adv.value.alpn) tls.alpn = adv.value.alpn.split(',').map(s => s.trim()).filter(Boolean)
  if (adv.value.fingerprint) tls.utls = { enabled: true, fingerprint: adv.value.fingerprint }
  if (adv.value.realityPbk) {
    tls.reality = { enabled: true, public_key: adv.value.realityPbk, short_id: adv.value.realitySid || '' }
  }
  return tls
}

function buildTransport() {
  const t = adv.value.transport
  if (!t) return undefined
  if (t === 'ws') {
    const tr: any = { type: 'ws', path: adv.value.path || '/' }
    if (adv.value.wsHost) tr.headers = { Host: adv.value.wsHost }
    return tr
  }
  if (t === 'grpc') return { type: 'grpc', service_name: adv.value.grpcService || '' }
  if (t === 'http') {
    const tr: any = { type: 'http', path: adv.value.path || '/' }
    if (adv.value.wsHost) tr.host = [adv.value.wsHost]
    return tr
  }
  return undefined
}

function resetForm() {
  createForm.value = { tag: '', node_type: 'shadowsocks', server: '', server_port: 443 }
  ssConfig.value = { method: 'aes-256-gcm', password: '' }
  vmConfig.value = { uuid: '' }
  trConfig.value = { password: '' }
  httpConfig.value = { username: '', password: '' }
  showAdvanced.value = false
  adv.value = {
    tlsEnabled: false, sni: '', fingerprint: '', alpn: '', insecure: false,
    realityPbk: '', realitySid: '',
    transport: '', path: '/', wsHost: '', grpcService: '',
  }
}

onMounted(load)
async function load() {
  await Promise.all([store.fetchNodes(), fetchSubs()])
}
async function fetchSubs() {
  try {
    const { data } = await client.get('/subscriptions')
    subs.value = Array.isArray(data) ? data : []
  } catch {
    subs.value = []
  }
}

// Map a node to its source label: subscription name, or "Manual" for hand-added.
const subName = computed(() => Object.fromEntries(subs.value.map((s) => [s.id, s.name])))
function sourceLabel(n: ProxyNode): string {
  return n.subscription_id ? (subName.value[n.subscription_id] || (zh.value ? '订阅' : 'Subscription')) : (zh.value ? '手动添加' : 'Manual')
}

// ── Latency tiers ──
type Tier = 'fast' | 'normal' | 'high' | 'dead' | 'untested'
const tierFilter = ref<'' | Tier>('')
function tierOf(n: ProxyNode): Tier {
  if (n.latency != null) return n.latency < 200 ? 'fast' : n.latency < 500 ? 'normal' : 'high'
  return n.last_latency_test ? 'dead' : 'untested'
}
const stats = computed(() => {
  const s: Record<Tier, number> = { fast: 0, normal: 0, high: 0, dead: 0, untested: 0 }
  for (const n of store.nodes) s[tierOf(n)]++
  return s
})
const statChips = computed(() => [
  { key: '', label: t('proxies.tier.all'), cls: 'tier-all', count: store.nodes.length },
  { key: 'fast', label: t('proxies.tier.fast'), cls: 'tier-fast', count: stats.value.fast },
  { key: 'normal', label: t('proxies.tier.normal'), cls: 'tier-normal', count: stats.value.normal },
  { key: 'high', label: t('proxies.tier.high'), cls: 'tier-high', count: stats.value.high },
  { key: 'dead', label: t('proxies.tier.dead'), cls: 'tier-dead', count: stats.value.dead },
  { key: 'untested', label: t('proxies.tier.untested'), cls: 'tier-untested', count: stats.value.untested },
])
function toggleTier(k: string) { tierFilter.value = (tierFilter.value === k ? '' : k) as '' | Tier }

function dnsHint(id: string) {
  switch (store.dnsErrors.get(id)) {
    case 'empty_result': return zh.value ? 'DNS 未返回节点地址，请刷新订阅或检查专用 DNS。' : 'No node address returned. Refresh the subscription or check the node DNS settings.'
    case 'refused': return zh.value ? 'DNS 拒绝了查询，请检查该节点使用的解析器。' : 'DNS refused the lookup. Check the resolver for this node.'
    case 'timeout': return zh.value ? '节点 DNS 查询超时，请检查解析器是否可直连。' : 'DNS timed out. Check direct access to the resolver.'
    case 'missing_resolver': return zh.value ? '缺少节点解析器，请刷新订阅或补全 DNS 定义。' : 'Missing node resolver. Refresh the subscription or restore its DNS entry.'
    case 'invalid_resolver': return zh.value ? '节点 DNS 配置无效，请检查解析器是否依赖代理自身。' : 'Invalid node DNS. Check for a resolver that depends on the proxy itself.'
  }
}

function nodeSnapshot() {
  // Keep progress in the header. Send one final set of latencies rather than
  // copying every node over the NSH bridge after every individual probe.
  const inBatch = batchTotal.value > 0
  return {
    title: t('page.nodes.title'), locale: locale.value, action: t('hosts.edit'),
    rows: store.nodes.map(n => ({
      id: n.id, name: n.tag, group: protocolLabel(n.node_type),
      latency: inBatch ? toRaw(n).latency : n.latency,
      detail: (!inBatch && dnsHint(n.id)) || sourceLabel(n) + (n.enabled ? '' : zh.value ? ' · 已停用' : ' · Disabled'),
    })),
  }
}
function openNode(id: string) {
  const node = store.nodes.find(n => n.id === id)
  if (node) editNode(node)
}

// Build once on first search. Latency updates leave the searchable fields intact.
const searchable = computed(() => store.nodes.map(node => ({
  node, tag: node.tag.toLowerCase(), server: node.server.toLowerCase(),
})))
const filteredNodes = computed(() => {
  const query = search.value.toLowerCase()
  const source = filterSource.value
  const type = filterType.value
  const tier = tierFilter.value
  const matches = query ? searchable.value
    .filter(row => row.tag.includes(query) || row.server.includes(query))
    .map(row => row.node) : store.nodes
  if (!source && !type && !tier) return matches
  return matches.filter(n => {
    if (type && n.node_type !== type) return false
    if (source && (n.subscription_id || '__manual__') !== source) return false
    return !tier || tierOf(n) === tier
  })
})

const { visible: visibleNodes, moreButton, showMore } = useVisibleRows(
  filteredNodes, [search, filterType, filterSource, tierFilter],
)

const testing = reactive(new Set<string>())
const batchDone = ref(0)
const batchTotal = ref(0)
const anyTesting = computed(() => testing.size > 0 || batchTotal.value > 0)
const toast = ref('')
let active = true
let toastTimer: ReturnType<typeof setTimeout> | undefined

function notify(message: string) {
  clearTimeout(toastTimer)
  toast.value = message
  toastTimer = setTimeout(() => { toast.value = '' }, 6000)
}

async function measure(id: string) {
  testing.add(id)
  try {
    return await store.testLatency(id)
  } finally {
    testing.delete(id)
  }
}

async function testOne(node: ProxyNode) {
  if (batchTotal.value || testing.has(node.id)) return
  try {
    await measure(node.id)
  } catch {
    if (active) notify(t('proxies.test.failed'))
  }
}

async function testAllNodes() {
  if (anyTesting.value) return
  const ids = store.nodes.filter(n => n.enabled).map(n => n.id)
  if (!ids.length) return
  batchTotal.value = ids.length
  batchDone.value = 0
  let next = 0, failed = 0
  async function run() {
    while (active && next < ids.length) {
      const id = ids[next++]!
      try {
        await measure(id)
      } catch {
        failed++
      } finally {
        batchDone.value++
      }
    }
  }
  try {
    await Promise.all(Array.from({ length: Math.min(6, ids.length) }, run))
    if (active) notify(failed ? t('proxies.test.incomplete') + ' ' + failed + '/' + ids.length : t('proxies.test.complete'))
  } finally {
    batchTotal.value = 0
  }
}

onBeforeUnmount(() => {
  active = false
  clearTimeout(toastTimer)
})

function protocolLabel(t: string) {
  return { shadowsocks:'SS', vmess:'VMess', trojan:'Trojan', vless:'VLESS', hysteria2:'HY2', tuic:'TUIC', http:'HTTP', socks:'SOCKS5' }[t] || t
}
function protocolBadge(t: string) {
  return { shadowsocks:'proto-ss', vmess:'proto-vmess', trojan:'proto-trojan', vless:'proto-vless', hysteria2:'proto-hy2', tuic:'proto-tuic', http:'proto-http', socks:'proto-http' }[t] || 'proto-default'
}
function latencyColor(ms: number) {
  if (ms < 200) return 'latency-good'
  if (ms < 500) return 'latency-ok'
  return 'latency-slow'
}

async function doCreate() {
  let config: any = {}
  const type = createForm.value.node_type
  if (type === 'shadowsocks') config = { method: ssConfig.value.method, password: ssConfig.value.password }
  else if (type === 'vmess') config = { uuid: vmConfig.value.uuid, alter_id: 0, security: 'auto' }
  else if (type === 'vless') config = { uuid: vmConfig.value.uuid, flow: '', packet_encoding: 'xudp' }
  else if (type === 'trojan' || type === 'hysteria2') config = { password: trConfig.value.password }
  else if (type === 'http' || type === 'socks') config = { ...httpConfig.value }

  if (type !== 'shadowsocks' && type !== 'socks') {
    const tls = buildTls()
    if (tls) config.tls = tls
    const transport = type === 'http' ? undefined : buildTransport()
    if (transport) config.transport = transport
  }

  await store.createNode({ ...createForm.value, protocol_config: config, enabled: true })
  showCreate.value = false
  resetForm()
}

function editNode(node: ProxyNode) {
  editTarget.value = node
  editForm.value = { tag: node.tag, server: node.server, server_port: node.server_port }
}
async function doUpdate() {
  if (!editTarget.value) return
  await store.updateNode(editTarget.value.id, editForm.value)
  editTarget.value = null
}

function confirmDelete(node: ProxyNode) { deleteTarget.value = node }
async function doDelete() {
  if (!deleteTarget.value) return
  await store.deleteNode(deleteTarget.value.id)
  deleteTarget.value = null
}

async function toggleNode(node: ProxyNode) {
  await store.updateNode(node.id, { enabled: !node.enabled })
}

const inspected = ref('')
useWorkspace((ui, classic, text) => {
  const n = store.nodes.find(row => row.id === inspected.value)
  if (n) return {
    screen: 'proxy-detail', title: displayName(n.tag),
    back: ui.action('back', t('page.nodes.title'), () => { inspected.value = '' }),
    hero: {
      title: n.latency != null && n.latency > 0 ? n.latency + ' ms' : t('proxies.tier.' + tierOf(n)),
      detail: dnsHint(n.id) || toast.value || displayName(sourceLabel(n)),
      tone: testing.has(n.id) ? 'busy' : dnsHint(n.id) ? 'bad' : 'neutral',
      action: ui.action('probe:' + n.id, t('proxies.test.one'), () => testOne(n), {
        disabled: !!batchTotal.value || testing.has(n.id), primary: true,
      }),
    },
    actions: [ui.action('edit:' + n.id, t('hosts.edit'), () => { classic(); openNode(n.id) })],
    sections: [{ items: [
      { label: text('协议','Protocol'), value: protocolLabel(n.node_type) },
      ui.item('enable:' + n.id, text('启用节点','Enable node'), () => toggleNode(n).catch(() => notify(text('更新失败','Update failed'))),
        { checked: n.enabled }),
    ] }],
  }
  const batch = !!batchTotal.value
  return {
    screen: 'proxies', searchable: true, action: text('详情','Details'), subtitle: batch ? t('proxies.test.running') : toast.value,
    actions: [
      ui.action('test', t('proxies.test.all'), testAllNodes, { disabled: anyTesting.value || !store.nodes.some(n => n.enabled), primary: true }),
      ui.action('import', text('导入','Import'), () => { classic(); void openImport() }),
      ui.action('create', text('添加节点','Add node'), () => { classic(); showCreate.value = true }),
    ],
    rows: nodeSnapshot().rows.map(n => ui.row('proxy:' + n.id, displayName(n.name), () => { inspected.value = n.id },
      { group: displayName(n.group), latency: n.latency, detail: displayName(n.detail) })),
  }
})
</script>

<style scoped>
.more-nodes { display: block; margin: 1.5rem auto; }
.node-filters { display:grid; grid-template-columns:minmax(0,1fr) minmax(128px,165px) minmax(130px,200px) auto; gap:10px; margin-bottom:18px; align-items:center }
.node-list { padding:0; overflow:hidden }
.node-row { display:grid; grid-template-columns:minmax(0,1.6fr) minmax(0,.8fr) 128px 65px 128px; align-items:center; gap:15px; padding:14px 20px }
.row-title { color:var(--ink-muted); background:var(--paper-muted); font-size:.78rem; padding-block:11px }
.row-title span:last-child { text-align:right; padding-right:10px }
.node-card { border-top:1px solid var(--paper-border) }
.node-card:hover { background:var(--paper-bg) }
.node-info { display:grid; grid-template-columns:auto minmax(0,1fr); align-items:center; gap:3px 8px }
.node-tag { font-size:.89rem; font-weight:600 }
.node-endpoint { grid-column:1/-1; font-size:.76rem; color:var(--ink-muted); font-family:var(--font-mono) }
.node-dns-error { grid-column:1/-1; font-size:.8rem; color:var(--bad) }
.source-badge { color:var(--ink-secondary); font-size:.81rem }
.row-actions { display:flex; justify-content:flex-end; gap:4px }
.row-actions button { padding-inline:8px }
@media(max-width:1100px) {
  .node-row { grid-template-columns:minmax(0,1.4fr) minmax(0,.7fr) 112px 60px 120px; gap:9px; padding:11px 13px }
}
@media(max-width:760px) {
  .node-filters { grid-template-columns:1fr 1fr }
  .node-filters input,.node-filters span { grid-column:1/-1 }
  .node-list { background:none; border:0; box-shadow:none; overflow:visible }
  .node-row { grid-template-columns:minmax(0,1fr) auto; padding:15px; background:var(--paper-surface); border:1px solid var(--paper-border); border-radius:13px; margin-bottom:10px }
  .row-title { display:none }
  .node-info { grid-column:1/-1; padding-right:50px; grid-row:1 }
  .node-row .toggle { grid-column:2; grid-row:1; justify-self:end }
  .source-badge { grid-column:1/-1; grid-row:2 }
  .node-endpoint { margin-top:3px }
  .node-row .latency-group { align-items:center; gap:6px; flex-wrap:wrap }
}
.latency-value {
  font-size: 1.05rem;
  font-weight: 680;
}
.latency-unit { font-size: 0.7rem; margin-left: 0.15rem; opacity: 0.6; }
.latency-good { color: var(--ok); }
.latency-ok   { color: var(--warn); }
.latency-slow { color: var(--bad); }
.latency-untested { color: var(--ink-muted); font-size: 0.78rem; font-style: italic; }
.latency-dead { color: var(--bad); font-size: 0.82rem; font-weight: 600; }

/* Protocol badges */
.protocol-badge {
  font-family: var(--font-mono);
  font-size: 0.6rem;
  font-weight: 700;
  letter-spacing: 0.06em;
  padding: 0.15rem 0.45rem;
  border-radius: 4px;
  text-transform: uppercase;
}
.proto-ss      { background: #e8f0fe; color: #3c6ea8; }
.proto-vmess   { background: #e8f5e8; color: #4a7c4a; }
.proto-trojan  { background: #faf2e0; color: #8a6c2c; }
.proto-vless   { background: #faeceb; color: #9c4a44; }
.proto-hy2     { background: var(--paper-border); color: #6b6259; }
.proto-tuic    { background: #ecf4f7; color: #4a6c7c; }
.proto-http    { background: #edf0fb; color: #515e9b; }
.proto-default { background: #f3f0ea; color: var(--ink-muted); }

.adv-toggle { padding-left: 0; margin-bottom: 0.5rem; color: var(--accent); }
.adv-box {
  border: 1px solid var(--paper-border);
  border-radius: var(--radius-sm);
  padding: 1rem;
  background: var(--paper-bg);
  margin-bottom: 1.1rem;
}
.adv-check {
  display: flex; align-items: center; gap: 0.5rem;
  font-size: 0.82rem; color: var(--ink-secondary); margin-bottom: 0.85rem;
}
.adv-check input { width: auto; }

.seg { display: inline-flex; gap: 2px; background: var(--paper-bg); border: 1px solid var(--paper-border); border-radius: var(--radius-sm); padding: 3px; }
.seg-btn {
  background: transparent; border: none; color: var(--ink-secondary);
  font-size: 0.8rem; font-weight: 550; padding: 0.35rem 0.85rem; border-radius: calc(var(--radius-sm) - 2px); cursor: pointer;
  transition: transform 0.1s;
}
.seg-btn:active { transform: scale(0.95); }
.seg-btn.active { background: var(--paper-surface); color: var(--accent); box-shadow: var(--paper-shadow); }
.import-result { display: flex; flex-wrap: wrap; gap: 0.4rem; align-items: center; margin: 0.25rem 0 0.5rem; }

/* Latency-tier stats bar */
.stat-bar { display: flex; flex-wrap: wrap; gap: 0.5rem; margin-bottom: 1rem; }
.stat-chip {
  display: flex; align-items: baseline; gap: 0.4rem;
  background: var(--paper-surface); border: 1px solid var(--paper-border);
  border-radius: var(--radius-sm); padding: 0.4rem 0.75rem; cursor: pointer;
  transition: border-color 0.15s, box-shadow 0.15s;
}
.stat-chip:hover { border-color: var(--accent-dim); }
.stat-chip.active { border-color: var(--accent); box-shadow: 0 0 0 2px var(--accent-subtle); }
.stat-count { font-size:.93rem; font-weight:650 }
.stat-label { font-size: 0.72rem; font-weight: 600; color: var(--ink-secondary); }
.tier-fast .stat-count { color: var(--ok); }
.tier-normal .stat-count { color: var(--warn); }
.tier-high .stat-count { color: #d08a3c; }
.tier-dead .stat-count { color: var(--bad); }
.tier-untested .stat-count { color: var(--ink-muted); }
.tier-all .stat-count { color: var(--ink-primary); }

/* Inline per-node test button + spinner */
.latency-group { display:flex; align-items:center; gap: 0.5rem; }
.latency-test-btn {
  display: inline-flex; align-items: center; justify-content: center;
  width: 30px; height: 30px; padding: 0; border-radius: 6px;
  background: var(--paper-bg); border: 1px solid var(--paper-border);
  color: var(--ink-secondary); cursor: pointer; align-self: center; flex-shrink: 0;
  transition: all 0.15s;
}
.latency-test-btn:hover:not(:disabled) { border-color: var(--accent); color: var(--accent); }
.latency-test-btn:disabled { cursor: default; }
.spinner-sm {
  width: 13px; height: 13px; border-radius: 50%;
  border: 2px solid var(--accent-subtle); border-top-color: var(--accent);
  animation: spin 0.7s linear infinite;
}
@keyframes spin { to { transform: rotate(360deg); } }
</style>

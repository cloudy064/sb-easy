<template>
  <div>
    <div class="page-header flex-between">
      <div>
        <h2>{{ t('page.subscriptions.title') }}</h2>
        <p class="text-sm text-muted" style="margin-top:0.25rem">{{ t('page.subscriptions.desc') }}</p>
      </div>
      <button class="btn-primary" @click="startAdd"><Icon name="plus" :size="18"/>{{ t('subs.add') }}</button>
    </div>

    <NshList :snapshot="subscriptionSnapshot" @choose="openSubscription">
      <div v-if="store.subs.length" class="flex-between mb-4">
        <input type="search" v-model.trim="filter" :placeholder="locale === 'zh' ? '搜索订阅名称或来源' : 'Search subscriptions'" style="max-width:340px" />
        <span class="text-muted text-sm">{{ matching.length }} / {{ store.subs.length }}</span>
      </div>
      <div v-if="store.loading" class="loading-center"><div class="spinner"></div></div>
      <div v-else-if="store.subs.length === 0" class="empty-state">
        <span class="empty-icon">&infin;</span>
        <p>{{ t('subs.empty') }}</p>
      </div>

      <div v-else-if="!matching.length" class="empty-state">{{ locale === 'zh' ? '没有匹配的订阅' : 'No matching subscriptions' }}</div>
      <div v-else class="subscription-grid">
        <article v-for="sub in visible" :key="sub.id" class="card sub-card">
          <div class="sub-main">
            <div class="sub-info">
              <h3 class="sub-name">
                <span class="sub-icon"><Icon name="subs" :size="18"/></span>
                <span class="truncate">{{ sub.name }}</span>
                <span class="state" :class="{ ready:sub.enabled }">{{ sub.enabled ? (locale === 'zh' ? '已启用' : 'Enabled') : t('subs.paused') }}</span>
              </h3>
              <div class="sub-url text-xs font-mono text-muted truncate">{{ sourceOrigin(sub.url) }}</div>
              <div class="sub-meta">
                <span v-if="sub.enabled && sub.background_refresh_enabled !== false">{{ t('subs.refreshEvery') }} {{ Math.max(60, sub.refresh_interval) }}{{ t('subs.seconds') }}</span>
                <span v-else>{{ t(sub.enabled ? 'subs.schedulerDisabled' : 'subs.paused') }}</span>
                <span class="sub-sep">·</span>
                <span>{{ t('subs.lastFetched') }}: <strong>{{ sub.last_fetched_at ? formatTime(sub.last_fetched_at) : t('subs.never') }}</strong></span>
              </div>
              <div class="sub-meta" v-if="sub.enabled && sub.background_refresh_enabled !== false">
                {{ t('subs.nextRefresh') }}: {{ sub.next_refresh_at ? formatUnix(sub.next_refresh_at) : t('subs.pending') }}
              </div>
              <div class="sub-usage text-xs">
                <progress v-if="sub.usage?.total && usageBytes(sub) !== undefined"
                  :value="usageBytes(sub)" :max="sub.usage.total" :aria-label="t('subs.used')"></progress>
                {{ t('subs.used') }}: {{ formatBytes(usageBytes(sub)) }} · {{ t('subs.total') }}: {{ formatBytes(sub.usage?.total) }}
                · {{ t('subs.expires') }}: {{ sub.usage?.expire ? formatUnix(sub.usage.expire) : t('subs.unknown') }}
              </div>
              <div v-if="sub.last_error" class="text-xs sub-error" role="status">
                {{ sub.last_error }} · {{ t('subs.failureCount') }}: {{ sub.failure_count }}
                <span v-if="sub.last_attempt_at"> · {{ formatTime(sub.last_attempt_at) }}</span>
              </div>
            </div>
            <div class="sub-actions">
              <button
                class="btn-primary btn-sm"
                @click="runFetch(sub.id)"
                :disabled="fetchingId !== null"
              >
                <span v-if="fetchingId === sub.id" class="spinner" style="width:14px;height:14px;border-width:1.5px"></span>
                <span v-else>{{ t('subs.fetchNow') }}</span>
              </button>
              <button class="btn-secondary btn-sm" @click="editSub(sub)">{{ t('subs.edit') }}</button>
              <button class="btn-secondary btn-sm" @click="toggleEnabled(sub)" :disabled="saving">{{ t(sub.enabled ? 'subs.pause' : 'subs.resume') }}</button>
              <button class="btn-danger btn-sm" @click="confirmDelete(sub)">{{ t('subs.delete') }}</button>
            </div>
          </div>

          <!-- Last result preview -->
          <div v-if="sub.last_fetch_result" class="sub-result">
            <div class="sub-result-title">{{ t('subs.lastImport') }}</div>
            <div class="text-xs text-muted">{{ parseResult(sub.last_fetch_result) }}</div>
            <details v-if="resultErrors(sub.last_fetch_result).length" class="text-xs result-errors">
              <summary>{{ t('subs.compatibility') }} ({{ resultErrors(sub.last_fetch_result).length }})</summary>
              <p v-for="(reason, index) in resultErrors(sub.last_fetch_result)" :key="index">{{ reason }}</p>
            </details>
          </div>
        </article>
      </div>
      <button v-if="!store.loading && visible.length < matching.length"
        ref="moreButton" type="button" class="btn-secondary more-subs" @click="showMore">
        {{ text('显示更多订阅', 'Show more subscriptions') }} · {{ visible.length }} / {{ matching.length }}
      </button>
    </NshList>

    <!-- Fetch Result / Error -->
    <div v-if="fetchResult || fetchError || fetchTimedOut" class="modal-overlay" @click.self="closeResult">
      <div class="modal">
        <template v-if="fetchTimedOut || fetchError">
          <template v-if="fetchTimedOut">
            <h3 style="color:var(--warn)">{{ t('subs.result.timeoutTitle') }}</h3>
            <p class="text-sm text-muted">{{ t('subs.result.timeoutHint') }}</p>
          </template>
          <template v-else>
            <h3 style="color:var(--bad)">{{ t('subs.result.errorTitle') }}</h3>
            <p class="text-sm" style="color:var(--bad); word-break:break-word">{{ fetchError }}</p>
          </template>
          <div class="modal-actions"><button class="btn-primary" @click="closeResult">{{ t('subs.result.done') }}</button></div>
        </template>
        <!-- Zero nodes: reached the URL but parsed nothing (bad format / empty) -->
        <template v-else-if="fetchResult && foundCount(fetchResult) === 0">
          <h3 style="color:var(--warn)">{{ t('subs.result.zeroTitle') }}</h3>
          <p class="text-sm text-muted">{{ t('subs.result.zeroHint') }}</p>
          <div v-if="fetchResult.errors.length" class="result-errors">
            <div v-for="(e, i) in fetchResult.errors" :key="i" class="text-xs" style="color:var(--bad)">{{ e }}</div>
          </div>
          <div class="modal-actions"><button class="btn-primary" @click="closeResult">{{ t('subs.result.done') }}</button></div>
        </template>
        <!-- Success -->
        <template v-else-if="fetchResult">
          <h3>{{ t('subs.result.title') }}</h3>
          <div class="result-grid">
            <div class="result-item">
              <span class="result-num" style="color:var(--ok)">{{ fetchResult.added }}</span>
              <span class="result-label">{{ t('subs.result.added') }}</span>
            </div>
            <div class="result-item">
              <span class="result-num" style="color:var(--info)">{{ fetchResult.updated }}</span>
              <span class="result-label">{{ t('subs.result.updated') }}</span>
            </div>
            <div class="result-item">
              <span class="result-num" style="color:var(--ink-muted)">{{ foundCount(fetchResult) }}</span>
              <span class="result-label">{{ t('subs.result.found') }}</span>
            </div>
            <div class="result-item">
              <span class="result-num" style="color:var(--warn)">{{ fetchResult.skipped }}</span>
              <span class="result-label">{{ t('subs.skipped') }}</span>
            </div>
          </div>
          <p v-if="fetchResult.node_dns_count" class="text-sm">{{ nodeDnsSummary(fetchResult.node_dns_count) }}</p>
          <div v-if="fetchResult.errors.length" class="result-errors">
            <div v-for="(e, i) in fetchResult.errors" :key="i" class="text-xs" style="color:var(--bad)">{{ e }}</div>
          </div>
          <div class="modal-actions">
            <button class="btn-secondary" @click="closeResult">{{ t('subs.result.done') }}</button>
            <button class="btn-primary" @click="viewNodes">{{ t('subs.result.viewNodes') }}</button>
          </div>
        </template>
      </div>
    </div>

    <!-- Add Dialog -->
    <div v-if="showAdd" class="modal-overlay" @click.self="showAdd = false">
      <div class="modal">
        <h3>{{ t(editingId ? 'subs.edit' : 'subs.add') }}</h3>
        <form @submit.prevent="doAdd">
          <div class="form-group"><label>{{ t('subs.form.name') }}</label><input v-model="addForm.name" required :placeholder="t('subs.form.namePlaceholder')" /></div>
          <div class="form-group"><label>{{ t('subs.form.url') }}</label><input v-model="addForm.url" required :placeholder="t('subs.form.urlPlaceholder')" /></div>
          <div class="form-group"><label>{{ t('subs.form.interval') }}</label><input v-model.number="addForm.refresh_interval" type="number" min="60" required placeholder="3600" /></div>
          <p class="text-xs text-muted mb-3">{{ t('subs.form.hint') }}</p>
          <div class="modal-actions">
            <button type="button" class="btn-secondary" @click="showAdd = false">{{ t('subs.form.cancel') }}</button>
            <button type="submit" class="btn-primary" :disabled="saving">{{ t(editingId ? 'subs.save' : 'subs.form.submit') }}</button>
          </div>
        </form>
      </div>
    </div>

    <!-- Delete -->
    <div v-if="deleteTarget" class="modal-overlay" @click.self="deleteTarget = null">
      <div class="modal">
        <h3>{{ t('subs.delete.title') }} &ldquo;{{ deleteTarget.name }}&rdquo;?</h3>
        <p class="text-sm text-muted">{{ t('subs.delete.hint') }}</p>
        <div class="modal-actions">
          <button class="btn-secondary" @click="deleteTarget = null">{{ t('subs.form.cancel') }}</button>
          <button class="btn-danger" @click="doDelete">{{ t('subs.delete.confirm') }}</button>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { useWorkspace, displayName } from '../composables/workspace'
import { ref, computed } from 'vue'
import Icon from '../components/Icon.vue'
import NshList from '../components/NshList.vue'
import { useVisibleRows } from '../composables/visibleRows'
import { usePolling } from '../composables/polling'
import { useRouter } from 'vue-router'
import { useI18n } from '../composables/i18n'
import { isSubscriptionFetchTimeout, useSubscriptionsStore } from '../stores/subscriptions'
import type { Subscription, FetchResult } from '../types'

const { t, locale, text } = useI18n()
const router = useRouter()
const store = useSubscriptionsStore()

const filter = ref('')
const matching = computed(() => {
  const query = filter.value.toLowerCase()
  return query ? store.subs.filter(s => s.name.toLowerCase().includes(query) || sourceOrigin(s.url).toLowerCase().includes(query)) : store.subs
})
const { visible, moreButton, showMore } = useVisibleRows(matching, [filter], 24)

function subscriptionSnapshot() {
  return {
    title: t('page.subscriptions.title'), locale: locale.value, action: t('subs.edit'),
    rows: store.subs.map(s => ({
      id: s.id, name: s.name, group: s.enabled ? text('已启用', 'Enabled') : t('subs.paused'),
      detail: t('subs.lastFetched') + ' · ' + (s.last_fetched_at ? formatTime(s.last_fetched_at) : t('subs.never')),
    })),
  }
}
function openSubscription(id: string) {
  const sub = store.subs.find(s => s.id === id)
  if (sub) editSub(sub)
}

const showAdd = ref(false)
const editingId = ref<string | null>(null)
const saving = ref(false)
const deleteTarget = ref<Subscription | null>(null)
const fetchingId = ref<string | null>(null)
const fetchResult = ref<FetchResult | null>(null)
const fetchError = ref<string | null>(null)
const fetchTimedOut = ref(false)
const addForm = ref({ name: '', url: '', refresh_interval: 3600 })

usePolling(15_000, async (initial, signal) => {
  try {
    await store.fetchAll(!initial, signal)
  } catch (e) {
    if (initial && !signal.aborted) fetchError.value = errMessage(e)
  }
})

function sourceOrigin(url: string) {
  try { return new URL(url).origin } catch { return t('subs.form.url') }
}

function formatBytes(bytes?: number) {
  if (bytes === undefined || !Number.isFinite(bytes) || bytes < 0) return t('subs.unknown')
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB']
  let unit = 0
  while (bytes >= 1024 && unit < units.length - 1) { bytes /= 1024; ++unit }
  return `${bytes.toFixed(unit ? 1 : 0)} ${units[unit]}`
}

function usageBytes(sub: Subscription) {
  const usage = sub.usage
  return usage?.upload !== undefined && usage.download !== undefined ? usage.upload + usage.download : undefined
}

function formatUnix(seconds: number) {
  const date = new Date(seconds * 1000)
  return Number.isFinite(date.getTime()) ? date.toLocaleString() : t('subs.unknown')
}

function resultErrors(raw: string): string[] {
  try { const value = JSON.parse(raw).errors; return Array.isArray(value) ? value.filter(x => typeof x === 'string') : [] }
  catch { return [] }
}

if (router.currentRoute.value.query.add === '1') {
  startAdd()
  router.replace('/subscriptions')
}

function startAdd() {
  editingId.value = null
  addForm.value = { name: '', url: '', refresh_interval: 3600 }
  showAdd.value = true
}

function editSub(sub: Subscription) {
  editingId.value = sub.id
  addForm.value = { name: sub.name, url: sub.url, refresh_interval: Math.max(60, sub.refresh_interval) }
  showAdd.value = true
}

async function toggleEnabled(sub: Subscription) {
  saving.value = true
  try { await store.update(sub.id, { enabled: !sub.enabled }) }
  catch (e) { fetchError.value = errMessage(e) }
  finally { saving.value = false }
}

// `found` (total parsed) may be absent on older backends — fall back to add+update.
function foundCount(r: FetchResult): number {
  return r.found ?? r.added + r.updated
}

function nodeDnsSummary(count: number) {
  return text(`${count} 个节点带有专用 DNS`, `Nodes with dedicated DNS: ${count}`)
}

function parseResult(raw: string) {
  try {
    const r = JSON.parse(raw)
    const total = r.total ?? r.found ?? r.added + r.updated
    const dns = r.node_dns_count ? ` · ${nodeDnsSummary(r.node_dns_count)}` : ''
    return `${r.added} ${t('subs.sum.added')} · ${r.updated} ${t('subs.sum.updated')} · ${total} ${t('subs.sum.found')} · ${r.skipped ?? 0} ${t('subs.skipped')}${dns}`
  } catch { return raw }
}

function formatTime(ts: string) {
  const d = new Date(/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/.test(ts) ? ts.replace(' ', 'T') + 'Z' : ts)
  return isNaN(d.getTime()) ? ts : d.toLocaleString()
}

// Surface the backend error (AppError serializes as { error } ) instead of the
// old empty catch that made failures invisible.
function errMessage(e: any): string {
  return e?.response?.data?.error || e?.response?.data?.message || e?.message || String(e)
}

async function runFetch(id: string) {
  fetchingId.value = id
  closeResult()
  try {
    fetchResult.value = await store.fetchOne(id)
  } catch (e) {
    if (isSubscriptionFetchTimeout(e)) fetchTimedOut.value = true
    else fetchError.value = errMessage(e)
  } finally {
    fetchingId.value = null
  }
}

async function doAdd() {
  saving.value = true
  if (editingId.value) {
    try { await store.update(editingId.value, addForm.value); showAdd.value = false }
    catch (e) { fetchError.value = errMessage(e) }
    finally { saving.value = false }
    return
  }
  let sub: Subscription
  try {
    sub = await store.create(addForm.value)
  } catch (e) {
    fetchError.value = errMessage(e)
    return
  } finally { saving.value = false }
  showAdd.value = false
  addForm.value = { name: '', url: '', refresh_interval: 3600 }
  await runFetch(sub.id)
}

function closeResult() {
  fetchResult.value = null
  fetchError.value = null
  fetchTimedOut.value = false
}

function viewNodes() {
  closeResult()
  router.push('/proxies')
}

function confirmDelete(sub: Subscription) { deleteTarget.value = sub }
async function doDelete() {
  if (!deleteTarget.value) return
  try {
    await store.remove(deleteTarget.value.id)
  } catch (e) {
    fetchError.value = errMessage(e)
  }
  deleteTarget.value = null
}

const inspected = ref('')
useWorkspace((ui, classic) => {
  const sub = store.subs.find(row => row.id === inspected.value)
  if (sub) {
    const failed = fetchTimedOut.value || !!fetchError.value
    const result = fetchResult.value
    return {
      screen: 'subscription-detail', title: displayName(sub.name),
      back: ui.action('back', t('page.subscriptions.title'), () => { inspected.value = ''; closeResult() }),
      hero: {
        title: failed ? text('更新失败','Update failed') : fetchingId.value ? text('更新中…','Updating…') :
          result ? foundCount(result) + ' ' + t('subs.sum.found') : (sub.last_fetched_at ? formatTime(sub.last_fetched_at) : t('subs.never')),
        detail: result ? nodeDnsSummary(result.node_dns_count || 0) : t('subs.lastFetched'),
        tone: failed ? 'bad' : fetchingId.value ? 'busy' : result ? 'good' : 'neutral',
        action: ui.action('refresh:' + sub.id, t('subs.fetchNow'), () => runFetch(sub.id), { primary: true, disabled: !!fetchingId.value }),
      },
      actions: [
        ui.action('edit:' + sub.id, t('subs.edit'), () => { closeResult(); classic(); editSub(sub) }),
        ...(result || failed ? [ui.action('result', text('查看结果','View result'), classic)] : []),
        ui.action('nodes', text('查看节点','View nodes'), viewNodes),
      ],
      sections: [{ items: [
        ui.item('auto:' + sub.id, text('自动更新','Automatic updates'), () => { closeResult(); void toggleEnabled(sub) },
          { checked: sub.enabled, disabled: saving.value || !!fetchingId.value }),
        { label: text('已用流量','Usage'), value: formatBytes(usageBytes(sub)) },
        { label: text('更新间隔','Refresh interval'), value: sub.refresh_interval + ' s' },
      ] }],
    }
  }
  return {
    screen: 'subscriptions', searchable: true, action: text('详情','Details'),
    actions: [ui.action('create', text('添加订阅','Add subscription'), () => { closeResult(); classic(); startAdd() }, { primary: true })],
    rows: subscriptionSnapshot().rows.map(s => ui.row('source:' + s.id, displayName(s.name), () => {
      closeResult(); inspected.value = s.id
    }, { detail: s.detail, group: s.group, disabled: !!fetchingId.value })),
  }
})
</script>

<style scoped>
.more-subs { display:block; margin:1.5rem auto }
.subscription-grid { display:grid; grid-template-columns:repeat(auto-fill,minmax(min(100%,410px),1fr)); gap:16px }
.sub-card { padding:20px; display:flex; flex-direction:column }
.sub-main { display:flex; flex-direction:column; gap:16px; flex:1 }
.sub-name { display:flex; align-items:center; gap:10px; font-size:1rem }
.sub-icon { width:34px; height:34px; border-radius:10px; display:grid; place-items:center; color:var(--accent); background:var(--accent-subtle); flex:none }
.state { font-size:.73rem; font-weight:500; color:var(--ink-muted); background:var(--paper-bg); padding:4px 9px; border-radius:20px; flex:none; margin-left:auto }
.state.ready { background:var(--ok-bg); color:var(--ok) }
.sub-url { margin:12px 0 8px }
.sub-meta,.sub-usage { font-size:.78rem; color:var(--ink-muted); line-height:1.8 }
.sub-usage { margin-top:8px }
.sub-usage progress { display:block; width:100%; height:7px; accent-color:var(--accent); margin:12px 0 }
.sub-error { margin-top:8px; color:var(--bad); overflow-wrap:anywhere }
.sub-sep { margin:0 .4rem }
.sub-actions { display:flex; flex-wrap:wrap; gap:7px; border-top:1px solid var(--paper-border); padding-top:15px; margin-top:auto }
@media(max-width:540px) {
  .sub-card { padding:16px }
  .sub-actions { display:grid; grid-template-columns:1fr 1fr }
  .result-grid { flex-wrap:wrap; gap:1rem }
}
.sub-result {
  margin-top: 0.85rem;
  padding: 0.75rem 0.85rem;
  background: var(--paper-bg);
  border: 1px solid var(--paper-border);
  border-radius: var(--radius-sm);
}

.sub-result-title {
  font-size: 0.65rem;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--ink-muted);
  margin-bottom: 0.25rem;
}

.result-grid {
  display: flex;
  gap: 2rem;
  justify-content: center;
  margin: 1rem 0;
}
.result-item {
  text-align: center;
}
.result-num {
  font-size: 2rem;
  font-weight: 680;
  display: block;
  line-height: 1;
}
.result-label {
  font-size: 0.72rem;
  color: var(--ink-muted);
  text-transform: uppercase;
  letter-spacing: 0.04em;
}
.result-errors {
  margin-top: 0.75rem;
  padding: 0.5rem;
  background: var(--bad-bg);
  border-radius: var(--radius-sm);
}
</style>

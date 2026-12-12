<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue'
import { BridgeError, type NativeBridge } from '../lib/bridge'
import { validArchivePassword, type PreferencesSync, type PreferencesSyncParams } from '../lib/protocol'

const props = defineProps<{ bridge: NativeBridge; session: string; disabled: boolean; configured: boolean; running: boolean }>()
const emit = defineEmits<{ busy: [boolean]; active: [boolean]; applied: []; expired: [] }>()
const direction = ref<'receive' | 'send'>('receive')
const groups = ref(false), autoAdd = ref(false), consent = ref(false), password = ref('')
const active = ref(false), busy = ref(false), failure = ref(''), message = ref('')
const result = ref<PreferencesSync>()
const review = computed(() => result.value?.state === 'preview' || result.value?.state === 'overwrite' ? result.value : undefined)
let timer: ReturnType<typeof setTimeout> | undefined
let alive = true
const errors: Record<string, string> = {
  invalid_params: '请输入 12 到 1024 个 UTF-8 字节的存档密码。',
  ARCHIVE_DECRYPT_FAILED: '存档密码不匹配，或密文已损坏。请核对发送端密码。',
  ARCHIVE_PLATFORM: '远端内容不属于跨端存档。',
  ARCHIVE_INVALID: '存档格式无效或超过本机容量限制。',
  PORTABLE_CONFLICT: '订阅、节点或域名组有差异。本机内容已保留，请先核对两端设置。',
  PORTABLE_MODE: '请先在本机切换到独立模式。',
  PORTABLE_SOURCE: '发送需要本机 HTTPS 订阅或离线订阅。',
  PREFERENCES_CONFLICT: '远端已变化或删除，请重新开启并核对版本。',
  PREFERENCES_LOCAL_CONFLICT: '预览后本机内容有变，请重新开启并核对。',
  PREFERENCES_PREVIEW_EXPIRED: '本次会话已过期，请重新开启。',
  BUSY: '本机服务忙，请稍后重新开启。',
  timeout: '操作超时，结果尚未确认。请核对两端状态后再开启。',
}
function clear() {
  clearTimeout(timer)
  result.value = undefined
  password.value = ''
  consent.value = false
  active.value = false
  emit('active', false)
}
function revoke() {
  // If the page is already gone, the native idle deadline still clears the secret.
  void props.bridge.request('preferences.sync', { action: 'stop', session_id: props.session }).catch(() => {})
}
function stop() {
  const wasActive = active.value
  clear()
  if (wasActive) { message.value = '已停止。再次开启需重新输入密码。'; revoke() }
}
function visibility() { if (document.hidden) stop() }
document.addEventListener('visibilitychange', visibility)
window.addEventListener('pagehide', stop)
onBeforeUnmount(() => {
  alive = false
  document.removeEventListener('visibilitychange', visibility)
  window.removeEventListener('pagehide', stop)
  stop()
  if (busy.value) emit('busy', false)
})
function poll() {
  if (!active.value || document.hidden) return stop()
  if (props.disabled) { timer = setTimeout(poll, 3000); return }
  void run({ action: 'poll', session_id: props.session })
}
function start() {
  if (!consent.value) return
  const common = { action: 'start', session_id: props.session, password: password.value } as const
  void run(direction.value === 'send'
    ? { ...common, direction: 'send', groups: groups.value }
    : { ...common, direction: 'receive', auto_add: autoAdd.value })
}
async function run(params: PreferencesSyncParams) {
  if (!alive || document.hidden || busy.value || props.disabled) return
  clearTimeout(timer)
  active.value = true; emit('active', true)
  busy.value = true; emit('busy', true)
  failure.value = ''; message.value = ''; password.value = ''
  let applied = false
  try {
    const request = props.bridge.request('preferences.sync', params, { timeoutMs: 95000 })
    if (params.action === 'start') params.password = ''
    const value = await request
    if (!alive || !active.value) { revoke(); return }
    result.value = value
    applied = value.state === 'applied'
    if (review.value) {
      timer = setTimeout(() => { stop(); failure.value = errors.PREFERENCES_PREVIEW_EXPIRED }, 300000)
      return
    }
    message.value = value.state === 'waiting' ? '暂未收到跨端存档，正在等待发送端。'
      : value.state === 'sent' ? '已加密发送。' : value.state === 'applied' ? '已追加到本机。' : '本次检查没有需要同步的新增内容。'
    timer = setTimeout(poll, 30000)
  } catch (error) {
    if (!alive || !active.value) return
    stop()
    const code = error instanceof BridgeError ? error.code : ''
    if (code === 'PREFERENCES_AUTH_REQUIRED') emit('expired')
    failure.value = errors[code] || '无法完成同步，请检查网络连接和面板状态，核对两端内容后再开启。'
  } finally {
    busy.value = false
    if (alive) emit('busy', false)
    if (alive && applied) emit('applied')
  }
}
</script>

<template>
  <section class="portable-sync" aria-label="跨端自动同步">
    <h3>与 Android 自动同步 <span>{{ active ? (direction === 'send' ? '发送中' : '接收中') : '已关闭' }}</span></h3>
    <p class="input-hint">两端登录同一 HTTPS 面板账号，选择相反方向并输入相同的跨端存档密码。只在设置页可见时每约 30 秒检查一次。切换页面、隐藏窗口或退出会停止并清除本次密码。</p>
    <template v-if="!active">
      <fieldset :disabled="disabled || busy">
        <legend>这台电脑的角色</legend>
        <div class="actions">
          <label><input v-model="direction" type="radio" value="receive" @change="consent = false" /> 接收</label>
          <label><input v-model="direction" type="radio" value="send" @change="consent = false" /> 发送</label>
        </div>
        <template v-if="direction === 'send'">
          <p class="input-hint">发送本机 HTTPS 或离线订阅及缓存节点。现有跨端存档不同会先询问，开启后本机内容变化将自动更新该存档。其他设备修改或删除时会停止。</p>
          <label><input v-model="groups" type="checkbox" @change="consent = false" /> 带上固定出口域名组和首次导入的默认节点</label>
        </template>
        <template v-else>
          <p class="input-hint">接收需使用独立模式。首次新增和新增域名组要确认。相同记录跳过，差异冲突会停止。不会同步删除、设备凭据、进程规则或健康策略。</p>
          <label><input v-model="autoAdd" type="checkbox" @change="consent = false" /> 首次确认后允许自动追加纯订阅，连接中可能触发重连</label>
        </template>
        <label>跨端存档密码<input v-model="password" class="password" type="password" autocomplete="new-password" placeholder="12 到 1024 个 UTF-8 字节" data-testid="portable-password" /></label>
        <p v-if="password && !validArchivePassword(password)" class="input-hint">密码需要 12 到 1024 个 UTF-8 字节，不能包含空字符。一个常用汉字通常占 3 个字节。</p>
        <label><input v-model="consent" type="checkbox" data-testid="portable-consent" /> 确认仅在本次设置页会话中开启{{ direction === 'send' ? '自动发送' : '自动接收' }}</label>
        <button class="primary-button" :disabled="!consent || !validArchivePassword(password) || (direction === 'send' && !configured)" data-testid="portable-start" @click="start">开启自动{{ direction === 'send' ? '发送' : '接收' }}</button>
      </fieldset>
    </template>
    <p v-if="result?.revision" class="input-hint">跨端存档 · 版本 {{ result.revision }}</p>
    <div v-if="review" class="review">
      <strong>{{ review.state === 'preview' ? '核对本机新增内容' : '核对发送内容' }}</strong>
      <p v-if="review.state === 'overwrite'">{{ review.deleted ? '远端已删除，确认后将重新创建跨端存档。' : '确认后会替换远端的 ' + review.remote_subscriptions + ' 个订阅和 ' + review.remote_groups + ' 个域名组。' }}</p>
      <p v-if="review.subscriptions.length">订阅 · {{ review.subscriptions.join('、') }}</p>
      <p v-if="review.groups.length">域名组 · {{ review.groups.join('、') }}</p>
      <template v-if="review.state === 'preview'">
        <p v-if="review.first">首次导入将使用存档的固定默认节点，未指定时使用首个节点。</p>
        <p v-if="running">应用时可能重连，请只接收可信内容。</p>
      </template>
      <p class="input-hint">预览 5 分钟内有效，确认前会复核本机和远端内容。</p>
      <button class="primary-button" :disabled="disabled || busy" data-testid="portable-confirm" @click="run({ action: 'confirm', session_id: session, revision: review.revision })">{{ review.state === 'preview' ? '确认新增' : review.deleted ? '确认重新创建' : '确认替换跨端存档' }}</button>
    </div>
    <p v-if="failure" class="diagnostic-error" role="alert">同步已停止。{{ failure }}</p>
    <p v-else-if="busy || message" class="input-hint" role="status">{{ busy ? '正在检查跨端存档…' : message }}</p>
    <button v-if="active" class="secondary-button" :disabled="busy" data-testid="portable-stop" @click="stop">停止同步并清除密码</button>
  </section>
</template>

<style scoped>
.portable-sync { padding: 18px; margin: 18px 0 26px; border: 1px solid var(--border); border-radius: 12px; font-size: 13px; overflow-wrap: anywhere; }
.portable-sync h3 { margin: 0; display: flex; align-items: center; gap: 12px; font-size: 14px; }
.portable-sync h3 span { font-size: 12px; color: var(--secondary); }
fieldset { border: 0; padding: 0; margin: 0; min-width: 0; }
fieldset label { display: block; margin: 10px 0; }
.actions { display: flex; gap: 18px; }
.actions label { margin-bottom: 0; }
.password { display: block; width: min(100%, 380px); box-sizing: border-box; border: 1px solid var(--border); background: var(--paper); color: var(--ink); padding: 10px; border-radius: 8px; margin-top: 8px; }
.review { background: var(--accent-bg); padding: 14px; border-radius: 8px; margin: 14px 0; }
</style>

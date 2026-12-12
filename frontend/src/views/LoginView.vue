<template>
  <main class="signin">
    <div class="tools">
      <button class="icon-button" @click="toggleLocale">{{ locale === 'zh' ? 'EN' : '中' }}</button>
      <button class="icon-button" @click="toggle" :aria-label="locale === 'zh' ? '切换主题' : 'Switch theme'">
        <Icon :name="theme === 'dark' ? 'sun' : 'moon'" />
      </button>
    </div>
    <div class="login-sheet">
      <aside>
        <div class="wordmark"><img src="/sb-easy-mark.svg" width="42" height="42" alt="" />sb-easy</div>
        <img class="illustration" src="../assets/network.svg" alt="" />
        <p>{{ t('login.subtitle') }}</p>
      </aside>
      <section>
        <img class="mobile-mark" src="/sb-easy-mark.svg" width="46" height="46" alt="" />
        <h1>{{ challenge ? (locale === 'zh' ? '验证身份' : 'Verify your identity') : (locale === 'zh' ? '登录管理中心' : 'Sign in to sb-easy') }}</h1>
        <p v-if="!challenge" class="login-sub">{{ locale === 'zh' ? '管理设备、代理节点和订阅。' : 'Manage your devices, proxy nodes and subscriptions.' }}</p>
        <form @submit.prevent="doLogin" class="login-form">
          <div v-if="!challenge" class="form-group">
            <label for="username">{{ t('login.username') }}</label>
            <input
              id="username" v-model="username"
              type="text"
              placeholder="admin"
              autocomplete="username"
              class="login-input"
            />
          </div>
          <div v-if="!challenge" class="form-group">
            <label for="password">{{ t('login.password') }}</label>
            <div class="secret">
              <input id="password" v-model="password" :type="reveal ? 'text' : 'password'"
                required autocomplete="current-password" class="login-input" />
              <button type="button" class="icon-button" :aria-pressed="reveal" @click="reveal = !reveal"
                :aria-label="locale === 'zh' ? '显示密码' : 'Show password'"><Icon :name="reveal ? 'hidden' : 'eye'" /></button>
            </div>
          </div>
          <div v-if="challenge" class="form-group">
            <label for="code">{{ locale === 'zh' ? '验证码或恢复码' : 'Authenticator or recovery code' }}</label>
            <input id="code" v-model="code" autocomplete="one-time-code" required class="login-input" />
            <p class="text-sm text-muted">{{ locale === 'zh' ? '输入认证器中的六位验证码，或一个未使用的恢复码。' : 'Enter the six-digit authenticator code or an unused recovery code.' }}</p>
          </div>
          <button type="submit" class="btn-primary w-full login-btn" :disabled="loading">
            <span v-if="loading" class="spinner" style="width:16px;height:16px;border-width:1.5px"></span>
            <span v-else>{{ t('login.signin') }}</span>
          </button>
        </form>
        <button v-if="challenge" class="btn-ghost w-full" @click="challenge = ''; code = ''">{{ locale === 'zh' ? '返回登录' : 'Back to sign in' }}</button>
        <button v-if="oidcEnabled && !challenge" class="btn-secondary w-full" style="margin-top:1rem" :disabled="loading" @click="startOidc">{{ locale === 'zh' ? '使用组织账户登录' : 'Sign in with your organization' }}</button>

        <p v-if="error" role="alert" class="login-error">{{ error }}</p>
      </section>
    </div>
  </main>
</template>

<script setup lang="ts">
import { ref, onMounted } from 'vue'
import Icon from '../components/Icon.vue'
import { useTheme } from '../composables/theme'
import { useRouter } from 'vue-router'
import { useAuthStore, type LoginResult } from '../stores/auth'
import client from '../api/client'
import { useI18n } from '../composables/i18n'

const { t, locale, toggle: toggleLocale } = useI18n()
const { theme, toggle } = useTheme()
const reveal = ref(false)
const router = useRouter()
const auth = useAuthStore()
const username = ref('')
const password = ref('')
const loading = ref(false)
const error = ref('')
const challenge = ref('')
const code = ref('')
const oidcEnabled = ref(false)

function finish(data: LoginResult) {
  password.value = ''; code.value = ''
  if (data.mfa_required && data.challenge) challenge.value = data.challenge
  else if (data.token) router.replace(auth.isAdmin ? '/' : '/devices')
}
async function startOidc() {
  loading.value = true; error.value = ''
  try { const { data } = await client.post('/auth/oidc/start'); window.location.assign(data.authorization_url) }
  catch (e: any) { error.value = e.response?.data?.error || 'Sign in failed'; loading.value = false }
}
onMounted(async () => {
  const params = new URLSearchParams(window.location.search)
  const state = params.get('state'), authorizationCode = params.get('code'), providerError = params.get('error')
  if (state || authorizationCode || providerError) {
    window.history.replaceState({}, '', '/login')
    loading.value = true
    try {
      if (providerError || !state || !authorizationCode) throw new Error('Organization sign in was not completed')
      finish(await auth.completeOidc(state, authorizationCode))
    } catch (e: any) { error.value = e.response?.data?.error || e.message || 'Sign in failed' }
    finally { loading.value = false }
  }
  try { const { data } = await client.get('/auth/oidc'); oidcEnabled.value = data.enabled === true } catch { /* password login remains available */ }
})

async function doLogin() {
  error.value = ''
  loading.value = true
  try {
    finish(challenge.value ? await auth.completeMfa(challenge.value, code.value.trim()) : await auth.login(password.value, username.value || undefined))
  } catch (e: any) {
    error.value = e.response?.data?.error || 'Login failed'
  } finally {
    loading.value = false
  }
}
</script>

<style scoped>
.signin { min-height:100vh; min-height:100dvh; display:grid; place-items:center; padding:72px 24px; background:radial-gradient(ellipse at top left,var(--accent-subtle),transparent 64%),var(--paper-bg) }
.tools { display:flex; position:absolute; top:20px; right:24px; gap:5px }
.login-sheet { display:grid; grid-template-columns: .98fr 1.02fr; width:min(912px,100%); background:var(--paper-surface); border-radius:24px; box-shadow:0 26px 90px #192d5714,0 2px 8px #243e6607; overflow:hidden; border:1px solid var(--paper-border) }
aside { color:white; display:flex; flex-direction:column; background:linear-gradient(142deg,#2544d7,#4068fa 56%,#3372f7); min-height:522px; justify-content:space-between; position:relative }
.wordmark { display:flex; align-items:center; gap:12px; font-size:1.65rem; letter-spacing:-.05em; font-weight:680; padding:36px 40px 0 }
.wordmark img { border:1px solid #ffffff38; border-radius:12px }
.illustration { display:block; width:100%; mask-image:linear-gradient(transparent,#000 16%,#000 86%,transparent) }
aside p { padding:0 40px 35px; color:#e4edff; font-size:.95rem }
section { align-self:center; padding:48px clamp(30px,5vw,65px) }
h1 { font-size:1.62rem; letter-spacing:-.03em }
.mobile-mark { display:none }
.login-sub { margin-top:8px; font-size:.86rem; color:var(--ink-muted) }
form { margin:30px 0 0 }
.form-group input { padding:12px; font-size:.95rem }
.secret { position:relative }
.secret .icon-button { position:absolute; right:6px; top:5px }
.secret input#password { padding-right:46px }
.login-btn { margin-top:8px; padding:13px; font-weight:600 }
.login-error { color:var(--bad); background:var(--bad-bg); border-radius:9px; margin-top:14px; padding:10px 13px; font-size:.8rem; overflow-wrap:anywhere }
@media(max-width:740px) {
  .signin { padding-inline:16px }
  aside { display:none }
  .login-sheet { grid-template-columns:100%; max-width:430px }
  .mobile-mark { display:block; margin-bottom:20px }
  section { padding:32px 24px }
  .form-group input { font-size:1rem }
}
</style>

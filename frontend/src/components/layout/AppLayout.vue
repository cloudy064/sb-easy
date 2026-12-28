<template>
  <div>
  <div v-if="workspace" class="workspace">
    <div class="workspace-bar">
      <strong>{{ text('管理中心', 'Control center') }}</strong>
      <button class="btn-ghost btn-sm" @click="showSearch">{{ searchLabel }}</button>
      <button class="btn-ghost btn-sm" @click="classic">{{ text('经典界面', 'Classic view') }}</button>
    </div>
    <div ref="frame" class="workspace-frame"></div>
  </div>
  <div v-show="!workspace" class="shell" :class="{ compact }">
    <aside id="navigation" class="sidebar" :class="{ open }" :aria-label="zh ? '主导航' : 'Main navigation'">
      <div class="brand">
        <img src="/sb-easy-mark.svg" alt="" width="35" height="35" />
        <strong>sb-easy</strong>
        <button class="icon-button mobile-only" @click="open = false" :aria-label="zh ? '收起菜单' : 'Close menu'"><Icon name="close" /></button>
      </div>
      <nav>
        <section v-for="group in sections" :key="group.label">
          <h2>{{ group.label }}</h2>
          <RouterLink v-for="item in group.items" :key="item.path" :to="item.path" :title="item.label"
            class="nav-item" :class="{ active: current?.path === item.path }" @click="open = false">
            <Icon :name="item.icon" /><span>{{ item.label }}</span>
          </RouterLink>
        </section>
      </nav>
      <footer>
        <RouterLink class="account" to="/security" :title="zh ? '账户安全' : 'Account security'" @click="open = false">
          <span class="initial">{{ auth.username.slice(0,1).toUpperCase() || 'U' }}</span>
          <span class="account-info"><b class="truncate">{{ auth.username }}</b><small>{{ role }}</small></span>
        </RouterLink>
        <button class="icon-button" @click="logout" :title="t('action.signout')" :aria-label="t('action.signout')"><Icon name="logout" :size="18" /></button>
      </footer>
    </aside>
    <div class="scrim" v-if="open" @click="open = false"></div>
    <div class="work-area">
      <header class="toolbar">
        <button class="icon-button mobile-only" @click="open = true" :aria-label="zh ? '打开菜单' : 'Open menu'" :aria-expanded="open" aria-controls="navigation"><Icon name="menu" /></button>
        <button class="icon-button desktop-only" @click="compact = !compact" :aria-label="zh ? '切换边栏' : 'Toggle sidebar'" :aria-expanded="!compact"><Icon name="panel" /></button>
        <span class="desktop-only crumb">{{ zh ? '管理中心' : 'Control center' }} <Icon name="next" :size="14" /></span>
        <strong class="truncate">{{ current?.label }}</strong>
        <div class="spacer"></div>
        <button v-if="available" class="btn-ghost btn-sm" @click="workspace = true">{{ text('工作台', 'Workspace') }}</button>
        <button class="find" :aria-label="searchLabel" @click="showSearch">
          <Icon name="search" :size="17" /><span>{{ searchLabel }}</span><kbd>{{ shortcut }}</kbd>
        </button>
        <button class="icon-button lang" @click="toggleLocale" :title="zh ? 'English' : '简体中文'">{{ zh ? 'EN' : '中' }}</button>
        <button class="icon-button" @click="toggle" :aria-label="zh ? '切换主题' : 'Switch theme'">
          <Icon :name="theme === 'dark' ? 'sun' : 'moon'" />
        </button>
      </header>
      <main ref="scrollArea" class="main-content">
        <div class="page-body"><RouterView :key="route.path" /></div>
      </main>
    </div>
  </div>
    <dialog ref="finder" class="finder" :aria-label="searchLabel" @click.self="finder?.close()">
      <div class="finder-inner">
        <label><Icon name="search" /><input ref="searchField" v-model="query" :placeholder="searchLabel"
          @keydown.enter.prevent="selectMatch" @keydown.down.prevent="move(1)" @keydown.up.prevent="move(-1)" />
          <button class="btn-ghost btn-sm" @click="finder?.close()">Esc</button>
        </label>
        <div class="matches">
          <RouterLink v-for="(item,i) in matches" :key="item.path" class="nav-item" :class="{active:i === cursor}"
            :to="item.path" @click="finder?.close()"><Icon :name="item.icon"/>{{ item.label }}</RouterLink>
          <p v-if="!matches.length">{{ zh ? '没有找到匹配的页面' : 'No matching pages' }}</p>
        </div>
      </div>
    </dialog>
  </div>
</template>

<script setup lang="ts">
import { inject, ref, watch, computed, onMounted, onBeforeUnmount, nextTick } from 'vue'
import { provideWorkspace } from '../../composables/workspace'
import { createWorkspace, mountWorkspace } from '../../../../shared/web/workspace'
import { useRoute, useRouter } from 'vue-router'
import Icon from '../Icon.vue'
import { useAlertNotifications } from '../../stores/alertNotifications'
import { useAuthStore } from '../../stores/auth'
import { useTheme } from '../../composables/theme'
import { useI18n } from '../../composables/i18n'

const auth = useAuthStore()
const route = useRoute()
const router = useRouter()
const alerts = useAlertNotifications()
watch(() => auth.username, alerts.restore, { immediate: true })
watch(() => alerts.enabled && auth.username, (enabled, _, cleanup) => {
  if (enabled) cleanup(alerts.start(() => void router.push('/observability')))
}, { immediate: true })
onMounted(() => window.addEventListener('storage', alerts.restore))
onBeforeUnmount(() => window.removeEventListener('storage', alerts.restore))
const { theme, toggle } = useTheme()
const { t, text, locale, toggle: toggleLocale } = useI18n()
const zh = computed(() => locale.value === 'zh')
const role = computed(() => zh.value ? ({ admin:'管理员', operator:'操作员', viewer:'只读用户' }[auth.role] || auth.role) : auth.role)
const open = ref(false)
const compact = ref(false)
const scrollArea = ref<HTMLElement>()
const sections = computed(() => {
  function link(path: string, icon: string, label: string) { return { path, icon, label } }
  const common = [link('/downloads','download',t('nav.downloads')), link('/security','shield',text('账户安全','Account security'))]
  const devices = link('/devices','devices',text('设备管理','Devices'))
  return [
    { label:text('工作台','Workspace'), items:auth.isAdmin ? [
      link('/','overview',text('网络概览','Overview')), devices,
      link('/observability','chart',text('统计与告警','Analytics & alerts')),
    ] : [devices] },
    { label:text('网络配置','Network'), items:auth.isAdmin ? [
      link('/proxies','nodes',text('代理节点','Proxy nodes')),
      link('/subscriptions','subs',text('订阅管理','Subscriptions')),
      link('/profiles','profile',text('配置文件','Profiles')),
      link('/proxy-users','key',text('代理用户','Proxy users')),
    ] : [] },
    { label:text('系统','System'), items:auth.isAdmin ? [
      link('/server-logs','logs',t('nav.serverlogs')), link('/users','users',text('用户管理','Users')),
      ...common, link('/settings','settings',text('系统设置','Settings')),
    ] : common },
  ].filter(group => group.items.length)
})
const links = computed(() => sections.value.flatMap(group => group.items))
const current = computed(() => links.value.find(link => route.path === link.path || route.path.startsWith(link.path + '/')))
watch(() => route.path, () => { open.value = false; scrollArea.value?.scrollTo(0,0) })

const finder = ref<HTMLDialogElement>()
const searchField = ref<HTMLInputElement>()
const query = ref('')
const cursor = ref(0)
const searchLabel = computed(() => zh.value ? '搜索页面' : 'Find a page')
const shortcut = /Mac|iPhone|iPad/.test(navigator.platform) ? '⌘ K' : 'Ctrl K'
const matches = computed(() => links.value.filter(link =>
  (link.label + ' ' + link.path).toLowerCase().includes(query.value.toLowerCase().trim())
))
watch(query, () => { cursor.value = 0 })
function showSearch() {
  open.value = false
  query.value = ''
  cursor.value = 0
  finder.value?.showModal()
  searchField.value?.focus()
}
function move(delta: number) {
  const n = matches.value.length
  if (!n) return
  cursor.value = (cursor.value + n + delta) % n
  nextTick(() => finder.value?.querySelector('.active')?.scrollIntoView({ block:'nearest' }))
}
function selectMatch() {
  const selected = matches.value[cursor.value]
  if (selected) { finder.value?.close(); router.push(selected.path) }
}
function keydown(e: KeyboardEvent) {
  if (e.key === 'Escape') open.value = false
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault()
    if (!document.querySelector('.modal-overlay')) showSearch()
  }
}
onMounted(() => window.addEventListener('keydown', keydown))
onBeforeUnmount(() => window.removeEventListener('keydown', keydown))
async function logout() {
  try { await auth.logout(); router.push('/login') }
  catch { window.alert(zh.value ? '注销失败，请检查连接后重试。' : 'Sign out failed. Check the connection and retry.') }
}

const available = ref(!!import.meta.env.SB_EASY_NSH)
const workspace = ref(available.value && !inject('classicAtStartup', false))
const frame = ref<HTMLElement>()
const more = ref(false)
const registered = provideWorkspace(workspace)
const render = createWorkspace()
function classic() { workspace.value = false; more.value = false }
watch(() => route.path, () => { more.value = false })
watch(() => route.query.add, value => { if (value === '1') classic() }, { immediate: true })
function navigate(path: string) {
  more.value = false
  void router.push(path)
}
const view = computed(() => render(more.value ? 'more' : route.path, ui => {
  const shortcuts = auth.isAdmin ? ['/', '/devices', '/proxies', '/subscriptions', '/observability'] : ['/devices','/downloads','/security']
  const labels = auth.isAdmin
    ? [text('概览','Home'), text('设备','Devices'), text('节点','Nodes'), text('订阅','Sources'), text('告警','Alerts')]
    : [text('设备','Devices'), text('下载','Downloads'), text('安全','Security')]
  const tabs = shortcuts.map((path, n) => ui.action('tab:' + path, labels[n], () => navigate(path)))
  const other = ui.action('more', text('更多','More'), () => { more.value = !more.value })
  const selected = tabs[shortcuts.indexOf(current.value?.path || '')]
  const page = current.value && registered.value?.path === route.path && !more.value
    ? registered.value.render(ui, classic, text)
    : {
        screen: 'tools', title: text('管理中心','Control center'), subtitle: role.value,
        sections: [
          ...sections.value.map(group => ({ title: group.label, items: group.items.map(link =>
            ui.item('page:' + link.path, link.label, () => navigate(link.path))) })),
          { title: text('偏好设置','Preferences'), items: [
            ui.item('locale', text('语言','Language'), toggleLocale, { value: text('简体中文','English') }),
            ui.item('theme', text('深色模式','Dark mode'), toggle, { checked: theme.value === 'dark' }),
            ui.item('logout', t('action.signout'), logout, { danger: true }),
          ] },
        ],
      }
  return { ...page, mode: 'workspace', title: page.title || current.value?.label || 'sb-easy',
    locale: locale.value, rows: page.rows || [], tabs: [...tabs, other],
    active: more.value || !selected ? other.id : selected.id }
}))
watch(frame, (element, _, cleanup) => {
  if (!element) return
  const host = mountWorkspace(element, () => view.value, () => { available.value = false; classic() }, { onFind: showSearch })
  const stop = watch(view, host.update)
  cleanup(() => { stop(); host.destroy() })
}, { flush: 'post' })
</script>

<style scoped>
.workspace { display:flex; flex-direction:column; height:100vh; height:100dvh }
.workspace-bar { display:flex; align-items:center; gap:6px; padding:6px 14px; background:var(--paper-surface); border-bottom:1px solid var(--paper-border) }
.workspace-bar strong { margin-right:auto }
.workspace-frame { flex:1; min-height:0 }
.shell { display:flex; height:100vh; height:100dvh; overflow:hidden }
.sidebar,.work-area { display:flex; flex-direction:column; min-height:0; min-width:0 }
.sidebar { flex:0 0 226px; background:var(--paper-surface); border-right:1px solid var(--paper-border) }
.brand,.toolbar,footer,.account,.nav-item,.crumb,.finder label { display:flex; align-items:center }
.brand { min-height:74px; padding:0 24px; gap:11px }
.brand strong { font-size:1.36rem; font-weight:730; letter-spacing:-.045em }
.brand button { margin-left:auto }
nav { overflow-y:auto; scrollbar-width:thin; padding:10px 14px 18px; flex:1 }
nav section+section { margin-top:23px }
nav h2 { padding:0 13px 8px; font-size:.7rem; letter-spacing:.08em; font-weight:550; color:var(--ink-muted); text-transform:uppercase }
.nav-item { height:41px; gap:13px; margin:2px 0; padding:0 13px; color:var(--ink-secondary); border-radius:9px; font-size:.87rem; font-weight:500 }
.nav-item:hover,.account:hover { background:var(--paper-bg); color:var(--ink-primary) }
.nav-item.active { background:var(--accent-subtle); color:var(--accent); font-weight:650 }
footer { border-top:1px solid var(--paper-border); padding:13px 14px; justify-content:space-between; gap:5px }
.account { flex:1; gap:10px; color:inherit; padding:6px; border-radius:10px; min-width:0 }
.account-info { min-width:0; display:grid }
.account-info b { font-size:.855rem; font-weight:600 }
.account-info small { color:var(--ink-muted); font-size:.72rem; text-transform:capitalize }
.initial { display:grid; place-items:center; background:var(--accent-subtle); color:var(--accent); width:35px; height:35px; border-radius:50%; font-size:.95rem; font-weight:650; flex:none }
.work-area { flex:1 }
.toolbar { background:var(--paper-surface); border-bottom:1px solid var(--paper-border); min-height:65px; gap:7px; padding:0 clamp(16px,2.3vw,40px) }
.crumb { gap:10px; margin:0 3px 0 5px; color:var(--ink-muted); font-size:.83rem }
.toolbar strong { font-weight:550; font-size:.85rem }
.spacer { flex:1 }
.lang { font-weight:620 }
.find { font-size:.8rem; padding:7px 9px 7px 12px; min-width:200px; gap:9px; border:1px solid var(--paper-border); background:var(--paper-bg); color:var(--ink-muted); margin-right:8px }
kbd { margin-left:auto; background:var(--paper-surface); padding:0 6px; border-radius:5px; font:12px/19px var(--font); border:1px solid var(--paper-border) }
.finder { background:transparent; border:0; margin:12vh auto auto; width:min(460px,92vw); border-radius:16px; color:var(--ink-primary); box-shadow:0 20px 80px #09163242 }
.finder::backdrop { background:#0f22495c; backdrop-filter:blur(4px) }
.finder-inner { background:var(--paper-surface); padding:12px }
.finder label { border-bottom:1px solid var(--paper-border); padding:2px 5px 10px; color:var(--ink-muted) }
.finder label input { flex:1; border:none; box-shadow:none; font-size:1rem }
.matches { max-height:48vh; overflow:auto; margin-top:8px }
.matches p { padding:18px; text-align:center; color:var(--ink-muted) }
.main-content { flex:1; overflow:auto; min-height:0 }
.page-body { padding:clamp(20px,2.4vw,38px); max-width:1640px; margin-inline:auto }
.mobile-only { display:none }
@media (min-width:901px) {
  .compact .sidebar { flex-basis:74px }
  .compact .nav-item span,.compact .account-info,.compact .brand strong,.compact nav h2 { display:none }
  .compact .brand,.compact .nav-item,.compact footer { justify-content:center; padding-inline:0 }
  .compact footer { flex-direction:column }
}
@media (max-width:900px) {
  .desktop-only { display:none }
  .mobile-only { display:inline-flex }
  .sidebar { position:fixed; inset:0 auto 0 0; z-index:101; width:248px; visibility:hidden; transform:translateX(-100%); transition:transform .2s,visibility .2s }
  .sidebar.open { transform:none; visibility:visible }
  .scrim { position:fixed; inset:0; background:#0c1a364d; z-index:100; backdrop-filter:blur(2px) }
  .toolbar { min-height:57px; padding:0 12px }
}
@media (max-width:600px) {
  .toolbar { gap:2px }
  .find { padding:9px; min-width:0; margin:0; background:transparent; border:none; color:var(--ink-secondary) }
  .find span,kbd { display:none }
  .page-body { padding:19px 15px 32px }
}
</style>

<script lang="ts">
  import { provideWorkspace } from './workspace'
  import { createWorkspace, mountWorkspace } from '../../shared/web/workspace'
  import { onDestroy } from 'svelte'
  import { api, ApiError } from './lib/api'
  import type { AgentStatus } from './lib/types'
  import Brand from './Brand.svelte'
  import Icon, { type IconName } from './Icon.svelte'
  import Overview from './Overview.svelte'

  export let status: AgentStatus
  export let onSessionExpired: () => void

  const pages = [
    { id: 'overview', title: '运行概览', short: '概览', icon: 'overview' },
    { id: 'proxies', title: '代理策略', short: '代理', icon: 'switch' },
    { id: 'test', title: '网络诊断', short: '诊断', icon: 'route' },
    { id: 'settings', title: '设备设置', short: '设置', icon: 'settings' },
    { id: 'config', title: '运行配置', short: '配置', icon: 'config' },
  ] as const satisfies readonly { id: string; title: string; short: string; icon: IconName }[]

  type Page = typeof pages[number]['id']
  let page: Page = 'overview'
  let changed = false
  let leaving = false
  let toast = ''
  let toastTimer: number
  let error = ''
  let firstVisit = true
  $: title = pages.find(item => item.id === page)?.title

  function notify(message: string) {
    clearTimeout(toastTimer)
    toast = message
    toastTimer = window.setTimeout(() => { toast = '' }, 3000)
  }
  onDestroy(() => clearTimeout(toastTimer))

  function confirmLeave() {
    return !changed || window.confirm('当前修改还未保存，确定要离开吗？')
  }
  function navigate(next: Page) {
    if (next === page || !confirmLeave()) return
    changed = false
    firstVisit = false
    $render = undefined
    page = next
    error = ''
    toast = ''
    window.scrollTo(0, 0)
  }
  function beforeUnload(event: BeforeUnloadEvent) {
    if (!changed) return
    event.preventDefault()
    event.returnValue = true
  }
  function handleError(reason: unknown) {
    if (reason instanceof ApiError && reason.status === 401) onSessionExpired()
    else error = reason instanceof Error ? reason.message : '请求失败，请重试'
  }
  async function logout() {
    if (leaving || !confirmLeave()) return
    leaving = true
    try {
      await api('/api/logout', { method: 'POST' })
      onSessionExpired()
    } catch (e) { handleError(e) } finally { leaving = false }
  }

  const { visible, classic, render } = provideWorkspace()
  let available = !!import.meta.env.SB_EASY_NSH
  const workspacePages = [
    { id: 'overview', label: '总览' }, { id: 'proxies', label: '代理' },
    { id: 'config', label: '路由' }, { id: 'test', label: '诊断' }, { id: 'settings', label: '设置' },
  ] as const
  const build = createWorkspace()
  $: view = $visible ? build(page, ui => {
    const tabs = workspacePages.map(item => ui.action('page:' + item.id, item.label, () => navigate(item.id)))
    const content = $render?.(ui) ?? { screen: page, subtitle: '正在加载…' }
    return {
      mode: 'workspace', title: title || '本地控制台', locale: 'zh', rows: [],
      tabs, active: tabs[workspacePages.findIndex(item => item.id === page)].id,
      ...content,
    }
  }) : undefined

  function attach(node: HTMLElement, data: NonNullable<typeof view>) {
    let current = data
    const host = mountWorkspace(node, () => current, () => { available = false; classic() })
    return {
      update(next: typeof data) { current = next; host.update() },
      destroy: host.destroy,
    }
  }
</script>

<svelte:window on:beforeunload={beforeUnload} />

{#if view}
  <section class="nsh-console">
    <div class="nsh-bar">
      <strong>本地控制台</strong>
      <button class="quiet" on:click={classic}>经典界面</button>
      <button class="quiet" disabled={leaving} on:click={logout}>退出</button>
    </div>
    {#if error}<p role="alert" class="error">操作未完成，请在经典界面查看详情。</p>{/if}
    <div class="nsh-frame" use:attach={view}></div>
  </section>
{/if}

<div hidden={$visible}>
<aside class="sidebar">
  <Brand/>
  <nav aria-label="本地控制台">
    {#each pages as item, index}
      {#if index === 0 || index === 3}<div class="nav-label">{index === 0 ? '网络管理' : '设备管理'}</div>{/if}
      <button class:active={page === item.id} aria-current={page === item.id ? 'page' : undefined} on:click={() => navigate(item.id)}>
        <Icon name={item.icon}/><span class="full">{item.title}</span><span class="short">{item.short}</span>
      </button>
    {/each}
  </nav>
  <div class="sidebar-foot">
    <div class="icon-box"><Icon name="device"/></div>
    <div><b>本地设备</b><small>Agent{status.version ? ' v' + status.version : ''}</small></div>
  </div>
</aside>

<main class="workspace">
  <header class="topbar">
    <div class="breadcrumb"><span>本地控制台</span><Icon name="next" size={14}/><h1>{title}</h1></div>
    <div class="mobile-brand"><Brand/></div>
    {#if available}<button class="quiet" on:click={() => visible.set(true)}>工作台</button>{/if}
    <button class="quiet logout" disabled={leaving} on:click={logout}><Icon name="logout" size={17}/>退出登录</button>
  </header>

  <div class="content">
    {#if error}<p role="alert" class="error">{error}</p>{/if}
    {#if page === 'overview'}
      <Overview {status} {firstVisit} {navigate} {notify} {onSessionExpired}/>
    {:else if page === 'proxies'}
      {#await import('./Proxies.svelte')}
        <div class="loading" role="status">正在加载…</div>
      {:then panel}
        <svelte:component this={panel.default} {notify} {onSessionExpired}/>
      {:catch}
        <p class="error" role="alert">页面加载失败，请刷新后重试。</p>
      {/await}
    {:else if page === 'test'}
      {#await import('./RouteTest.svelte')}
        <div class="loading" role="status">正在加载…</div>
      {:then panel}
        <svelte:component this={panel.default} {navigate} {onSessionExpired}/>
      {:catch}
        <p class="error" role="alert">页面加载失败，请刷新后重试。</p>
      {/await}
    {:else if page === 'settings'}
      {#await import('./DeviceSettings.svelte')}
        <div class="loading" role="status">正在加载…</div>
      {:then panel}
        <svelte:component this={panel.default} bind:changed {notify} {onSessionExpired}/>
      {:catch}
        <p class="error" role="alert">页面加载失败，请刷新后重试。</p>
      {/await}
    {:else}
      {#await import('./ConfigSync.svelte')}
        <div class="loading" role="status">正在加载…</div>
      {:then panel}
        <svelte:component this={panel.default} bind:changed {onSessionExpired}/>
      {:catch}
        <p class="error" role="alert">页面加载失败，请刷新后重试。</p>
      {/await}
    {/if}
  </div>
</main>
</div>

{#if toast}<div class="toast" role="status"><Icon name="check"/>{toast}</div>{/if}

<style>
  .nsh-console { height:100vh; height:100dvh; display:flex; flex-direction:column }
  .nsh-bar { display:flex; align-items:center; padding:4px 14px; background:white; border-bottom:1px solid var(--line) }
  .nsh-bar strong { margin-right:auto }
  .nsh-bar button { padding:6px 8px }
  .nsh-frame { flex:1; min-height:0 }
</style>

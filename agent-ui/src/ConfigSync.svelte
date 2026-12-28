<script lang="ts">
  import { useWorkspace } from './workspace'
  const { publish, classic } = useWorkspace()
  import { onMount } from 'svelte'
  import { api, ApiError, parseObject } from './lib/api'
  import Icon from './Icon.svelte'
  export let onSessionExpired: () => void
  interface State {
    base_version: number
    patch_version: number
    local_version: number
    patch: Record<string, unknown>
    agent_settings: Record<string, unknown>
    server_patch: Record<string, unknown>
    server_agent_settings: Record<string, unknown>
    config: Record<string, unknown>
    pending: boolean
    conflict: boolean
    last_error?: string
  }
  let state: State | null = null
  let latest: State | null = null
  let draft = '{}'
  let settings = '{}'
  let busy = false
  let error = ''
  export let changed = false
  let runtime: Record<string, unknown> | null = null
  let runtimeError = ''
  let loadingRuntime = false

  async function loadRuntime() {
    if (loadingRuntime) return
    loadingRuntime = true
    runtimeError = ''
    try {
      runtime = await api<Record<string, unknown>>('/api/config')
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) onSessionExpired()
      else runtimeError = e instanceof Error ? e.message : '无法加载运行配置'
    } finally { loadingRuntime = false }
  }

  async function load() {
    if (busy) return
    busy = true
    error = ''
    try {
      const next = await api<State>('/api/config-state')
      if (changed && state && (next.base_version !== state.base_version || next.patch_version !== state.patch_version || next.local_version !== state.local_version)) {
        latest = next
      } else {
        state = next
        latest = null
      }
      if (!changed) {
        draft = JSON.stringify(next.patch, null, 2)
        settings = JSON.stringify(next.agent_settings, null, 2)
      }
    } catch (e) { handleError(e) } finally { busy = false }
  }
  function handleError(e: unknown) {
    if (e instanceof ApiError && e.status === 401) onSessionExpired()
    error = e instanceof Error ? e.message : '配置同步失败'
  }
  async function save(resolve?: 'use_server' | 'retry_local') {
    if (!state || busy) return
    busy = true
    error = ''
    try {
      const next = await api<State>('/api/config-state', { method: 'PUT', body: JSON.stringify({
        base_version: state.base_version, patch_version: state.patch_version, local_version: state.local_version,
        patch: resolve === 'use_server' ? state.server_patch : parseObject(draft),
        agent_settings: resolve === 'use_server' ? state.server_agent_settings : parseObject(settings),
        ...(resolve ? { resolve } : {}),
      }) })
      state = next
      latest = null
      changed = false
      draft = JSON.stringify(next.patch, null, 2)
      settings = JSON.stringify(next.agent_settings, null, 2)
    } catch (e) { handleError(e) } finally { busy = false }
  }
  function reset() { draft = '{}'; settings = '{}'; changed = true }
  function reviewLatest() { if (latest) { state = latest; latest = null } }
  function useLatest() {
    if (!latest) return
    state = latest
    latest = null
    draft = JSON.stringify(state.patch, null, 2)
    settings = JSON.stringify(state.agent_settings, null, 2)
    changed = false
  }
  onMount(() => { void load() })

  $: publish(ui => ({
    screen: 'routing', subtitle: changed ? '有尚未保存的修改' : '运行配置',
    hero: {
      title: error ? '请求失败' : latest ? '有新的配置需要核对' : state?.conflict ? '存在冲突' :
        state?.pending ? '待同步' : state?.base_version ? '已同步' : '等待同步',
      tone: error || state?.conflict ? 'bad' : busy || state?.pending ? 'busy' : state?.base_version ? 'good' : 'neutral',
      detail: state?.last_error || error ? '请在经典界面查看详情' : undefined,
      action: ui.action('check', '检查更新', load, { disabled: busy }),
    },
    stats: state ? [
      { label: '基础版本', value: String(state.base_version) },
      { label: '设备版本', value: String(state.patch_version) },
      { label: '本地版本', value: String(state.local_version) },
    ] : [],
    actions: [
      ui.action('edit', '配置编辑与冲突处理', classic, { disabled: busy }),
      ui.action('runtime', '读取运行配置', () => { classic(); void loadRuntime() }, { disabled: loadingRuntime }),
    ],
  }))
</script>

<section class="stack config">
  <article class="card">
    <div class="row wrap">
      <h2><Icon name="layers"/>基础配置与设备差异</h2>
      <button class="secondary" disabled={busy} on:click={load}><Icon name="refresh" size={16}/>检查更新</button>
    </div>
    <p>未覆盖的字段会跟随管理中心的默认配置更新。</p>
    {#if state}
      <div class="sync-state">
        <span class="badge" class:warning={state.conflict || state.pending} class:success={!!state.base_version && !state.conflict && !state.pending}>
          {!state.base_version ? '等待首次同步' : state.conflict ? '存在冲突' : state.pending ? '等待同步' : '已同步'}
        </span>
        <span>基础版本 {state.base_version}</span><span>设备版本 {state.patch_version}</span>
        {#if changed}<span>已编辑</span>{/if}
      </div>
      {#if state.last_error}<p class="error" role="alert">{state.last_error}</p>{/if}
      <label>设备差异（JSON 对象）
        <textarea bind:value={draft} on:input={() => changed = true} disabled={busy} rows="9" spellcheck="false"></textarea>
      </label>
      <p>填写 null 删除字段，移除字段则恢复继承。数组会整体替换。</p>
      <details>
        <summary>设备运行设置</summary>
        <textarea aria-label="设备运行设置" bind:value={settings} on:input={() => changed = true} disabled={busy} rows="8" spellcheck="false"></textarea>
      </details>
      <div class="actions">
        <button class="primary" disabled={busy || !state.base_version || state.conflict || !!latest} on:click={() => save()}>保存并等待同步</button>
        <button class="secondary" disabled={busy} on:click={reset}>恢复默认草稿</button>
      </div>
      {#if latest}
        <p class="notice">编辑期间配置已有更新，当前草稿已保留。请核对最新版本后继续。</p>
        <pre>{JSON.stringify({ patch: latest.patch, agent_settings: latest.agent_settings }, null, 2)}</pre>
        <div class="actions"><button class="secondary" on:click={reviewLatest}>已核对，继续编辑草稿</button><button class="secondary" on:click={useLatest}>载入最新版本</button></div>
      {:else if state.conflict}
        <p class="notice">管理中心配置已有更新。核对下面的版本后，可以保留当前草稿重试，或采用服务器版本。</p>
        <pre>{JSON.stringify({ patch: state.server_patch, agent_settings: state.server_agent_settings }, null, 2)}</pre>
        <div class="actions"><button class="primary" disabled={busy} on:click={() => save('retry_local')}>已核对，提交当前草稿</button><button class="secondary" disabled={busy} on:click={() => save('use_server')}>采用服务器版本</button></div>
      {/if}
    {:else if busy}
      <div class="loading"><div class="spinner"></div>正在读取同步状态…</div>
    {/if}
    {#if error}<p class="error" role="alert">{error}</p>{/if}
    <p>同步成功表示管理中心已保存。实际应用情况请查看运行概览。</p>
  </article>
  <article class="card">
    <div class="row wrap">
      <h2><Icon name="code"/>当前运行配置</h2>
      <button class="secondary" disabled={loadingRuntime} on:click={loadRuntime}>{loadingRuntime ? '读取中…' : runtime ? '重新读取' : '查看配置'}</button>
    </div>
    {#if runtimeError}<p class="error" role="alert">{runtimeError}</p>{/if}
    {#if runtime}
      <p>{Array.isArray(runtime.outbounds) ? runtime.outbounds.length : 0} 个出站</p>
      <pre>{JSON.stringify(runtime, null, 2)}</pre>
    {:else}<p>按需读取本机 sing-box 正在使用的配置。</p>{/if}
  </article>
</section>

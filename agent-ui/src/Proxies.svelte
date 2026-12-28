<script lang="ts">
  import { useWorkspace } from './workspace'
  import { displayName } from '../../shared/web/workspace'
  const { publish, visible } = useWorkspace()
  import { onMount } from 'svelte'
  import { api, ApiError } from './lib/api'
  import type { ProxyPayload } from './lib/types'
  import { indexGroups, latestDelay, proxySnapshot } from './lib/proxyList'
  import CompactNodes from './CompactNodes.svelte'
  import Icon from './Icon.svelte'

  export let onSessionExpired: () => void
  export let notify: (message: string) => void

  const available = import.meta.env.SB_EASY_NSH
  const preference = 'sb-easy-compact-nodes'
  function preferred() {
    try { return available && localStorage.getItem(preference) === '1' }
    catch { return false }
  }
  let compact = preferred()
  $: if (available) {
    try { localStorage.setItem(preference, compact ? '1' : '0') }
    catch { /* Storage may be disabled. */ }
  }
  let failed = false
  let payload: ProxyPayload = {}
  let loading = false
  let error = ''
  let selected = ''
  let search = ''
  let switching = ''
  let limit = 48
  const controller = new AbortController()

  $: proxies = payload.proxies ?? {}
  $: filterGroups = indexGroups(proxies)
  $: query = compact || $visible ? '' : search.trim().toLowerCase()
  $: matches = filterGroups(query)
  $: active = matches.find(item => item.name === selected) ?? matches[0]
  $: manual = active?.group.type?.toLowerCase() === 'selector'

  function toggleCompact() {
    if (active) selected = active.name
    compact = !compact
    failed = false
  }
  function fallback() {
    compact = false
    failed = true
  }
  function handleError(e: unknown) {
    if (e instanceof ApiError && e.status === 401) onSessionExpired()
    else if (!controller.signal.aborted) error = e instanceof Error ? e.message : '请求失败，请重试'
  }

  async function load() {
    loading = true
    error = ''
    try {
      payload = await api<ProxyPayload>('/api/proxies', { signal: controller.signal })
    } catch (e) { handleError(e) } finally { loading = false }
  }

  async function selectNode(group: string, name: string) {
    if (loading || switching || payload.error || !manual || controller.signal.aborted ||
        group !== active?.name || !name || name === active.group.now || !active.group.all.includes(name)) return
    switching = name
    error = ''
    try {
      const result = await api<{ live?: boolean; error?: string }>('/api/proxies', {
        method: 'PUT', body: JSON.stringify({ group, name }),
      })
      if (controller.signal.aborted) return
      if (result.live === false) {
        error = '已保存选择，暂未切换运行中的节点。' + (result.error ?? '')
        return
      }
      notify('已切换到 ' + name)
      await load()
    } catch (e) { handleError(e) } finally { switching = '' }
  }

  onMount(() => {
    void load()
    return () => controller.abort()
  })

  let choosingGroup = false
  function chooseGroup(name: string) {
    selected = name
    limit = 48
    choosingGroup = false
  }
  $: publish(ui => {
    const busy = loading || !!switching
    const subtitle = error || payload.error ? '无法更新实时代理，请在经典界面查看详情' : loading ? '正在加载…' : '代理策略'
    if (choosingGroup || !active) {
      const rows = matches.map(m => ui.row('group:' + m.name, displayName(m.name), () => chooseGroup(m.name), { detail: displayName(m.group.now), group: displayName(m.group.type), disabled: busy }))
      return {
        screen: 'proxy-groups', title: '策略组', subtitle, action: '查看', rows, searchable: true,
        actions: [ui.action('load', '刷新', load, { disabled: busy })],
        selected: rows[matches.indexOf(active)]?.id, empty: '暂无策略组',
      }
    }
    const group = active.name
    const snapshot = proxySnapshot(group, active.group, proxies, !manual || !!payload.error || busy)
    const rows = snapshot.rows.map(r => ui.row(JSON.stringify([group, r.id]), displayName(r.name), () => selectNode(group, r.id), {
      group: displayName(r.group), latency: r.latency, disabled: r.disabled,
    }))
    return {
      screen: 'proxies', title: displayName(group, '代理策略'), subtitle,
      hero: { title: displayName(active.group.now, '尚未选择'), detail: manual ? '手动选择' : '自动策略',
        tone: error || payload.error ? 'bad' : busy ? 'busy' : 'neutral',
        action: ui.action('groups', '切换策略组', () => { choosingGroup = true }, { disabled: busy }) },
      actions: [ui.action('load', '刷新', load, { disabled: busy })],
      rows, selected: rows[snapshot.rows.findIndex(r => r.id === snapshot.selected)]?.id, action: snapshot.action, searchable: true,
    }
  })
</script>

{#if !$visible}
<section class="stack">
  <div class="row wrap proxy-heading">
    <div><h2>策略组与节点</h2><p>选择一个策略组，查看或切换它使用的节点。</p></div>
    {#if available}
      <button class="secondary" aria-pressed={compact} on:click={toggleCompact}>
        {compact ? '返回标准列表' : 'NSH 紧凑视图'}
      </button>
    {/if}
    <button class="secondary" disabled={loading || !!switching} on:click={load}><Icon name="refresh" size={16}/>刷新</button>
  </div>
  {#if failed}<p class="notice" role="status">紧凑视图加载失败，已恢复标准列表。</p>{/if}
  {#if !compact}
    <label class="field">
      <Icon name="search"/>
      <input type="search" bind:value={search} on:input={() => limit = 48} aria-label="搜索策略组、节点或协议" placeholder="搜索策略组、节点或协议"/>
    </label>
  {/if}
  {#if error}<p class="error" role="alert">{error}</p>{/if}
  {#if payload.error}<p class="notice" role="status">无法获取实时状态，当前仅显示配置快照。{payload.error}</p>{/if}
  {#if loading && !matches.length && !query}
    <div class="loading"><div class="spinner"></div>正在读取代理策略…</div>
  {:else if active}
    <div class="groups">
      <div class="group-list card">
        <h3>策略组 <small>{matches.length}</small></h3>
        {#each matches as item (item.name)}
          <button class:active={active.name === item.name} aria-pressed={active.name === item.name} disabled={!!switching}
            on:click={() => { selected = item.name; limit = 48 }}>
            <span><b>{item.name}</b><small>{item.group.now || '尚未选择'}</small></span>
            <span>{item.nodes.length}</span>
          </button>
        {/each}
      </div>
      <article class="card">
        <div class="group-heading">
          <h2>{active.name}</h2>
          <span class="badge">{manual ? '手动选择' : '自动策略'} · {active.group.type ?? '未知类型'}</span>
        </div>
        <p>{payload.error ? '配置默认值' : '当前节点'} · {active.group.now || '尚未选择'}</p>
        {#if compact}
          {#key active.name}
            {@const group = active.name}
            <CompactNodes snapshot={proxySnapshot(group, active.group, proxies, !manual || !!payload.error || !!switching || loading)}
              select={name => selectNode(group, name)} {fallback}/>
          {/key}
        {:else}
          <div class="proxy-grid">
            {#each active.nodes.slice(0, limit) as name}
              {@const delay = latestDelay(proxies[name])}
              {@const current = active.group.now === name}
              <button class="node" class:current aria-pressed={current}
                disabled={!manual || current || !!payload.error || !!switching || loading}
                on:click={() => selectNode(active.name, name)}>
                <span><b>{name}</b>
                  {#if switching === name}<span class="spinner"></span>
                  {:else if current}<span class="check"><Icon name="check" size={13}/></span>{/if}
                </span>
                <small>{proxies[name]?.type ?? '未知协议'}
                  <span class:good={delay !== null && delay < 200} class:medium={delay !== null && delay >= 200 && delay < 500} class:bad={delay !== null && delay >= 500}>{delay === null ? '—' : delay + ' ms'}</span>
                </small>
              </button>
            {:else}
              <p>该策略组中没有节点。</p>
            {/each}
          </div>
          {#if active.nodes.length > limit}<button class="secondary more" on:click={() => limit += 48}>显示更多节点</button>{/if}
        {/if}
      </article>
    </div>
  {:else if !error}
    <p class="card empty">{query ? '没有匹配的策略组或节点' : '本机暂无策略组'}</p>
  {/if}
</section>
{/if}

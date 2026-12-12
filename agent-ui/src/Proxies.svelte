<script lang="ts">
  import { onMount } from 'svelte'
  import { api, ApiError } from './lib/api'
  import type { ClashProxy, ProxyPayload } from './lib/types'
  import Icon from './Icon.svelte'

  export let onSessionExpired: () => void
  export let notify: (message: string) => void

  type Group = ClashProxy & { all: string[] }
  let payload: ProxyPayload = {}
  let loading = false
  let error = ''
  let selected = ''
  let search = ''
  let switching = ''
  let limit = 48
  const controller = new AbortController()

  $: proxies = payload.proxies ?? {}
  $: groups = Object.entries(proxies).filter((entry): entry is [string, Group] => Array.isArray(entry[1]?.all))
  $: query = search.trim().toLowerCase()
  $: matches = groups.map(([name, group]) => {
    const nodes = !query || (name + ' ' + group.type).toLowerCase().includes(query)
      ? group.all
      : group.all.filter(node => (node + ' ' + proxies[node]?.type).toLowerCase().includes(query))
    return { name, group, nodes }
  }).filter(item => !query || item.nodes.length)
  $: active = matches.find(item => item.name === selected) ?? matches[0]
  $: manual = active?.group.type?.toLowerCase() === 'selector'

  function latestDelay(proxy?: ClashProxy) {
    const history = proxy?.history ?? []
    const delay = Number(history[history.length - 1]?.delay)
    return Number.isFinite(delay) && delay > 0 ? Math.round(delay) : null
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
    if (loading || switching || !manual || payload.error) return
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
</script>

<section class="stack">
  <div class="row wrap proxy-heading">
    <div><h2>策略组与节点</h2><p>选择一个策略组，查看或切换它使用的节点。</p></div>
    <button class="secondary" disabled={loading || !!switching} on:click={load}><Icon name="refresh" size={16}/>刷新</button>
  </div>
  <label class="field">
    <Icon name="search"/>
    <input type="search" bind:value={search} on:input={() => limit = 48} aria-label="搜索策略组、节点或协议" placeholder="搜索策略组、节点或协议"/>
  </label>
  {#if error}<p class="error" role="alert">{error}</p>{/if}
  {#if payload.error}<p class="notice" role="status">无法获取实时状态，当前仅显示配置快照。{payload.error}</p>{/if}
  {#if loading && !groups.length}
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
      </article>
    </div>
  {:else if !error}
    <p class="card empty">{query ? '没有匹配的策略组或节点' : '本机暂无策略组'}</p>
  {/if}
</section>

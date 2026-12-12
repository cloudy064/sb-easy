<script lang="ts">
  import { onDestroy } from 'svelte'
  import { api, ApiError } from './lib/api'
  import { diagnosis, type SiteCheck } from './lib/diagnosis'
  import { accepted, probeGroups, rank, targetUrl } from './lib/siteComparison'
  import type { ProxyPayload } from './lib/types'

  export let input: string
  export let onSessionExpired: () => void
  export let onChange: () => void
  export let locked = false
  export let diagnosing = false

  let groups: ReturnType<typeof probeGroups> = []
  let groupName = ''
  let page = 0
  const size = 12
  let samples = new Map<string, SiteCheck[]>()
  let completed = new Set<string>()
  let currentRun: AbortController | null = null
  let error = '', note = '', pending = '', restore = ''
  let switching = false
  let restoring = false
  let progress = 0
  $: active = groups.find(g => g.name === groupName)
  $: nodes = active?.nodes.slice(page * size, (page+1)*size) ?? []
  $: results = rank(samples).filter(row => completed.has(row.name))
  $: winner = results[0]?.ok && !currentRun && !error && progress === nodes.length ? results[0].name : ''
  onDestroy(() => currentRun?.abort())

  function reset() {
    samples = new Map()
    pending = error = note = ''
    restoring = false
    progress = 0
  }

  function problem(e: unknown) {
    if (e instanceof ApiError && e.status === 401) onSessionExpired()
    else error = e instanceof TypeError ? '请检查网址或本地服务连接。' : e instanceof Error ? e.message : '测试失败，请重试。'
  }

  function target() {
    const url = targetUrl(input)
    if (url.protocol !== 'https:' || url.port) throw new Error('对比测试仅支持默认端口的 HTTPS 网站。')
    return url.href
  }

  async function live(signal: AbortSignal) {
    const payload = await api<ProxyPayload>('/api/proxies', { signal })
    if (payload.error) throw new Error('无法获取实时状态，请检查代理服务。')
    return probeGroups(payload)
  }

  async function load() {
    if (currentRun) return
    const ctrl = currentRun = new AbortController()
    reset()
    restore = ''
    groups = []
    page = 0
    try {
      target()
      groups = await live(ctrl.signal)
      groupName = groups.find(g => g.manual)?.name ?? groups[0]?.name ?? ''
      if (!groupName) note = '没有可单独测试的代理节点，请检查策略组和服务状态。'
    } catch (e) { if (!ctrl.signal.aborted) problem(e) }
    finally { currentRun = null }
  }

  async function compare() {
    if (!active || currentRun) return
    const ctrl = currentRun = new AbortController()
    const signal = ctrl.signal
    const queue = [...nodes]
    completed = new Set()
    error = note = pending = ''
    progress = 0
    try {
      const url = target()
      async function worker() {
        while (queue.length && !signal.aborted) {
          const name = queue.shift()!
          const result = await api<SiteCheck>('/api/proxies/probe', {
            method:'POST', signal, body:JSON.stringify({ group:groupName, name, url }),
          })
          if (signal.aborted) return
          if (!Number.isFinite(result.elapsed_ms) || (!result.status && !result.error))
            throw new Error('未取得有效测试结果，请检查本机 Agent 版本。')
          samples.set(name, [...(samples.get(name) ?? []).slice(-9), result])
          completed.add(name)
          samples = samples
          progress++
        }
      }
      await Promise.all(Array.from({ length:Math.min(3,queue.length) },worker))
      if (!signal.aborted && !rank(samples).some(r => r.ok)) note = '本页没有返回 2xx 的节点，未推荐切换。'
    } catch (e) {
      if (signal.aborted) note = '已停止。以下为已完成的测试记录。'
      else { ctrl.abort(); problem(e) }
    } finally { currentRun = null }
  }

  async function change(name: string) {
    if (currentRun || diagnosing || !active?.manual || name !== pending) return
    const previous = active.current
    const ctrl = currentRun = new AbortController()
    const signal = ctrl.signal
    switching = locked = true
    error = note = pending = ''
    try {
      const url = target()
      const fresh = await live(signal)
      const group = fresh.find(g => g.name === groupName)
      if (!group?.manual || group.current !== previous || !(restoring ? group.members : group.nodes).includes(name))
        throw new Error('分组或当前出口已变化，请刷新分组并重新测试。')
      const response = await api<{live?:boolean}>('/api/proxies', {
        method:'PUT', signal, body:JSON.stringify({group:groupName,name}),
      })
      onChange()
      if (response.live === false) throw new Error('已保存选择，运行中的出口暂未切换。请稍后刷新核对。')
      groups = fresh.map(g => g === group ? {...g,current:name} : g)
      restore = previous && group.members.includes(previous) ? previous : ''
      note = '已切换到 ' + name + '，正在按实际路由复测…'
      const route = await api<{outbound?:string;chains?:string[];site?:SiteCheck}>('/api/route-test', {
        method:'POST', signal, body:JSON.stringify({ url, probe_site:true }),
      })
      const used = route.outbound === name || route.chains?.includes(name)
      note = !used ? '已修改此组，但未确认网站走该节点，请检查分流规则。'
        : route.site && accepted(route.site) ? '已确认实际出口为 ' + name + '，网站正常响应。'
        : '出口已切换。' + diagnosis(route.site)
    } catch (e) { if (!signal.aborted) { note = ''; problem(e) } }
    finally { currentRun = null; switching = locked = false }
  }
</script>

<article class="card compare">
  <div class="row wrap">
    <h2>对比候选节点</h2>
    <button class="secondary" disabled={!!currentRun} on:click={load}>{active ? '刷新分组' : '选择分组'}</button>
  </div>
  <p>用上方 HTTPS 网址逐个测试本组代理。只发送 HEAD 请求，忽略查询参数和跳转。测试期间保持当前出口。</p>
  {#if active}
    <div class="controls">
      <label>策略组
        <select bind:value={groupName} disabled={!!currentRun} on:change={() => { reset(); restore=''; page=0 }}>
          {#each groups as group}<option value={group.name}>{group.name} · {group.nodes.length} 个节点</option>{/each}
        </select>
      </label>
      {#if currentRun && !switching}
        <button class="secondary" on:click={() => currentRun?.abort()}>停止 · {progress}/{nodes.length}</button>
      {:else}
        <button class="primary" on:click={compare} disabled={!!currentRun}>{results.length ? '再次测试' : '开始对比'} · {nodes.length} 个</button>
      {/if}
    </div>
    <div class="row wrap">
      <span>当前 · {active.current || '未知'}{active.manual ? '' : '（自动组，仅比较）'}</span>
      {#if active.nodes.length > size}
        <div class="pager">
          <button class="secondary" disabled={!!currentRun || page === 0} on:click={() => {reset(); page--}}>上一页</button>
          <small>{page+1} / {Math.ceil(active.nodes.length/size)}</small>
          <button class="secondary" disabled={!!currentRun || (page+1)*size >= active.nodes.length} on:click={() => {reset(); page++}}>下一页</button>
        </div>
      {/if}
    </div>
    {#if results.length}
      <div class="scores">
        {#each results as row (row.name)}
          <div class="score" class:best={winner===row.name}>
            <div>
              <b>{row.name}</b>
              {#if winner === row.name}<span class="badge success">本页推荐</span>{/if}
              <small class:good={row.ok}>{row.last.status ? 'HTTP '+row.last.status : diagnosis(row.last)} · {row.last.elapsed_ms} ms</small>
              {#if !row.ok && row.last.status}<small>{diagnosis(row.last)}</small>{/if}
            </div>
            <div class="numbers"><strong>{row.score} 分</strong><small>成功 {row.successes}/{row.count}</small></div>
            {#if active.manual && row.name !== active.current && row.ok}
              <button class="secondary" disabled={!!currentRun || !!error || progress !== nodes.length} on:click={() => {restoring=false; pending=row.name}}>选用</button>
            {/if}
          </div>
        {/each}
      </div>
      <small>按本页最近 10 次的 2xx 成功率、平均耗时和波动评分。只推荐本轮正常响应的节点，样本少时可重复测试。换网址、翻页或离开后清空。</small>
    {/if}
    {#if restore && !currentRun && !pending}
      <button class="secondary" on:click={() => {restoring=true; pending=restore}}>恢复原节点 · {restore}</button>
    {/if}
    {#if pending}
      <div class="notice">
        <p>确认将「{active.name}」从「{active.current}」切换到「{pending}」并复测？此选择会保存并同步。</p>
        <div class="pager">
          <button class="primary" disabled={diagnosing} on:click={() => change(pending)}>确认切换</button>
          <button class="secondary" on:click={() => pending=''}>取消</button>
        </div>
      </div>
    {/if}
  {/if}
  {#if note}<p role="status" class="notice">{note}</p>{/if}
  {#if error}<p role="alert" class="error">{error}</p>{/if}
</article>

<style>
  .compare { display:grid; gap:14px; overflow-wrap:anywhere; }
  .controls { display:grid; grid-template-columns:minmax(0,1fr) auto; gap:12px; align-items:end; }
  select { color:var(--ink); background:white; min-width:0; font:inherit; border:1px solid var(--line); border-radius:9px; padding:11px; }
  .score,.pager { display:flex; align-items:center; gap:12px; }
  .pager { flex-wrap:wrap; }
  .score { padding:14px; border-bottom:1px solid var(--line); }
  .score.best { background:#eef9f4; border-radius:10px; border:1px solid #c3ebda; }
  .score > div:first-child { flex:1; min-width:0; }
  .numbers { text-align:right; }
  .score small { display:block; margin-top:4px; }
  .badge { margin-left:6px; }
  .notice,.error { margin:0; }
  .notice .pager { margin-top:12px; }
  @media(max-width:530px) {
    .controls { grid-template-columns:minmax(0,1fr); }
    .score { gap:7px; padding:10px 4px; }
    .score button { padding:8px; }
    .score.best { padding-inline:8px; }
  }
</style>

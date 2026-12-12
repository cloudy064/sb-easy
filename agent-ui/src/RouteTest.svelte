<script lang="ts">
  import Icon from './Icon.svelte'
  import { api, ApiError } from './lib/api'

  export let onSessionExpired: () => void

  interface RouteResult {
    host: string
    port: number
    outbound: string
    kind: 'direct' | 'proxy' | 'block' | 'unknown'
    rule: string
    rule_payload: string
    chains: string[]
  }

  const kinds = { direct: '直连', proxy: '代理', block: '拦截', unknown: '未知' }
  let url = 'https://www.example.com/'
  let busy = false
  let error = ''
  let result: RouteResult | null = null

  async function test() {
    if (busy) return
    busy = true
    result = null
    error = ''
    try {
      result = await api<RouteResult>('/api/route-test', { method: 'POST', body: JSON.stringify({ url: url.trim() }) })
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) onSessionExpired()
      else error = e instanceof Error ? e.message : '路由测试失败'
    } finally { busy = false }
  }
</script>

<section class="stack route">
  <article class="card">
    <h2><Icon name="route"/>路由测试</h2>
    <p>使用本机代理向目标建立一次短连接，查看实际命中的规则和出站节点。</p>
    <form class="query" on:submit|preventDefault={test}>
      <label class="field"><Icon name="globe"/><input aria-label="目标网址" bind:value={url} placeholder="https://www.example.com/" disabled={busy} required /></label>
      <button class="primary" disabled={busy}>{busy ? '测试中…' : '开始测试'}<Icon name="arrow" size={17}/></button>
    </form>
    {#if error}<p class="error" role="alert">{error}</p>{/if}
  </article>
  <article class="card result" aria-live="polite">
    {#if result}
      <div class="row"><h2>测试结果</h2><span class="badge">{kinds[result.kind] ?? '未知'}</span></div>
      <dl>
        <div><dt>目标地址</dt><dd>{result.host}:{result.port}</dd></div>
        <div><dt>命中规则</dt><dd>{result.rule || '—'} {result.rule_payload ?? ''}</dd></div>
        <div><dt>最终出站</dt><dd>{result.outbound || '—'}</dd></div>
        <div><dt>选择链</dt><dd>{result.chains?.join(' ← ') || '—'}</dd></div>
      </dl>
      <details><summary>查看原始结果</summary><pre>{JSON.stringify(result, null, 2)}</pre></details>
    {:else if busy}<div class="loading"><div class="spinner"></div>正在检查实际路由…</div>
    {:else}<div class="empty"><Icon name="route" size={30}/><p>输入网址并开始测试，结果会显示在这里。</p></div>{/if}
  </article>
</section>

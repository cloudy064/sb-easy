<script lang="ts">
  import { useWorkspace } from './workspace'
  const { publish, classic } = useWorkspace()
  import { onDestroy } from 'svelte'
  import SiteComparison from './SiteComparison.svelte'
  import { targetUrl } from './lib/siteComparison'
  import Icon from './Icon.svelte'
  import { api, ApiError } from './lib/api'
  import { diagnosis, type SiteCheck } from './lib/diagnosis'
  import type { AgentStatus } from './lib/types'

  export let onSessionExpired: () => void
  export let navigate: (page: 'proxies' | 'config') => void

  interface RouteResult {
    host: string
    port: number
    outbound?: string
    kind: 'direct' | 'proxy' | 'block' | 'unknown'
    rule?: string
    rule_payload?: string
    chains?: string[]
    site?: SiteCheck
  }
  const kinds = { direct: '直连', proxy: '代理', block: '拦截', unknown: '未确认' }
  const controller = new AbortController()
  const signal = controller.signal
  onDestroy(() => controller.abort())
  let url = 'https://www.example.com/'
  let busy = false
  let switching = false
  let error = ''
  let status: AgentStatus | null = null
  let result: RouteResult | null = null

  async function test() {
    if (busy || switching) return
    busy = true
    result = null
    status = null
    error = ''
    try {
      const target = targetUrl(url)
      status = await api<AgentStatus>('/api/status', { signal })
      if (status.running === false) return
      result = await api<RouteResult>('/api/route-test', {
        method: 'POST', signal, body: JSON.stringify({ url: target.href, probe_site: true }),
      })
    } catch (e) {
      if (signal.aborted) return
      if (e instanceof ApiError && e.status === 401) onSessionExpired()
      else error = e instanceof TypeError ? '请检查网址和本地服务连接。' : e instanceof Error ? e.message : '诊断失败'
    } finally { busy = false }
  }

  $: publish(ui => ({
    screen: 'tools', subtitle: '检查本机路由与网站可达性',
    hero: {
      title: busy ? '检查中…' : error ? '诊断失败' : status?.running === false ? '代理服务已停止' :
        result ? '路由 · ' + kinds[result.kind] : '网络诊断',
      detail: result ? diagnosis(result.site) : url === 'https://www.example.com/' ? 'www.example.com' : '自定义目标，详情请在经典界面核对',
      tone: busy ? 'busy' : error || result?.site?.error ? 'bad' : result?.site?.status ? 'good' : 'neutral',
      action: ui.action('test', '一键诊断', test, { primary: true, disabled: busy || switching || !url.trim() }),
    },
    stats: result?.site ? [
      { label: 'HTTP 状态', value: String(result.site.status || '—') },
      { label: '耗时', value: result.site.elapsed_ms + ' ms' },
    ] : [],
    actions: [
      ui.action('url', '更改网址与对比测试', classic),
      ui.action('proxies', '查看代理策略', () => navigate('proxies')),
      ...(status?.config_sync?.conflict ? [ui.action('config', '核对配置', () => navigate('config'))] : []),
    ],
  }))
</script>

<section class="stack route">
  <article class="card">
    <h2><Icon name="route"/>网络诊断</h2>
    <p>检查本机服务和实际路由，再通过本机代理单独发送 HEAD 请求，查看网站是否回应。不会携带登录信息或查询参数，也不会跟随跳转。</p>
    <form class="query" on:submit|preventDefault={test}>
      <label class="field"><Icon name="globe"/><input aria-label="目标网址" bind:value={url} placeholder="https://www.example.com/" disabled={busy || switching} on:input={() => {status=null;result=null;error=""}} /></label>
      <button class="primary" disabled={busy || switching || !url.trim()}>{busy ? '检查中…' : '一键诊断'}<Icon name="arrow" size={17}/></button>
    </form>
    {#if error}<p class="error" role="alert">{error}</p>{/if}
  </article>
  <article class="card result" aria-live="polite">
    {#if status}
      <div class="row"><h2>检查结果</h2><span class="badge">{result ? kinds[result.kind] : '本机'}</span></div>
      <dl>
        <div><dt>代理服务</dt><dd>{status.running == null ? '状态未知' : status.running ? '运行中' : '已停止'}</dd></div>
        {#if status.config_sync}<div><dt>配置同步</dt><dd>{status.config_sync.conflict ? '有冲突，请核对配置' : status.config_sync.pending ? '本机有待提交的修改' : '无待提交修改'}</dd></div>{/if}
        {#if result}
          <div><dt>目标地址</dt><dd>{result.host} · {result.port}</dd></div>
          <div><dt>命中规则</dt><dd>{result.rule || '未取得规则'} {result.rule_payload ?? ''}</dd></div>
          <div><dt>实际出口</dt><dd>{result.outbound || '未取得路由记录'}</dd></div>
          {#if result.chains?.length}<div><dt>选择链</dt><dd>{result.chains.join(' ← ')}</dd></div>{/if}
          {#if result.site}<div><dt>网站响应</dt><dd>{result.site.status ? 'HTTP ' + result.site.status : '未收到响应'} · {result.site.elapsed_ms} ms</dd></div>{/if}
        {/if}
      </dl>
      {#if result}
        <p>{diagnosis(result.site)}</p>
        <button class="secondary" on:click={() => navigate('proxies')}>查看代理策略</button>
      {:else if status.running === false}
        <p>请先启动代理服务，再检查网站。</p>
      {/if}
      {#if status.config_sync?.conflict}<button class="secondary" on:click={() => navigate('config')}>核对配置</button>{/if}
    {/if}
    {#if busy}<div class="loading"><div class="spinner"></div>正在检查服务、路由和网站响应…</div>
    {:else if !status}<div class="empty"><Icon name="route" size={30}/><p>输入你遇到问题的网址，查看连接结果。</p></div>{/if}
  </article>
  {#key url}
    <SiteComparison input={url} diagnosing={busy} {onSessionExpired} bind:locked={switching} onChange={() => { status=null; result=null }} />
  {/key}
</section>

<style>
  .result .secondary { margin-top: 14px; margin-right: 8px; }
</style>

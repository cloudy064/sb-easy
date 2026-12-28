<script lang="ts">
  import { useWorkspace } from './workspace'
  import { tick } from 'svelte'
  const { publish, classic } = useWorkspace()
  import { onMount } from 'svelte'
  import Icon from './Icon.svelte'
  import Relay from './Relay.svelte'
  import { api, ApiError } from './lib/api'
  import type { AgentStatus } from './lib/types'

  export let status: AgentStatus
  export let firstVisit: boolean
  export let navigate: (page: 'proxies' | 'test' | 'config') => void
  export let notify: (message: string) => void
  export let onSessionExpired: () => void

  const actions = [
    { id: 'refresh', name: '拉取配置', note: '从管理中心获取最新配置', icon: 'sync' },
    { id: 'reload', name: '重新加载', note: '让内核重新读取运行配置', icon: 'reload' },
    { id: 'restart', name: '重启服务', note: '当前设备的代理连接会暂时中断', icon: 'power' },
  ] as const
  const controller = new AbortController()
  let refreshing = false
  let refreshError = ''
  let actionError = ''
  let actionBusy = ''
  let restartDialog: HTMLDialogElement

  $: telemetry = status.telemetry?.available ? status.telemetry : null
  $: sync = status.config_sync
  $: syncLabel = sync?.conflict ? '存在冲突' : sync?.pending ? '待同步' : sync?.base_version ? '已同步' : '等待同步'
  $: mode = status.singbox_mode === 'embedded' ? '内嵌内核' : status.singbox_mode === 'external' ? '外部内核' : ''
  $: metrics = [
    { label: '实时下载', icon: 'download', value: formatBytes(telemetry?.down, true) },
    { label: '实时上传', icon: 'upload', value: formatBytes(telemetry?.up, true) },
    { label: '活跃连接', icon: 'link', value: [telemetry?.conn_count?.toLocaleString() ?? '—', ''] },
    { label: '累计流量', icon: 'traffic', value: formatBytes(telemetry ? (telemetry.up_total ?? 0) + (telemetry.down_total ?? 0) : undefined) },
  ] as const

  function formatBytes(value?: number, rate = false) {
    if (value == null || !Number.isFinite(value)) return ['—', '']
    const units = ['B', 'KB', 'MB', 'GB', 'TB']
    let n = Math.max(0, value)
    let index = 0
    while (n >= 1024 && index < units.length - 1) {
      n /= 1024
      index++
    }
    return [n.toFixed(index ? 1 : 0), units[index] + (rate ? '/s' : '')]
  }

  function formatDate(value?: string | null, timeOnly = false) {
    if (!value || Number.isNaN(Date.parse(value))) return '—'
    const date = new Date(value)
    return timeOnly ? date.toLocaleTimeString('zh-CN') : date.toLocaleString('zh-CN')
  }

  function centerAddress(value?: string) {
    if (!value) return '尚未配置管理中心'
    try { return new URL(value.includes('://') ? value : 'https://' + value).host } catch { return '地址不可用' }
  }

  async function refresh() {
    if (refreshing) return
    refreshing = true
    try {
      status = await api<AgentStatus>('/api/status', { signal: controller.signal })
      refreshError = ''
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) onSessionExpired()
      else if (!controller.signal.aborted) refreshError = '暂时无法读取本机状态，以下显示上一次的数据。'
    } finally { refreshing = false }
  }

  async function runAction(action: typeof actions[number]) {
    if (actionBusy) return
    actionBusy = action.id
    actionError = ''
    try {
      await api('/api/actions/' + action.id, { method: 'POST' })
      notify(action.name + '已加入执行队列')
      await refresh()
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) onSessionExpired()
      else actionError = e instanceof Error ? e.message : '操作失败'
    } finally { actionBusy = '' }
  }

  onMount(() => {
    const whenVisible = () => { if (!document.hidden) void refresh() }
    if (!firstVisit) whenVisible()
    const timer = window.setInterval(whenVisible, 10_000)
    document.addEventListener('visibilitychange', whenVisible)
    return () => {
      controller.abort()
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange', whenVisible)
    }
  })

  $: publish(ui => ({
    screen: 'home', subtitle: mode,
    hero: {
      title: refreshError || status.running == null ? '代理状态待确认' : status.running ? '代理服务运行中' : '代理服务已停止',
      detail: actionError || status.last_error ? '操作未完成，请在经典界面查看详情' : syncLabel + ' · ' + formatDate(status.last_cycle),
      tone: refreshError || actionError || status.last_error ? 'bad' : refreshing ? 'busy' : status.running ? 'good' : 'neutral',
      action: ui.action('status', '刷新状态', refresh, { disabled: refreshing }),
    },
    stats: metrics.map(m => ({ label: m.label, value: m.value.join(' ').trim() })),
    actions: [
      ui.action('proxies', '选择代理', () => navigate('proxies'), { primary: true }),
      ui.action('diagnose', '网络诊断', () => navigate('test')),
    ],
    sections: [{ title: '服务操作', items: actions.map(action =>
      ui.item(action.id, action.name, async () => {
        if (action.id === 'restart') {
          classic()
          await tick()
          restartDialog.showModal()
        } else await runAction(action)
      }, { detail: action.note, disabled: !!actionBusy || status.pending?.[action.id], danger: action.id === 'restart' })) }],
  }))
</script>

<section class="hero" class:offline={status.running !== true || refreshError}>
  <Relay/>
  <div class="hero-info">
    <span class="engine"><i></i>sing-box{mode ? ' · ' + mode : ''}</span>
    <h2>{refreshError || status.running == null ? '代理状态待确认' : status.running ? '代理服务运行中' : '代理服务已停止'}</h2>
    <p>管理中心 <b>{centerAddress(status.server)}</b></p>
    <div class="actions">
      <button on:click={() => navigate('proxies')}>选择代理<Icon name="arrow" size={17}/></button>
      <button on:click={() => navigate('test')}><Icon name="route" size={17}/>网络诊断</button>
    </div>
  </div>
</section>
{#if refreshError || status.last_error}
  <p class="error" role="alert">{refreshError || status.last_error}</p>
{/if}

<section class="monitor">
  <div class="row">
    <h2>实时监控</h2>
    <div class="metrics-time">
      {#if telemetry}采样时间 {formatDate(telemetry.sampled_at, true)}{:else}暂未收到流量数据{/if}
      <button class="icon" disabled={refreshing} aria-label="刷新状态" title="刷新状态 · 每 10 秒自动更新" on:click={refresh}>
        <span class:spin={refreshing}><Icon name="refresh" size={16}/></span>
      </button>
    </div>
  </div>
  <div class="metrics">
    {#each metrics as metric}
      <article class="card">
        <div><span class="metric-icon"><Icon name={metric.icon} size={17}/></span>{metric.label}</div>
        <strong>{metric.value[0]} <small>{metric.value[1]}</small></strong>
      </article>
    {/each}
  </div>
</section>
<section class="overview-detail">
  <article class="card">
    <div class="row"><h2><Icon name="layers"/>配置同步</h2>
      <button class="text-link" on:click={() => navigate('config')}>查看配置<Icon name="next" size={14}/></button>
    </div>
    <dl>
      <div><dt>同步状态</dt><dd><span class="badge" class:success={syncLabel === '已同步'} class:warning={sync?.conflict || sync?.pending}>{syncLabel}</span></dd></div>
      <div><dt>最近检查</dt><dd>{formatDate(status.last_cycle)}</dd></div>
      <div><dt>规则来源</dt><dd>{status.rule_source === 'quickjs' ? 'QuickJS 脚本' : status.rule_source === 'profile' ? '配置文件' : status.rule_source || '—'}</dd></div>
      <div><dt>配置指纹</dt><dd class="fingerprint" title={status.etag ?? undefined}>{status.etag || '—'}</dd></div>
    </dl>
  </article>
  <article class="card">
    <h2><Icon name="settings"/>运行控制</h2>
    {#if actionError}<p class="error" role="alert">{actionError}</p>{/if}
    <div class="action-list">
      {#each actions as action}
        <button disabled={!!actionBusy || status.pending?.[action.id]}
          on:click={() => action.id === 'restart' ? restartDialog.showModal() : runAction(action)}>
          <span class="icon-box"><Icon name={action.icon} size={18}/></span>
          <span><b>{action.name}</b><small>{action.note}</small></span>
          {#if actionBusy === action.id || status.pending?.[action.id]}<small>排队中</small>{:else}<Icon name="next" size={16}/>{/if}
        </button>
      {/each}
    </div>
  </article>
</section>

<dialog bind:this={restartDialog} aria-labelledby="restart-title">
  <h2 id="restart-title">重启本机代理服务？</h2>
  <p>已有的代理连接会暂时中断。</p>
  <form method="dialog" class="actions">
    <button class="secondary">取消</button>
    <button class="danger" on:click={() => runAction(actions[2])}>确认重启</button>
  </form>
</dialog>

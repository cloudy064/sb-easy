<script lang="ts">
  import { useWorkspace } from './workspace'
  const { publish, classic } = useWorkspace()
  import { onMount } from 'svelte'
  import { api, ApiError, parseObject } from './lib/api'
  import type { AgentSettings } from './lib/types'
  import Icon from './Icon.svelte'

  export let onSessionExpired: () => void
  export let notify: (message: string) => void
  export let changed = false

  let settings: AgentSettings | null = null
  let localEgress = true
  let defaultOutbound = ''
  let serverOverrides = '{}'
  let outboundOverrides = '{}'
  let busy = false
  let error = ''

  function restore() {
    if (!settings) return
    localEgress = settings.local_proxy_egress ?? true
    defaultOutbound = settings.default_proxy_outbound ?? ''
    serverOverrides = JSON.stringify(settings.outbound_server_overrides ?? {}, null, 2)
    outboundOverrides = JSON.stringify(settings.outbound_overrides ?? {}, null, 2)
    error = ''
    changed = false
  }

  async function update(save: boolean) {
    if (busy || (!save && changed && !window.confirm('重新读取会丢弃当前草稿，确定继续吗？'))) return
    busy = true
    error = ''
    try {
      const body = save ? {
        expected: settings?._sync_version,
        local_proxy_egress: localEgress,
        default_proxy_outbound: defaultOutbound.trim() || null,
        outbound_server_overrides: parseObject(serverOverrides || '{}'),
        outbound_overrides: parseObject(outboundOverrides || '{}'),
      } : null
      settings = await api<AgentSettings>('/api/settings', body ? { method: 'PUT', body: JSON.stringify(body) } : {})
      restore()
      if (save) notify('已保存，等待管理中心同步')
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) onSessionExpired()
      else if (e instanceof ApiError && e.status === 409) error = '管理中心的配置已更新。请复制需要保留的修改，重新读取设置后再保存。'
      else error = e instanceof Error ? e.message : '设备设置请求失败'
    } finally { busy = false }
  }
  onMount(() => { void update(false) })

  $: publish(ui => ({
    screen: 'settings', subtitle: changed ? '有尚未保存的修改' : '设备设置',
    hero: {
      title: error ? '请求失败，请在经典界面核对' : busy ? '正在同步…' : settings ? '本机出口设置' : '正在加载…',
      tone: error ? 'bad' : busy ? 'busy' : 'neutral',
      action: ui.action('read', '重新读取', () => update(false), { disabled: busy }),
    },
    sections: settings ? [{ items: [
      ui.item('egress', '使用本机代理出口', () => { localEgress = !localEgress; changed = true },
        { checked: localEgress, detail: '移除代理节点上的管理隧道 detour', disabled: busy }),
      ui.item('edit', '默认出站与覆盖设置', classic, { disabled: busy }),
    ] }] : [],
    actions: [
      ui.action('save', '保存并同步', () => update(true), { primary: true, disabled: busy || !settings || !changed }),
      ui.action('restore', '撤销修改', restore, { disabled: busy || !settings || !changed }),
    ],
  }))
</script>

<section class="settings-layout">
  <article class="card">
    <div class="row wrap">
      <h2><Icon name="settings"/>设备出站设置</h2>
      <button class="quiet" disabled={busy} on:click={() => update(false)}><Icon name="refresh" size={16}/>重新读取</button>
    </div>
    <p>仅当前设备生效，保存后同步至管理中心。</p>
    {#if settings}
      <form on:submit|preventDefault={() => update(true)} on:input={() => changed = true}>
        <fieldset disabled={busy}>
          <label class="toggle">
            <span>使用本机代理出口<small>移除代理节点上的管理隧道 detour</small></span>
            <input type="checkbox" role="switch" bind:checked={localEgress} />
          </label>
          <label>默认代理出站标签<input bind:value={defaultOutbound} placeholder="留空则沿用默认配置" /></label>
          <label>服务器地址覆盖<textarea bind:value={serverOverrides} rows="5" spellcheck="false"></textarea></label>
          <label>完整出站覆盖<textarea bind:value={outboundOverrides} rows="6" spellcheck="false"></textarea></label>
        </fieldset>
        {#if error}<p class="error" role="alert">{error}</p>{/if}
        <div class="actions">
          <button class="primary" disabled={busy}>{busy ? '处理中…' : '保存并同步'}</button>
          <button type="button" class="secondary" disabled={busy || !changed} on:click={restore}>撤销修改</button>
        </div>
      </form>
    {:else if error}<p class="error" role="alert">{error}</p>
    {:else}<div class="loading"><div class="spinner"></div>正在读取设置…</div>{/if}
  </article>

  <aside class="card guide">
    <h2>填写说明</h2>
    <h3>默认代理</h3><p>输入最终选择器中已有的出站标签，留空则沿用默认值。</p>
    <h3>服务器地址覆盖</h3><p>使用 JSON 对象填写出站标签及对应的服务器地址。</p>
    <pre>{'{ "节点 A": "proxy.example.com" }'}</pre>
    <h3>完整出站覆盖</h3><p>使用出站标签作为键，对应的值为完整出站对象。清空覆盖可填写 <code>{'{}'}</code>。</p>
    <p class="notice">配置验证失败时，设备会保留上一份可用配置。</p>
  </aside>
</section>

<script lang="ts">
  import Brand from './Brand.svelte'
  import Icon from './Icon.svelte'
  import Relay from './Relay.svelte'
  import { api } from './lib/api'

  export let onAuthenticated: () => void

  let username = 'admin'
  let password = ''
  let reveal = false
  let busy = false
  let error = ''

  async function submit() {
    if (busy) return
    busy = true
    error = ''
    try {
      await api('/api/login', {
        method: 'POST',
        body: JSON.stringify({ username, password }),
      })
      history.replaceState({}, '', '/')
      onAuthenticated()
    } catch (reason) {
      error = reason instanceof Error ? reason.message : '登录失败，请重试'
    } finally {
      busy = false
    }
  }
</script>

<main class="login-page">
  <section class="login-shell">
    <div class="login-intro">
      <Brand/>
      <Relay/>
      <div>
        <h2>本地控制台</h2>
        <p>查看实时流量，切换代理节点，管理当前设备的网络配置。</p>
      </div>
    </div>
    <form class="login-form" on:submit|preventDefault={submit}>
      <div class="mobile-brand"><Brand/></div>
      <div class="login-heading">
        <h1>登录控制台</h1>
        <p>请使用这台设备的本地管理账号。</p>
      </div>
      <label>用户名
        <span class="field"><Icon name="user"/><input bind:value={username} autocomplete="username" required /></span>
      </label>
      <label>密码
        <span class="field">
          <Icon name="lock"/>
          <input value={password} on:input={(event) => password = event.currentTarget.value}
            type={reveal ? 'text' : 'password'} autocomplete="current-password" placeholder="输入管理密码" required />
          <button type="button" class="icon" aria-label={reveal ? '隐藏密码' : '显示密码'} on:click={() => reveal = !reveal}><Icon name={reveal ? 'hidden' : 'eye'}/></button>
        </span>
      </label>
      {#if error}<div class="error" role="alert">{error}</div>{/if}
      <button class="primary" disabled={busy}>{busy ? '正在验证…' : '登录'} <Icon name="arrow" size={17}/></button>
    </form>
  </section>
</main>

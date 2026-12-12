<script lang="ts">
  import { onMount } from 'svelte'
  import { api, ApiError } from './lib/api'
  import type { AgentStatus } from './lib/types'
  import Icon from './Icon.svelte'
  import Login from './Login.svelte'
  import Console from './Console.svelte'

  let status: AgentStatus | null = null
  let checking = true
  let unavailable = false

  async function connect() {
    unavailable = false
    checking = true
    try {
      status = await api<AgentStatus>('/api/status')
    } catch (error) {
      unavailable = !(error instanceof ApiError && error.status === 401)
    } finally {
      checking = false
    }
  }

  onMount(() => { void connect() })
</script>

{#if checking}
  <main class="boot"><div class="spinner"></div>正在连接本地服务…</main>
{:else if unavailable}
  <main class="boot"><Icon name="alert"/>无法读取本地服务状态<button class="secondary" on:click={connect}>重新连接</button></main>
{:else if status}
  <Console {status} onSessionExpired={() => (status = null)} />
{:else}
  <Login onAuthenticated={connect} />
{/if}

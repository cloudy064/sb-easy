import { computed, ref } from 'vue'
import { defineStore } from 'pinia'
import { useAuthStore } from './auth'
import { useI18n } from '../composables/i18n'
import { alertChanges } from '../lib/alertChanges'
import client from '../api/client'

export const useAlertNotifications = defineStore('alert-notifications', () => {
  const auth = useAuthStore()
  const { text } = useI18n()
  const key = computed(() => 'sb-easy-alerts:' + auth.username)
  const supported = window.isSecureContext && 'Notification' in window
  const wanted = ref(false), warning = ref('')
  const enabled = computed(() => supported && auth.isAuthenticated && auth.isAdmin && wanted.value)
  function restore() {
    wanted.value = supported && Notification.permission === 'granted' && localStorage.getItem(key.value) === 'yes'
  }
  async function toggle() {
    warning.value = ''
    if (enabled.value) {
      wanted.value = false
      localStorage.removeItem(key.value)
      return
    }
    if (!supported || !auth.isAdmin) return
    try {
      if (await Notification.requestPermission() !== 'granted') throw new Error()
      localStorage.setItem(key.value, 'yes')
      wanted.value = true
    } catch { warning.value = text('浏览器未允许通知，请检查站点权限。', 'Check this site’s notification permissions.') }
  }
  function start(open: () => void) {
    const controller = new AbortController()
    let previous: Parameters<typeof alertChanges>[0]
    let busy = false
    async function poll() {
      if (busy || controller.signal.aborted) return
      busy = true
      try {
        const { data } = await client.get('/observability/alerts', { params: { active: 0 }, signal: controller.signal })
        if (controller.signal.aborted || !Array.isArray(data)) return
        const { added, resolved } = alertChanges(previous, data)
        previous = data
        warning.value = ''
        if (!added.length && !resolved.length) return
        // Do not expose device names, domains or error messages on a lock screen.
        const notice = new Notification('sb-easy', {
          body: text('新增告警 ' + added.length + ' 项，已恢复 ' + resolved.length + ' 项。', added.length + ' new alerts, ' + resolved.length + ' resolved.'),
          tag: 'sb-easy-alerts',
        })
        notice.onclick = () => {
          notice.close()
          if (!controller.signal.aborted) { window.focus(); open() }
        }
      } catch {
        if (!controller.signal.aborted) warning.value = text('暂时无法获取或发送通知，请查看告警列表。', 'Unable to check or display notifications. Review the alert list.')
      } finally { busy = false }
    }
    void poll()
    const timer = window.setInterval(poll, 60000)
    return () => { controller.abort(); clearInterval(timer) }
  }
  return { supported, enabled, warning, toggle, restore, start }
})

export interface DeviceReceipt {
  host_id: string
  online: boolean
  running: boolean
  target_etag: string
  target_since?: number
  applied_etag: string
  applied_at: number
  status_at: number
  last_error: string
}

// A snapshot describes one revision. Do not infer success from a heartbeat,
// or attribute a previous revision's failure to a newly saved draft.
export function progress(host?: DeviceReceipt, expected = host?.target_etag) {
  if (!host || !expected) return 'unknown'
  if (host.target_etag !== expected) return 'waiting'
  if (!host.online) return 'offline'
  const delivered = host.target_since || 0
  if (host.status_at < delivered) return 'received'
  if (host.last_error) return 'failed'
  if (host.applied_etag !== expected || !host.applied_at || host.applied_at < delivered) return 'received'
  return host.running ? 'applied' : 'stopped'
}

export const stages = {
  unknown: ['尚无下发记录', 'No delivery recorded', 'gray'],
  waiting: ['已保存，待设备领取', 'Saved, waiting for device', 'blue'],
  offline: ['已领取，等待设备上线确认', 'Delivered, awaiting device status', 'yellow'],
  failed: ['设备报告错误', 'Device reported an error', 'red'],
  received: ['已领取，待确认生效', 'Delivered, awaiting confirmation', 'blue'],
  stopped: ['已应用，内核未运行', 'Applied, engine not running', 'yellow'],
  applied: ['已生效', 'Applied and running', 'green'],
} as const

const deviceErrors: Record<string, string> = {
  'Configuration conflict: review pending edits.': '配置有冲突，请核对设备上待提交的修改。',
  'Configuration validation failed.': '配置未通过校验。',
  'Configuration file or process error.': '配置文件或进程异常。',
  'Node selection pending: check the local controller.': '节点选择尚未生效，请检查本地控制器。',
  'Configuration synchronization failed.': '同步配置失败。',
  'Configuration could not be applied. Check the local agent log.': '无法应用配置，请检查本地客户端日志。',
  'Proxy engine failed to start.': '代理内核启动失败。',
}
export function deviceError(message: string, locale: string) {
  return locale === 'zh' && Object.hasOwnProperty.call(deviceErrors, message) ? deviceErrors[message] : message
}

export interface HostCommand {
  id: string
  command: 'reload' | 'restart'
  status: 'pending' | 'dispatched' | 'done' | 'failed' | 'expired' | 'cancelled' | 'unconfirmed'
  result: string | null
  created_at: string
  acked_at: string | null
  dispatched_at: string | null
  deadline_at: string | null
  cancelled_at: string | null
  retry_of: string | null
  retry_id: string | null
}

export function commandStage(row: HostCommand) {
  if (row.status === 'unconfirmed' && !row.dispatched_at)
    return ['升级前记录，执行情况未知', 'Pre-upgrade record, outcome unknown', 'yellow']
  return ({
    pending: ['等待下发', 'Queued', 'blue'],
    dispatched: ['已下发，等待回执', 'Dispatched, awaiting receipt', 'blue'],
    done: ['执行成功', 'Completed', 'green'],
    failed: ['设备报告失败', 'Device reported failure', 'red'],
    expired: ['已过期，未下发', 'Expired before delivery', 'gray'],
    cancelled: ['已取消，未下发', 'Cancelled before delivery', 'gray'],
    unconfirmed: ['回执超时，执行情况未知', 'Receipt overdue, outcome unknown', 'yellow'],
  })[row.status] ?? ['状态未知', 'Unknown', 'gray']
}

export function commandAction(row: HostCommand, allowed: boolean) {
  // Pre-upgrade records have neither deadline_at nor retry_id. Never infer
  // cancellation eligibility from the old, ambiguous "pending" flag alone.
  if (!allowed || !['reload', 'restart'].includes(row.command)) return
  if (row.status === 'pending' && row.deadline_at && !row.dispatched_at) return 'cancel'
  if (row.status === 'failed' && row.retry_id === null) return 'retry'
}

export function awaitingReceipt(row: HostCommand) {
  return row.status === 'pending' || row.status === 'dispatched'
}

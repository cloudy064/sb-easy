import { validHealthUrl, type LocalSubscriptionSource, type RouteProbeResult } from './protocol.js'

export function quality(samples: readonly (number | null)[]) {
  const recent = samples.slice(-10)
  const good = recent.filter((n): n is number => n !== null)
  const sum = good.reduce((a, b) => a + b, 0)
  const spread = good.length ? Math.max(...good) - Math.min(...good) : 0
  // Scale by 2000 before rounding so exact half points round up.
  const points = 60 * 2000 * good.length + 25 * Math.max(0, 2000 * good.length - sum) +
    30 * good.length * Math.max(0, 1000 - spread)
  const score = recent.length ? Math.round(points / (2000 * recent.length)) : null
  return { score, count: recent.length, success: good.length }
}

export function qualityText(samples: readonly (number | null)[]) {
  const { score, success, count } = quality(samples)
  return score === null ? '暂无记录' : count === 1 ? score + ' 分 · 单次' : score + ' 分 · ' + success + '/' + count + ' 成功'
}

export function comparisonUrl(input: string): string {
  const trimmed = input.trim().split(/[?#]/, 1)[0]
  if (!validHealthUrl(trimmed)) return ''
  try {
    const normalized = new URL(trimmed).href
    return validHealthUrl(normalized) ? normalized : ''
  } catch { return '' }
}

export function siteResult(result: Pick<RouteProbeResult, 'http_status' | 'error_code'>) {
  const status = result.http_status
  if (status >= 200 && status < 300) return '正常响应'
  if (status >= 300 && status < 400) return '要求跳转，未跟随'
  if (status === 405 || status === 501) return '不支持 HEAD 测试'
  if (status === 401 || status === 403) return '站点限制访问'
  if (status === 429) return '请求过于频繁'
  if (status >= 500) return '网站或上游错误'
  if (status) return '网站已回应'
  return probeAdvice(result.error_code) || '未收到网站响应'
}

export function probeAdvice(code: string, status = 0): string {
  switch (code) {
    case 'PROBE_TIMEOUT': return '等待响应超时。请用同一网址测试其他候选节点，比较是否只有当前节点超时。'
    case 'PROBE_DNS_FAILED': return '域名解析失败。请确认网址拼写和当前 DNS 设置。'
    case 'PROBE_TLS_FAILED': return '无法建立安全连接。请核对系统时间和网站证书。'
    case 'PROBE_CANCELLED': return '测试已取消，尚无可用结论。'
    case 'PROBE_UNAVAILABLE': return '诊断接口尚未就绪，请先应用配置并连接。'
    case 'ROUTING_NODE_UNAVAILABLE': return '运行中的配置未包含这个节点。请检查节点列表和当前生效的配置。'
    case 'PROBE_INVALID_RESPONSE': return '内核没有返回有效的延迟。请改用路由测试查看网站响应。'
    case 'PROBE_NETWORK_FAILED': return '未能建立网络连接。请检查本机网络和当前出口，再比较其他节点。'
    case 'PROBE_HTTP_STATUS':
      if (status === 401 || status === 403) return '已收到网站响应，但本次请求未获准访问。测试不会使用浏览器的登录信息。'
      if (status === 429) return '网站限制了请求频率，请稍后再试。'
      if (status >= 500) return '网站或上游服务返回错误。请稍后重试，并与其他节点比较。'
      return '已收到 HTTP 错误响应，请确认测试路径是否有效。'
    default: return ''
  }
}

export function subscriptionNotices(sources: LocalSubscriptionSource[], nowSeconds: number): string[] {
  const notices: string[] = []
  for (const { name, metadata: info } of sources) {
    if (!info?.available) continue
    const warnings: string[] = []
    const expiry = info.expires_at ?? 0
    if (info.expired || (expiry > 0 && expiry <= nowSeconds)) warnings.push('已到期')
    else if (expiry > 0 && expiry - nowSeconds <= 3 * 86400) warnings.push('将在 3 天内到期')
    if (info.quota_exhausted || (info.total_bytes && info.remaining_bytes === 0)) warnings.push('流量已用完')
    else if (info.total_bytes && info.remaining_bytes !== undefined && info.remaining_bytes <= info.total_bytes / 10)
      warnings.push('流量仅剩 10% 或更少')
    if (warnings.length) notices.push(`${name} · ${warnings.join('，')}`)
  }
  return notices
}

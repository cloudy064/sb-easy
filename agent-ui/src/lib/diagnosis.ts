export interface SiteCheck { status?: number; error?: string; elapsed_ms: number }

const errors: Record<string, string> = {
  unsupported: '该节点不支持 TCP 网站测试。',
  connection: '未能通过此节点连接网站。',
  timeout: '连接超时。请在代理策略中测试其他节点，再用相同网址复测。',
  certificate: '证书验证失败。请核对网址、系统时间和证书信任设置。',
  tls: '安全连接建立失败。请确认目标支持 HTTPS，或换节点复测。',
  dns: '域名解析失败。请检查网址和 DNS 设置。',
  proxy: '无法连接本机代理。请检查代理服务和 HTTP 或 mixed 入站。',
  empty: '连接已关闭，未收到网站响应。请换节点复测。',
}
export function diagnosis(site?: SiteCheck) {
  if (!site) return '本机服务仅提供路由信息，未确认网站响应。'
  if (!site.status) return errors[site.error || ''] || '没有收到网站响应。请检查代理日志和分流规则。'
  if (site.status === 405 || site.status === 501) return '网站可达，但不支持此测试方式。请在浏览器里验证。'
  if (site.status === 401 || site.status === 403) return '网站已回应，但限制访问。可能需要登录，不能据此判断节点故障。'
  if (site.status === 429) return '网站限制了请求频率，请稍后再试。'
  if (site.status >= 500) return '网站或上游服务返回错误，请稍后复测。'
  if (site.status >= 400) return '网站已回应，请检查网址或访问权限。'
  if (site.status >= 300) return '网站要求跳转，测试已停止，没有访问跳转地址。'
  return '网站已回应。登录和具体功能仍需在应用内确认。'
}

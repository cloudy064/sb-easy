// Run after both UI builds. Playwright intercepts every request. No service,
// desktop session, proxy engine or enrolled device is needed.
const { chromium } = require('playwright')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const { gzipSync } = require('node:zlib')

const origin = 'http://127.0.0.1:57903'
const repo = path.resolve(__dirname, '..')
const mime = { '.js': 'text/javascript', '.wasm': 'application/wasm', '.css': 'text/css',
  '.html': 'text/html', '.svg': 'image/svg+xml' }
const nodes = Array.from({ length: 1024 }, (_, i) => ({
  tag: 'Node-' + String(i).padStart(4, '0'), type: 'trojan', members: [], member_count: 0, selected: '',
}))

function fixtures() {
  const device = { phase: 'STOPPED', enrolled: false, mode: 'independent' }
  const summary = {
    candidate_available: true, downloaded_etag: 'test', active_etag: null, rule_source: null, profile: null,
    counts: { inbounds: 1, outbounds: nodes.length, rules: 0 },
    routing_groups: [{ id: 'default', label: 'Primary', server_outbound: nodes[0].tag,
      outbound: nodes[0].tag, mode: 'node', editable: true, reason: '' }],
  }
  const rpc = {
    'protocol.hello': { protocol_version: 1, service_version: 'test',
      supported_methods: ['enrollment.status', 'status.get', 'config.summary', 'config.inspect', 'routing.set'] },
    'status.get': { ...device, core_running: false, connection_available: true },
    'enrollment.status': device, 'config.summary': summary, 'routing.set': summary,
    'config.inspect': { active: null, candidate: { etag: 'test', final: nodes[0].tag, node_count: nodes.length,
      rule_count: 0, nodes, rules: [], inbounds: [] } },
  }
  const proxies = { Primary: { type: 'Selector', all: nodes.map(n => n.tag), now: nodes[0].tag },
    ...Object.fromEntries(nodes.map(n => [n.tag, { type: n.type, history: [{ delay: 42 }] }])) }
  const writes = []
  function api(route, url) {
    const req = route.request()
    if (url === '/api/rpc') {
      const { method, params, id } = req.postDataJSON()
      if (method === 'routing.set') {
        writes.push(params)
        summary.routing_groups[0].outbound = params.node
      }
      return route.fulfill({ json: { id, version: 1, ok: true, result: rpc[method] } })
    }
    if (url === '/api/proxies') {
      if (req.method() === 'PUT') {
        const body = req.postDataJSON()
        writes.push(body)
        proxies.Primary.now = body.name
        return route.fulfill({ json: { live: true } })
      }
      return route.fulfill({ json: { proxies } })
    }
    return route.fulfill({ json: { running: true, version: 'test' } })
  }
  return { api, writes }
}

async function check(browser, dir, project, baseline) {
  const root = path.resolve(dir, project, 'dist')
  const page = await browser.newPage({ viewport: { width: 1440, height: 960 }, serviceWorkers: 'block' })
  const { api, writes } = fixtures()
  const windows = project === 'windows/ui'
  const requests = [], errors = []
  page.on('pageerror', error => errors.push(error.message))
  page.on('console', msg => { if (msg.type() === 'error') errors.push(msg.text()) })
  await page.route('**/*', async route => {
    const url = new URL(route.request().url())
    if (url.origin !== origin) return route.abort()
    const resource = url.pathname
    if (resource.startsWith('/api/')) return api(route, resource)
    const file = path.join(root, resource === '/' ? 'index.html' : resource)
    if (!file.startsWith(root + path.sep) || !fs.existsSync(file)) return route.fulfill({ status: 404 })
    const body = fs.readFileSync(file)
    requests.push({ resource, size: body.length, gzip: gzipSync(body).length })
    const headers = resource === '/nsh/frame.html'
      ? { 'Content-Security-Policy': "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; frame-ancestors 'self'" }
      : {}
    return route.fulfill({ body, contentType: mime[path.extname(file)] ?? 'application/octet-stream', headers })
  })
  await page.goto(origin + '/#session=' + 'b'.repeat(64))
  const standard = page.locator(windows ? '.node-picker-trigger' : '.node').first()
  const agentNav = page.locator('nav button')
  await (windows ? standard : agentNav.first()).waitFor()
  const initial = requests.filter(item => item.resource.endsWith('.js'))
  const nshBytes = () => requests.filter(item => item.resource.startsWith('/nsh/')).reduce((n, item) => n + item.size, 0)
  const result = { project, baseline, initialJS: initial.reduce((n, item) => n + item.size, 0),
    initialGzip: initial.reduce((n, item) => n + item.gzip, 0) }
  assert.equal(nshBytes(), 0)
  if (!baseline) {
    if (!windows) await agentNav.nth(1).click()
    await standard.waitFor()
    await page.getByText('NSH 紧凑视图').click()
    const frame = page.frameLocator('iframe')
    await frame.getByText('Node-0002', { exact: true }).waitFor()
    result.nshBytes = nshBytes()
    result.mountedRows = await frame.getByText(/^Node-\d{4}$/).count()
    assert(result.mountedRows > 0 && result.mountedRows < 1024)
    await frame.locator('input').first().fill('1023')
    await frame.getByText('Node-1023', { exact: true }).click()
    await page.getByText(/当前(出口|节点).*Node-1023/).first().waitFor()
    assert.deepEqual(writes, [windows ? { group: 'default', mode: 'node', node: 'Node-1023' }
      : { group: 'Primary', name: 'Node-1023' }])

    // The Windows catalog is informational. Opening a detail never switches routes.
    if (windows) {
      await page.getByTestId('nav-proxies').click()
      await page.getByRole('button', { name: '已下载配置', exact: true }).click()
      await frame.getByText('Node-0003', { exact: true }).click()
      await page.getByText('收起详情').waitFor()
      await page.getByTestId('nav-overview').click()
    } else {
      await agentNav.first().click()
      await agentNav.nth(1).click()
    }
    await frame.getByText('Node-0003', { exact: true }).waitFor()
    await page.getByText('返回标准列表').click()
    await standard.waitFor()
    assert.equal(await page.locator('iframe').count(), 0)
    assert.equal(writes.length, 1)
  }
  assert.deepEqual(errors, [])
  console.log(JSON.stringify(result))
  await page.close()
}

async function main() {
  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM })
  try {
    for (const project of ['agent-ui', 'windows/ui']) {
      if (process.argv[2]) await check(browser, process.argv[2], project, true)
      await check(browser, repo, project, false)
    }
  } finally { await browser.close() }
}
main().catch(error => { console.error(error); process.exitCode = 1 })

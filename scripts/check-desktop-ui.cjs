// Run after all three UI builds. Playwright intercepts every request. No service,
// desktop session, proxy engine or enrolled device is needed.
const { chromium } = require('playwright')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const { gzipSync } = require('node:zlib')

const origin = 'http://127.0.0.1:57903'
const repo = path.resolve(__dirname, '..')
const mime = { '.js': 'text/javascript', '.wasm': 'application/wasm', '.css': 'text/css',
  '.html': 'text/html', '.svg': 'image/svg+xml', '.ttf': 'font/ttf', '.otf': 'font/otf' }
const nodes = Array.from({ length: 1024 }, (_, i) => ({
  tag: 'Node-' + String(i).padStart(4, '0'), type: 'trojan', members: [], member_count: 0, selected: '',
}))

function fixtures() {
  const device = { phase: 'STOPPED', enrolled: false, mode: 'independent' }
  const summary = {
    candidate_available: true, downloaded_etag: 'test', active_etag: null, rule_source: null, profile: null,
    counts: { inbounds: 1, outbounds: nodes.length, rules: 0 },
    subscriptions: { managed: [], local: [{ name: 'Demo source', id: 's1', remote: true, tags: [nodes[0].tag] }], sources_available: true },
    routing_groups: [{ id: 'default', label: 'Primary', server_outbound: nodes[0].tag,
      outbound: nodes[0].tag, mode: 'node', editable: true, reason: '' }],
  }
  const rpc = {
    'protocol.hello': { protocol_version: 1, service_version: 'test',
      supported_methods: ['enrollment.status', 'status.get', 'config.summary', 'config.inspect', 'routing.set',
        'subscriptions.import', 'subscriptions.refresh', 'connection.start', 'connection.stop', 'routing.delay'] },
    'status.get': { ...device, core_running: false, connection_available: true },
    'enrollment.status': device, 'config.summary': summary, 'routing.set': summary, 'subscriptions.refresh': summary,
    'config.inspect': { active: null, candidate: { etag: 'test', final: nodes[0].tag, node_count: nodes.length,
      rule_count: 0, nodes, rules: [], inbounds: [] } },
  }
  const proxies = { Primary: { type: 'Selector', all: nodes.map(n => n.tag), now: nodes[0].tag },
    ...Object.fromEntries(nodes.map(n => [n.tag, { type: n.type, history: [{ delay: 42 }] }])) }
  const writes = []
  function api(route, url) {
    const req = route.request()
    if (url === '/api/system/dashboard') return route.fulfill({ json: {
      version: 'test', device_count: 0, online_device_count: 0, node_count: 1, protocol_count: 1,
      subscription_count: 1, enabled_subscription_count: 1, latency: { fast: 1, normal: 0, high: 0, dead: 0, untested: 0 },
      fastest_nodes: [], recent_devices: [],
    } })
    if (url === '/api/hosts') return route.fulfill({ json: [
      { id: 'host1', enabled: true, name: 'Demo device', capabilities: { platform: 'android' }, access: { operate: false } },
    ] })
    if (url === '/api/hosts/host1/commands') return route.fulfill({ json: [] })
    if (url === '/api/hosts/host1/telemetry') return route.fulfill({ json: { at: new Date().toISOString(), conn_count: 27 } })
    if (url === '/api/subscriptions') return route.fulfill({ json: [
      { id: 's1', enabled: true, refresh_interval: 600, name: 'Demo source', url: 'https://source.invalid/private-path' },
    ] })
    if (url === '/api/proxy/nodes') return route.fulfill({ json: [
      { id: 'n1', tag: 'Demo node', node_type: 'http', server: 'hidden.invalid', server_port: 8000, enabled: true },
    ] })
    if (url === '/api/subscriptions/s1/fetch' || url === '/api/proxy/nodes/n1/test-latency') {
      assert.equal(req.method(), 'POST')
      writes.push(url)
      return route.fulfill({ json: url.endsWith('fetch')
        ? { found: 1, added: 1, updated: 0, skipped: 0, node_dns_count: 1, errors: [] }
        : { latency: null, dns_error: 'refused' } })
    }
    if (url === '/api/route-test') {
      writes.push(url)
      return route.fulfill({ json: { kind: 'proxy', site: { status: 403, elapsed_ms: 37 } } })
    }
    if (url === '/api/settings') {
      if (req.method() === 'PUT') writes.push(req.postDataJSON().local_proxy_egress)
      return route.fulfill({ json: { local_proxy_egress: !writes.includes(false) } })
    }
    if (url === '/api/config-state') return route.fulfill({ json: {
      base_version: 1, patch_version: 2, local_version: 3, patch: {}, agent_settings: {}, config: {}, pending: false, conflict: false,
    } })
    if (url === '/api/rpc') {
      const { method, params, id } = req.postDataJSON()
      if (method === 'routing.set') {
        writes.push(params)
        summary.routing_groups[0].outbound = params.node
      }
      if (method === 'subscriptions.refresh') writes.push(params)
      if (method === 'routing.delay') {
        writes.push({ method, target: params.target })
        rpc[method] = { url: params.url, target: params.target, delay_ms: 83, success: true }
      }
      if (method === 'connection.start' || method === 'connection.stop') {
        writes.push(method)
        const running = method === 'connection.start'
        summary.active_etag = running ? 'test' : null
        rpc[method] = rpc['status.get'] = {
          ...rpc['status.get'], phase: running ? 'RUNNING' : 'STOPPED', core_running: running, config: summary,
        }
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

async function check(browser, dir, project, baseline, mode = 'classic') {
  const root = path.resolve(dir, project, 'dist')
  const page = await browser.newPage({ viewport: { width: 1440, height: 960 }, serviceWorkers: 'block' })
  page.setDefaultTimeout(15000)
  const { api, writes } = fixtures()
  if (project === 'frontend') await page.addInitScript(role => {
    localStorage.setItem('sb-easy-role', role)
    localStorage.setItem('sb-easy-username', 'test')
    localStorage.setItem('sb-easy-token', 'fixture')
    localStorage.setItem('sb-easy-locale', 'en')
  }, mode === 'viewer' ? 'viewer' : 'admin')
  const windows = project === 'windows/ui'
  const requests = [], errors = []
  page.on('pageerror', error => errors.push(error.message))
  page.on('console', msg => { if (msg.type() === 'error') errors.push(msg.text()) })
  await page.route('**/*', async route => {
    const url = new URL(route.request().url())
    if (url.origin !== origin) return route.abort()
    const resource = url.pathname
    if (resource.startsWith('/api/')) return api(route, resource)
    if (resource === '/nsh/host.js' && mode === 'fallback') {
      return route.fulfill({ body: 'export const supportsWorkspace = false', contentType: 'text/javascript' })
    }
    const file = path.join(root, !path.extname(resource) && !resource.startsWith('/nsh/') ? 'index.html' : resource)
    if (!file.startsWith(root + path.sep) || !fs.existsSync(file)) return route.fulfill({ status: 404 })
    const body = fs.readFileSync(file)
    requests.push({ resource, size: body.length, gzip: resource.endsWith('.js') ? gzipSync(body).length : 0 })
    const headers = resource === '/nsh/frame.html'
      ? { 'Content-Security-Policy': "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; frame-ancestors 'self'" }
      : {}
    return route.fulfill({ body, contentType: mime[path.extname(file)] ?? 'application/octet-stream', headers })
  })
  await page.goto(origin + '/' + (mode === 'classic' ? '?classic=1' : '') + (windows ? '#session=' + 'b'.repeat(64) : ''))
  if (mode !== 'classic') {
    await checkWorkspace(page, project, writes, mode)
    if (mode === 'workspace') {
      assert(requests.some(r => r.resource.startsWith('/nsh/assets/fonts/') && r.size > 0))
    }
    assert.deepEqual(errors, [])
    console.log(project, mode, 'passed')
    await page.close()
    return
  }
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

async function checkWorkspace(page, project, writes, mode) {
  const windows = project === 'windows/ui'
  const panel = project === 'frontend'
  const classic = page.locator(panel ? '.shell' : windows ? '.app-shell' : '.workspace')
  if (mode === 'fallback') {
    await classic.waitFor()
    assert.equal(await page.locator('iframe').count(), 0)
    return
  }
  const frame = page.frameLocator('iframe')
  const item = text => frame.getByText(text, { exact: true }).filter({ visible: true }).first()
  const click = text => item(text).click()
  if (mode === 'viewer') {
    await item('Devices').waitFor()
    await click('Demo device')
    await item('Monitor').waitFor()
    await item('27').waitFor()
    for (const name of ['Config', 'Reload', 'Restart', 'Edit']) assert.equal(await item(name).count(), 0)
    await click('More')
    await item('Account security').waitFor()
    assert.equal(await item('Proxy nodes').count(), 0)
    assert.equal(await item('Subscriptions').count(), 0)
    assert.equal(writes.length, 0)
    return
  }
  if (panel) {
    await item('Network status').waitFor()
    await click('Nodes')
    await item('Demo node').waitFor()
    assert.equal(await page.locator('.node-card').count(), 0)
    const search = frame.locator('input').first()
    const finder = page.locator('dialog.finder')
    for (const key of ['Control+k', 'Meta+k']) {
      await search.focus()
      await page.keyboard.press('k')
      assert(!await finder.isVisible())
      await search.fill('')
      await page.keyboard.press(key)
      await finder.waitFor()
      assert(await finder.locator('input').evaluate(node => node === document.activeElement))
      await page.keyboard.press('Escape')
      await finder.waitFor({ state: 'hidden' })
    }
    await click('Demo node')
    await click('Test latency')
    await frame.getByText(/DNS refused/).waitFor()
    await click('Sources')
    await click('Demo source')
    await click('Fetch Now')
    await item('Nodes with dedicated DNS: 1').waitFor()
    assert.deepEqual(writes, ['/api/proxy/nodes/n1/test-latency', '/api/subscriptions/s1/fetch'])
    assert.equal(await frame.getByText(/hidden\.invalid|private-path/).count(), 0)
    await click('More')
    await click('Downloads')
    await click('Preview')
    await frame.getByText(/For testing only/).first().waitFor()
  } else {
    await item('总览').waitFor()
    if (windows) {
      await click('路由')
      await click('Primary')
    } else {
      await click('代理')
    }
    await item('Node-0002').waitFor()
    assert.equal(await page.locator(windows ? '.node-picker-trigger' : '.node').count(), 0)
    assert(await frame.getByText(/^Node-\d{4}$/).count() < nodes.length)
    await frame.locator('input').first().fill('1023')
    await click('Node-1023')
    await item('当前').waitFor()
    assert.deepEqual(writes, [windows ? { group: 'default', mode: 'node', node: 'Node-1023' }
      : { group: 'Primary', name: 'Node-1023' }])
    if (windows) {
      await click('代理')
      await click('已下载')
      await item('Node-0003').waitFor()
      assert.equal(await page.locator('.node-card').count(), 0)
      await click('Node-0003')
      await item('未测速').waitFor()
      assert.equal(writes.length, 1)
      await click('订阅')
      await click('Demo source')
      await click('更新订阅')
      await frame.getByText(/操作完成/).waitFor()
      assert.deepEqual(writes.slice(1), [{ id: 's1' }])
      await click('总览')
      await click('启动连接')
      await item('代理已连接').waitFor()
      await click('诊断')
      await click('连接诊断')
      await click('Node-0003')
      await item('Node-0003 · 83 ms').waitFor()
      await click('总览')
      await click('断开连接')
      await item('已断开').waitFor()
      assert.deepEqual(writes.slice(2), ['connection.start', { method: 'routing.delay', target: 'Node-0003' }, 'connection.stop'])
      await click('设置')
      await click('深色')
      await page.locator('html[data-theme="dark"]').waitFor()
    } else {
      await click('路由')
      await item('已同步').waitFor()
      await click('配置编辑与冲突处理')
      const draft = page.locator('textarea').first()
      await draft.fill('{"example":"private draft"}')
      await page.getByRole('button', { name: '工作台', exact: true }).click()
      await item('有尚未保存的修改').waitFor()
      assert.equal(await frame.getByText(/private draft/).count(), 0)
      page.once('dialog', dialog => dialog.dismiss())
      await click('诊断')
      await item('有尚未保存的修改').waitFor()
      assert.equal(await draft.inputValue(), '{"example":"private draft"}')
      page.once('dialog', dialog => dialog.accept())
      await click('诊断')
      await click('一键诊断')
      await item('403').waitFor()
      await click('设置')
      await click('使用本机代理出口')
      await click('保存并同步')
      await page.getByText('已保存，等待管理中心同步').waitFor()
      assert.deepEqual(writes.slice(1), ['/api/route-test', false])
    }
  }
  await page.getByRole('button', { name: panel ? 'Classic view' : '经典界面', exact: true }).click()
  await classic.waitFor()
  assert.equal(await page.locator('iframe').count(), 0)
  await page.getByRole('button', { name: panel ? 'Workspace' : '工作台', exact: true }).click()
  await item(panel ? 'Downloads' : '设置').waitFor()
}

async function main() {
  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM })
  try {
    for (const project of ['agent-ui', 'windows/ui', 'frontend']) {
      await check(browser, repo, project, false, 'workspace')
      await check(browser, repo, project, false, 'fallback')
      if (project === 'frontend') {
        await check(browser, repo, project, false, 'viewer')
        continue
      }
      if (process.argv[2]) await check(browser, process.argv[2], project, true)
      await check(browser, repo, project, false)
    }
  } finally { await browser.close() }
}
main().catch(error => { console.error(error); process.exitCode = 1 })

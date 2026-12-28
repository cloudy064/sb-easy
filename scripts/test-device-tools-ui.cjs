#!/usr/bin/env node
// Use built web assets and synthetic status events. No credentials or external network.
const assert = require('node:assert/strict')
const path = require('node:path')
const { chromium } = require(process.env.SB_EASY_PLAYWRIGHT_PACKAGE || 'playwright')

async function fixture(browser, app, width, api) {
  const page = await browser.newPage({ viewport: { width, height: 875 } })
  page.setDefaultTimeout(7000)
  page.on('pageerror', error => { throw error })
  const root = path.resolve(__dirname, '..', app, 'dist')
  await page.route('**/*', async route => {
    const request = route.request()
    const url = new URL(request.url())
    if (url.origin !== 'https://fixture.test') return route.abort()
    if (url.pathname.startsWith('/api/')) return route.fulfill({ json: api(url, request) })
    const file = request.isNavigationRequest() ? '/index.html' : url.pathname
    return route.fulfill({ path: path.join(root, file) })
  })
  return page
}

async function diagnose(browser, width) {
  let body = null
  const page = await fixture(browser, 'agent-ui', width, (url, request) => {
    if (url.pathname === '/api/route-test') {
      body = request.postDataJSON()
      return { host: 'test.invalid', port: 443, kind: 'proxy', chains: ['node-A', 'Proxy'], outbound: 'node-A',
        site: { status: 403, elapsed_ms: 237 } }
    }
    return { running: true, config_sync: { pending: false } }
  })
  await page.goto('https://fixture.test/?classic=1')
  await page.locator('nav button').filter({ hasText: '网络诊断' }).click()
  await page.getByLabel('目标网址').fill('https://test.invalid/path?secret=123#private')
  await page.getByRole('button', { name: '一键诊断' }).click()
  await page.getByText('HTTP 403 · 237 ms').waitFor()
  await page.getByText(/不能据此判断节点故障/).waitFor()
  assert.deepEqual(body, { url: 'https://test.invalid/path', probe_site: true })
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth))
  await page.close()
}

async function compareNodes(browser, width) {
  const tests = []
  const switches = []
  let current = 'direct'
  const page = await fixture(browser, 'agent-ui', width, (url, request) => {
    if (url.pathname === '/api/proxies/probe') {
      const body = request.postDataJSON()
      assert.equal(body.url, 'https://test.invalid/path')
      assert.equal(body.group, 'Proxy')
      tests.push(body.name)
      return body.name === 'A' ? {status:403,elapsed_ms:5} : {status:200,elapsed_ms:260}
    }
    if (url.pathname === '/api/proxies') {
      if (request.method() === 'PUT') {
        current = request.postDataJSON().name
        switches.push(current)
        return {live:true}
      }
      return {proxies:{ Proxy:{type:'Selector',all:['A','B','direct'],now:current},
        A:{type:'VMess'}, B:{type:'SOCKS'}, direct:{type:'Direct'} }}
    }
    if (url.pathname === '/api/route-test') {
      assert.equal(request.postDataJSON().url,'https://test.invalid/path')
      return {outbound:current,site:{status:200,elapsed_ms:260}}
    }
    return {running:true}
  })
  await page.goto('https://fixture.test/?classic=1')
  await page.locator('nav button').filter({hasText:'网络诊断'}).click()
  await page.getByLabel('目标网址').fill('test.invalid/path?token=private#secret')
  const click = name => page.getByRole('button',{name}).click()
  await click('选择分组')
  await click(/开始对比/)
  await page.getByText('本页推荐').waitFor()
  assert.deepEqual(tests.sort(), ['A','B'])
  assert.match(await page.locator('.score').first().innerText(), /^B/)
  assert.equal(await page.getByText('选用',{exact:true}).count(),1)
  await click(/再次测试/)
  await page.getByText('成功 2/2').waitFor()
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth))
  await click('选用')
  await page.getByText(/确认将/).waitFor()
  assert.deepEqual(switches,[])
  await click('确认切换')
  await page.getByText(/已确认实际出口为 B/).waitFor()
  await click(/恢复原节点/)
  await click('确认切换')
  await page.getByText(/已确认实际出口为 direct/).waitFor()
  assert.deepEqual(switches,['B','direct'])
  await page.getByLabel('目标网址').fill('another.example')
  assert.equal(await page.locator('.score').count(),0)
  await page.close()
}

async function alerts(browser) {
  let rows = []
  const delivery = { enabled: true, invalid: false, failures: 1, pending: 1, last_status: 503, retry_at: 180, last_success: 0 }
  const page = await fixture(browser, 'frontend', 390, url =>
    url.pathname.endsWith('/alerts') ? rows : { hosts: [], settings: {}, delivery })
  await page.addInitScript(() => {
    localStorage.setItem('sb-easy-role', 'admin')
    localStorage.setItem('sb-easy-username', 'test')
    localStorage.setItem('sb-easy-token', 'fixture')
    localStorage.setItem('sb-easy-locale', 'en')
    window.reports = []
    window.Notification = class {
      static permission = 'granted'
      static async requestPermission() { return this.permission }
      constructor(_, { body }) { window.reports.push(body) }
    }
  })
  await page.clock.install()
  await page.goto('https://fixture.test/observability?classic=1')
  await page.getByText('Retry scheduled').waitFor()
  await page.getByText(/HTTP 503/).waitFor()
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth))
  await page.setViewportSize({ width: 1280, height: 875 })
  Object.assign(delivery, { failures: 0, pending: 0, last_success: 200 })
  const initial = page.waitForResponse(r => r.url().includes('/alerts?active=0'))
  await page.getByRole('button', { name: 'Enable notifications' }).click()
  await initial
  const tick = async () => {
    const next = page.waitForResponse(r => r.url().includes('/alerts?active=0'))
    await page.clock.fastForward(61000)
    await next
  }
  rows = [{ id: 1, kind: 'device_offline', resource_id: 'private-device', opened_at: 10 }]
  await tick()
  await page.waitForFunction(() => window.reports.length === 1)
  await page.getByText('Last delivery succeeded').waitFor()
  await page.getByText('#1', { exact: true }).waitFor()
  rows[0].resolved_at = 20
  await tick()
  await page.waitForFunction(() => window.reports.length === 2)
  assert.deepEqual(await page.evaluate(() => window.reports), ['1 new alerts, 0 resolved.', '0 new alerts, 1 resolved.'])
  await page.getByRole('button', { name: 'Disable notifications' }).click()
  await page.close()
}

async function backup(browser) {
  const page = await fixture(browser, 'frontend', 390, () => ({}))
  await page.addInitScript(() => {
    localStorage.setItem('sb-easy-role', 'admin')
    localStorage.setItem('sb-easy-token', 'fixture')
    localStorage.setItem('sb-easy-locale', 'en')
  })
  await page.goto('https://fixture.test/settings?classic=1')
  const panel = page.locator('.full-backup')
  await panel.getByText('Schedule daily backups').click()
  await panel.getByText(/SB_EASY_BACKUP_UTC=03:30/).waitFor()
  await panel.locator('input[type=number]').fill('0')
  assert.equal(await panel.locator('code.cron').count(), 0)
  await panel.locator('input[type=number]').fill('7')
  await panel.locator('select').selectOption('cron')
  await panel.getByText(/30 3 .*SB_EASY_BACKUP_KEEP=7/).waitFor()
  await panel.getByText('Verify and restore').click()
  await panel.locator('input[type=datetime-local]').fill('2026-03-06T23:15:12')
  const instant = await page.evaluate(() => new Date('2026-03-06T23:15:12').toISOString())
  await panel.getByText('./scripts/backup.sh verify --before ' + instant).waitFor()
  await panel.getByText('./scripts/backup.sh restore --before ' + instant + ' --into ./data/recovered').waitFor()
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth))
  await page.close()
}

async function main() {
  const browser = await chromium.launch({ executablePath: process.env.SB_EASY_CHROMIUM || undefined })
  try {
    await diagnose(browser, 390)
    await diagnose(browser, 1366)
    await compareNodes(browser, 390)
    await compareNodes(browser, 1366)
    await alerts(browser)
    await backup(browser)
    console.log('PASS mobile & desktop network diagnosis, candidate comparison, restore, privacy alert/recovery notifications and backup commands')
  } finally { await browser.close() }
}
main().catch(error => { console.error(error); process.exitCode = 1 })

// Run after scripts/build-nsh.py web. Every request is served from the generated bundle.
const { chromium } = require('playwright')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const root = path.resolve(__dirname, '../linux/.nsh/web')
const output = path.resolve(__dirname, '../build/nsh/screens')
const demo = {
  mode: 'workspace', title: '连接概览', screen: 'home', active: 'home', subtitle: '日常网络 · 独立连接',
  tabs: ['概览', '代理', '订阅', '路由', '诊断', '设置'].map((label, i) => ({
    label, id: ['home', 'proxies', 'subscriptions', 'routing', 'tools', 'settings'][i],
  })),
  hero: { title: '已连接', detail: '本机代理 · 测试线路', tone: 'good', action: { label: '断开连接', id: 'stop', primary: true } },
  stats: [{ label: '上传速率', value: '2.1 KB/s' }, { label: '下载速率', value: '141 KB/s' }, { label: '累计流量', value: '127 MB' }],
  sections: [{ title: '网络', items: [
    { label: '系统代理', id: 'proxy', checked: true, detail: '断开连接时恢复原来的设置' },
    { label: '默认节点', id: 'nodes', value: '测试线路' }, { label: '不可用', id: 'blocked', disabled: true },
  ] }], rows: [],
}
async function check(browser) {
  const errors = []
  const page = await browser.newPage({ viewport: { width: 1140, height: 740 } })
  page.setDefaultTimeout(5000)
  page.on('pageerror', e => errors.push(e.message))
  await page.route('**/*', route => {
    const url = new URL(route.request().url())
    assert.equal(url.origin, 'https://workspace.test')
    if (url.pathname === '/') return route.fulfill({ contentType: 'text/html',
      body: '<!doctype html><div id="app" style="position:fixed;inset:0"></div>' })
    const file = path.resolve(root, '.' + url.pathname)
    assert(file.startsWith(root + path.sep))
    return route.fulfill({ path: file })
  })
  await page.goto('https://workspace.test/')
  await page.evaluate(async data => {
    const { mountList, enabled } = await import('/host.js')
    window.received = []
    window.enabled = enabled
    window.ui = await mountList(document.getElementById('app'), data, id => received.push(id))
  }, demo)
  const frame = page.frameLocator('iframe')
  const item = text => frame.getByText(text, { exact: true }).first()
  async function snap(name) {
    await page.screenshot({ path: path.join(output, name + '.png') })
  }
  await item('已连接').waitFor()
  const fonts = await item('已连接').evaluate(async el => {
    await document.fonts.ready
    return { family: getComputedStyle(el).fontFamily, registered: [...document.fonts].map(f => [f.family, f.status]) }
  })
  assert.match(fonts.family, /Vibe42 Sans/)
  assert(fonts.registered.some(([name, status]) => name === 'Vibe42 Sans' && status === 'loaded'))
  await snap('desktop')
  await item('断开连接').click()
  await item('不可用').click({ force: true })
  await item('系统代理').click()
  await page.setViewportSize({ width: 390, height: 800 })
  await page.evaluate(() => { document.documentElement.dataset.theme = 'dark' })
  await item('sb-easy').waitFor({ state: 'hidden' })
  await item('代理').click()
  await snap('phone')
  const next = { mode: 'workspace', tabs: demo.tabs, screen: 'proxies', title: '选择节点', active: 'proxies',
    rows: Array.from({ length: 2000 }, (_, n) => ({ id: 'id' + n, name: 'Line ' + n, group: 'Group ' + (n % 2), latency: n + 1 })) }
  await page.evaluate(data => ui.update(data), next)
  await item('Line 1').waitFor()
  assert(await frame.getByText(/^Line \d+$/).count() < 100)
  await snap('proxies')
  await frame.locator('input').first().fill('1999')
  await item('Line 1999').click()
  await page.evaluate(data => ui.update(data), { ...next, selected: 'id1999' })
  await item('当前').waitFor()
  assert.deepEqual(await page.evaluate(() => received), ['stop', 'proxy', 'proxies', 'id1999'])
  assert(!await page.evaluate(data => enabled(data, 'stop'), next))
  await page.evaluate(data => ui.update(data), demo)
  await item('已连接').waitFor()
  await page.evaluate(() => ui.destroy())
  assert.equal(await page.locator('iframe').count(), 0)
  assert.deepEqual(errors, [])
}
;(async () => {
  fs.mkdirSync(output, { recursive: true })
  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM })
  try { await check(browser); console.log('NSH workspace browser tests passed') }
  finally { await browser.close() }
})().catch(error => { console.error(error); process.exitCode = 1 })

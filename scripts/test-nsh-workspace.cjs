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

// Match the Android host's display model, including opaque tab IDs.
const tabs = ['总览', '代理', '订阅', '诊断', '设置'].map((label, i) => ({ label, id: 'w1-' + i }))
const home = {
  mode: 'workspace', locale: 'zh', screen: 'home', title: 'sb-easy', subtitle: '受管模式', tabs, active: tabs[0].id,
  hero: { title: '已连接', detail: '本次累计 1.28 GB', tone: 'good', action: { id: 'w1-5', label: '停止 VPN', primary: true } },
  stats: [{ label: '下载', value: '8.4 MB/s' }, { label: '上传', value: '216.0 KB/s' }, { label: '活动连接', value: '24' }],
  sections: [
    { title: '当前线路', items: [
      { id: 'w1-6', label: '默认代理', detail: '日本 · 东京 01' },
      { id: 'w1-7', label: '服务分组与节点' },
      { id: 'w1-8', label: '流量统计', detail: '按应用与域名查看流量和出口' },
    ] },
    { title: '运行配置', items: [
      { id: 'w1-9', label: '日常网络', detail: '2026年12月28日 10:24:15' },
      { id: 'w1-10', label: '立即同步' },
    ] },
  ], rows: [],
}
const routing = {
  mode: 'workspace', locale: 'zh', screen: 'routing', title: '默认代理', subtitle: '日本 · 东京 01',
  tabs, active: tabs[1].id, back: { id: 'w2-0', label: '返回' }, actions: [{ id: 'w2-1', label: '本组测速' }],
  sections: [{ items: [{ id: 'w2-2', label: '按网站选节点' }] }],
  action: '选择', selected: 'w2-3', rows: [
    { id: 'w2-3', name: '日本 · 东京 01', group: 'trojan', detail: '98 分 · 5/5 次响应', latency: 64 },
    { id: 'w2-4', name: '香港 · 九龙 02', group: 'trojan', detail: '可用', latency: 32 },
    { id: 'w2-5', name: '新加坡 01', group: 'vmess', detail: '可用', latency: 105 },
    { id: 'w2-6', name: '美国 · 西雅图 01', group: 'vmess', detail: '可用', latency: 237 },
    { id: 'w2-7', name: '英国 · 伦敦 03', group: 'trojan', detail: '未检测' },
    { id: 'w2-8', name: '直接连接', group: 'direct', detail: '不使用代理' },
  ],
}
const settings = {
  mode: 'workspace', locale: 'zh', screen: 'settings', title: '设置', subtitle: '受管模式', tabs, active: tabs[4].id,
  sections: [
    { title: '设备与中心', items: [
      { label: '应用', value: '1.9.1' }, { label: 'sing-box', value: '1.14.3' },
      { label: '设备', value: 'Android' }, { label: '配置', value: '日常网络' },
      { id: 'w3-0', label: '中心地址', detail: '仅在本机查看或复制', value: 'HTTPS' },
    ] },
    { title: '配置与恢复', items: [
      { id: 'w3-1', label: '立即同步配置' }, { id: 'w3-2', label: '检查更新与旧版恢复' },
      { id: 'w3-3', label: '加密偏好备份与中心漫游' },
      { id: 'w3-4', label: '后台与系统 VPN', detail: '电池优化、始终开启和断线阻断' },
      { id: 'w3-5', label: '使用原生界面', detail: '可在设置中切回 NSH' },
    ] },
    { title: '客户端模式', items: [
      { id: 'w3-6', label: '切换到独立模式', detail: '请先断开 VPN', disabled: true },
      { id: 'w3-7', label: '清除本机并重新注册', disabled: true, danger: true },
    ] },
  ], rows: [],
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
  const tab = name => frame.getByRole('tab', { name, exact: true })
  const update = data => page.evaluate(data => ui.update(data), data)
  const theme = value => page.evaluate(value => { document.documentElement.dataset.theme = value }, value)
  async function inside(locator) {
    const { width, height } = page.viewportSize()
    const box = await locator.boundingBox()
    assert(box && box.width > 0 && box.height > 0 && box.x >= 0 && box.x + box.width <= width &&
      box.y >= 0 && box.y + box.height <= height, locator + ' outside viewport: ' + JSON.stringify(box))
    return box
  }
  async function snap(name) {
    await page.mouse.move(0, 0)
    await page.screenshot({ path: path.join(output, name + '.png') })
  }
  await item('已连接').waitFor()
  const fonts = await item('已连接').evaluate(async el => {
    await document.fonts.ready
    return { family: getComputedStyle(el).fontFamily, registered: [...document.fonts].map(f => [f.family, f.status]) }
  })
  assert.match(fonts.family, /Vibe42 Sans/)
  assert(fonts.registered.some(([name, status]) => name === 'Vibe42 Sans' && status === 'loaded'))
  const rail = await inside(tab('设置'))
  const content = await inside(frame.getByTestId('workspace'))
  assert(rail.x + rail.width <= content.x, 'desktop navigation overlaps content')
  await snap('desktop')
  await item('断开连接').click()
  await item('不可用').click({ force: true })
  await item('系统代理').click()

  const stats = [...demo.stats, { label: '活动连接', value: '24' }]
  await update({ ...demo, stats, sections: home.sections })
  await item('运行配置').waitFor()
  const left = await inside(item('当前线路'))
  const right = await inside(item('运行配置'))
  assert(left.y === right.y && left.x + left.width < right.x, 'wide sections must occupy separate columns')
  const metrics = () => Promise.all(stats.map(stat => inside(item(stat.value))))
  const wide = await metrics()
  assert(wide.every((box, i) => box.y === wide[0].y && (!i || wide[i - 1].x + wide[i - 1].width < box.x)),
    'desktop metrics should fit on one line')
  await snap('desktop-wide')
  await page.setViewportSize({ width: 390, height: 800 })
  await theme('dark')
  await item('sb-easy').waitFor({ state: 'hidden' })
  const [a, b, c, d] = await metrics()
  assert(a.y === b.y && c.y === d.y && a.y < c.y && a.x < b.x && c.x < d.x, 'phone should use a 2×2 grid')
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

  await update(home)
  await item('停止 VPN').waitFor()
  const dark = await item('sb-easy').evaluate(el => getComputedStyle(el).color)
  await snap('home-dark')
  await theme('light')
  await page.waitForFunction(dark => {
    const title = document.querySelector('iframe').contentDocument.querySelector('[aria-label="sb-easy"]')
    return title && getComputedStyle(title).color !== dark
  }, dark)
  await snap('home-light')
  await item('停止 VPN').click()
  await item('默认代理').click()

  await update(routing)
  await item('本组测速').waitFor()
  const search = frame.locator('input').first()
  assert.equal(await search.inputValue(), '', 'search leaked across screens')
  await inside(search)
  await snap('routing')
  // Recycled rows can retain their text off screen. Query the live buttons.
  const row = name => frame.getByTestId('workspace').getByRole('button', { name, exact: true })
  await item('trojan').click()
  await item('低延迟优先').click()
  await item('默认顺序').waitFor()
  assert.equal(await row('新加坡 01').count(), 0)
  assert((await inside(row('香港 · 九龙 02'))).y < (await inside(row('日本 · 东京 01'))).y)
  await search.fill('九龙')
  await update({ ...routing, selected: 'w2-4', subtitle: '香港 · 九龙 02' })
  await row('香港 · 九龙 02').getByText('当前').waitFor()
  assert.equal(await search.inputValue(), '九龙')
  await frame.getByRole('button', { name: '清空搜索' }).click()
  assert.equal(await search.inputValue(), '')
  await row('日本 · 东京 01').waitFor()
  assert.equal(await row('新加坡 01').count(), 0, 'group was reset on refresh')
  await item('默认顺序').click()
  // The phone host resizes its surface above the soft keyboard.
  await page.setViewportSize({ width: 320, height: 288 })
  await search.fill('九龙')
  await snap('short-search')
  const result = await inside(row('香港 · 九龙 02'))
  const viewport = await inside(frame.getByTestId('workspace'))
  assert(result.y + result.height <= viewport.y + viewport.height, 'keyboard obscures the first match')
  await row('香港 · 九龙 02').click()
  assert.equal(await page.evaluate(() => received.at(-1)), 'w2-4')
  await page.setViewportSize({ width: 390, height: 800 })
  await item('本组测速').waitFor()
  await item('返回').click()

  await update(settings)
  await item('设备与中心').waitFor()
  await snap('settings')
  await page.setViewportSize({ width: 320, height: 600 })
  await item('使用原生界面').hover()
  await inside(item('使用原生界面'))
  const list = await inside(frame.getByTestId('workspace'))
  for (const { label } of tabs) {
    const box = await inside(tab(label))
    assert(box.width >= 44 && box.height >= 44 && box.y >= list.y + list.height, label + ' is not a usable bottom tab')
    await tab(label).click()
  }
  assert.deepEqual(await page.evaluate(() => received.slice(4)), ['w1-5', 'w1-6', 'w2-4', 'w2-0', ...tabs.map(t => t.id)])

  const english = {
    ...demo, locale: 'en', title: 'Network overview', subtitle: 'Personal network · Independent mode',
    tabs: ['Overview', 'Proxies', 'Subscriptions', 'Routing', 'Diagnostics', 'Settings'].map((label, i) => ({ ...demo.tabs[i], label })),
    hero: { title: 'Disconnected', detail: 'Ready to connect', tone: 'neutral', action: { id: 'start', label: 'Start VPN', primary: true } },
    stats: [{ label: 'Download', value: '0 B/s' }, { label: 'Upload', value: '0 B/s' }, { label: 'Connections', value: '0' }],
    sections: [{ title: 'Network', items: [{ id: 'system', label: 'System proxy', checked: false,
      detail: 'Restore previous settings on disconnect' }] }],
  }
  await update(english)
  await item('Start VPN').waitFor()
  await inside(item('Start VPN'))
  await snap('narrow-en')
  // Programmatic navigation to an off-screen tab must reveal it without a tap.
  await update({ ...english, active: 'settings' })
  await frame.locator('[role=tab][aria-selected=true]').getByText('Settings').waitFor()
  await inside(tab('Settings'))
  await tab('Settings').click()
  assert.equal(await page.evaluate(() => received.at(-1)), 'settings')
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

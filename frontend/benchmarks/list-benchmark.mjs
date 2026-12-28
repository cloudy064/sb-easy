// Run after npm run build. Pass one or more dist directories to interleave
// builds. By default use local files. SB_EASY_BENCH_ORIGIN can point at a
// loopback server for one build. All API calls are synthetic in both modes.
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { existsSync, statSync, readFileSync } from 'node:fs'
import path from 'node:path'
import { gzipSync } from 'node:zlib'

const require = createRequire(import.meta.url)
const { chromium } = require(process.env.SB_EASY_PLAYWRIGHT_PACKAGE || 'playwright')
const builds = process.argv.length > 2 ? process.argv.slice(2) : ['dist']
if (process.env.SB_EASY_BENCH_ORIGIN) assert.equal(builds.length, 1, 'Only one build can use a live static root')
const cases = [
  {
    url: '/devices', size: 300, ready: '.device-card', input: '.search input', end: 'Device 299',
    queries: ['device 23', 'device', 'device 1', ''],
  }, {
    url: '/devices/device0', size: 1000, ready: '.conn-head', input: '.domain-search', end: 'domain999.example.com',
    queries: ['domain23', 'domain', 'domain1', ''],
  }, {
    url: '/proxies', size: 5000, ready: '.node-card', input: '.node-filters input', end: 'Node 4999',
    queries: ['node 23', 'node', 'node 1', ''],
  },
]
const api = {
  '/api/hosts/profiles': [{id:'pro1', name:'Test profile', mode:'managed', template:'{}'}],
  '/api/subscriptions': [{id:'sub1', name:'Test subscription', url:'https://feed.invalid/private', enabled:true, refresh_interval:3600}],
  '/api/hosts': Array.from({length: 300}, (_, i) => ({
    id: 'device'+i, name: 'Device '+i, capabilities: {platform: i%2 ? 'linux' : 'android'},
    enabled: true, singbox_state: '{"running":true,"version":"1.14.3"}', last_seen: new Date().toISOString(),
  })),
  '/api/hosts/device0/telemetry': {
    at: new Date().toISOString(), connections: [], conn_count: 0,
    domain_stats: Array.from({length: 1000}, (_, i) => ({
      domain: 'domain'+i+'.example.com', connection_count: i*79%103, downlink_total: i*31, uplink_total: i*47,
      chain: ['selector','node'+i%10], outbound: 'node'+i%10, rule: 'proxy', last_seen: Date.now(),
    })),
  },
  '/api/proxy/nodes': Array.from({length: 5000}, (_, i) => ({
    id: 'n'+i, node_type: i%2 ? 'http' : 'vmess', tag: 'Node '+i,
    server: 'proxy'+i+'.example.com', server_port: 1080, enabled: true, latency: i%700,
  })),
}

const browser = await chromium.launch({executablePath: process.env.SB_EASY_CHROMIUM || undefined})
const errors = []
async function open(dist, {url, ready}, fail = false, blockStorage = false) {
  const page = await browser.newPage({viewport:{width:1280, height:850}, locale:'en'})
  page.setDefaultTimeout(12000)
  await page.addInitScript(role => {
    localStorage.setItem('sb-easy-token','fixture')
    localStorage.setItem('sb-easy-role', role)
  }, url.includes('device0') ? 'viewer' : 'admin')
  if (blockStorage) await page.addInitScript(() => {
    for (const method of ['getItem', 'setItem', 'removeItem']) {
      const original = Storage.prototype[method]
      Storage.prototype[method] = function(key, ...args) {
        if (key.startsWith('sb-easy-compact-list:')) throw new DOMException('Storage blocked')
        return original.call(this, key, ...args)
      }
    }
  })
  const origin = process.env.SB_EASY_BENCH_ORIGIN || 'https://fixture.invalid'
  assert(origin === 'https://fixture.invalid' || /^http:\/\/127\.0\.0\.1:\d+$/.test(origin))
  const assets = new Set()
  page.on('pageerror', e => errors.push(e.message))
  await page.route('**/*', async route => {
    const request = new URL(route.request().url())
    const file = request.pathname
    if (request.origin !== origin) return route.abort()
    if (file.startsWith('/api/')) return route.fulfill({json: api[file] ?? []})
    if (fail && file === '/nsh/host.js') return route.abort()
    const local = path.join(dist, file === url ? 'index.html' : file)
    if (!existsSync(local)) return route.abort()
    assets.add(local)
    return process.env.SB_EASY_BENCH_ORIGIN ? route.continue() : route.fulfill({path: local})
  })
  await page.goto(origin+url+'?classic=1')
  await page.waitForSelector(ready)
  if (url.includes('device0')) {
    await page.getByRole('button',{name:'Domain routes', exact:true}).click()
    await page.waitForSelector('.domain-name')
  }
  assert(![...assets].some(file => file.includes('/nsh/')), 'NSH must load only on demand')
  return {page, assets}
}

// Identical input event, target and completion condition in both views.
// Wait for the UI to show the single matching row and force its layout.
// Only the full-list -> last-row step counts. Clear after each sample.
async function lookup(field, {end, size}) {
  const compact = window !== window.top
  function find(query) {
    return new Promise((resolve, reject) => {
      const observer = new MutationObserver(() => {
        if (compact) {
          const lines = document.body.innerText.split('\n')
          if (!lines.includes((query ? '1' : size) + ' / ' + size) || (query && !lines.includes(query))) return
        } else {
          const rows = document.querySelectorAll('.device-name-link, .node-tag, .domain-name')
          if (query ? rows.length !== 1 || !rows[0].innerText.includes(query) : rows.length <= 1) return
        }
        void document.body.offsetHeight
        const elapsed = performance.now() - start
        clearTimeout(timer)
        observer.disconnect()
        resolve(elapsed)
      })
      const timer = setTimeout(() => { observer.disconnect(); reject(Error('List search timed out')) }, 5000)
      observer.observe(document.body, {subtree:true, childList:true, characterData:true})
      const start = performance.now()
      field.value = query
      field.dispatchEvent(new Event('input', {bubbles:true}))
    })
  }
  const samples = []
  for (let i = 0; i < 8; i++) {
    await new Promise(requestAnimationFrame)
    const sample = await find(end)
    await find('')
    if (i) samples.push(+sample.toFixed(2))
  }
  return samples
}

const median = values => [...values].sort((a,b) => a-b)[Math.floor(values.length/2)]

async function run(dist, scenario) {
  const {page, assets} = await open(dist, scenario)
  const result = await page.evaluate(async ({input, queries}) => {
    const field = document.querySelector(input)
    const elements = document.querySelectorAll('*').length
    const samples = []
    for (let i = 0; i < 5; i++) {
      let time = 0
      for (const query of queries) {
        const start = performance.now()
        field.value = query
        field.dispatchEvent(new Event('input', {bubbles:true}))
        await Promise.resolve() // Vue flush
        void document.body.offsetHeight // include pending layout
        time += performance.now() - start
      }
      if (i) samples.push(time)
    }
    return {elements, samples}
  }, scenario)
  const files = [...assets].filter(file => /\.(css|js)$/.test(file))
  const bytes = files.reduce((sum, file) => sum + statSync(file).size, 0)
  const gzip = files.reduce((sum, file) => sum + gzipSync(readFileSync(file)).length, 0)
  const lookupMs = await page.locator(scenario.input).evaluate(lookup, scenario)
  await page.close()
  return {bytes, gzip, files: files.length, lookupMs, ...result}
}

async function compact(dist, scenario, testActions) {
  const {page, assets} = await open(dist, scenario)
  const toggle = page.locator('.list-mode button')
  const openMs = await toggle.evaluate(async (button, size) => {
    const start = performance.now()
    button.click()
    while (performance.now()-start < 18000) {
      await new Promise(requestAnimationFrame)
      const doc = document.querySelector('.nsh-list iframe')?.contentDocument
      if (doc?.body?.innerText.includes(size + ' / ' + size) && doc.querySelector('input')) {
        return performance.now()-start
      }
    }
    throw Error('NSH failed to show the fixture')
  }, scenario.size)
  const frame = page.frameLocator('.nsh-list iframe')
  const search = frame.getByRole('textbox', {name:'Search'})
  const device = scenario.url === '/devices'
  const elements = await page.evaluate(() => document.querySelectorAll('*').length +
    document.querySelector('iframe').contentDocument.querySelectorAll('*').length)
  const bytes = [...assets].filter(file => file.includes('/nsh/')).reduce((sum, file) => sum + statSync(file).size, 0)
  const lookupMs = await search.evaluate(lookup, scenario)
  const result = {elements, bytes, openMs: +openMs.toFixed(2), lookupMs}
  if (!testActions) { await page.close(); return result }
  await toggle.click()
  await page.waitForSelector(scenario.input)
  assert.equal(await page.locator('.nsh-list iframe').count(), 0)
  await toggle.click()
  await search.fill(scenario.end)
  await frame.getByText(scenario.end, {exact:true}).first().click()
  if (device) await page.waitForURL('**/devices/device299')
  else if (scenario.url.includes('device0')) {
    await page.locator('.route-dialog[open]').getByText(scenario.end, {exact:true}).first().waitFor()
  } else {
    const tag = page.locator('.modal form input').first()
    await tag.waitFor()
    assert.equal(await tag.inputValue(), scenario.end)
  }
  await page.close()
  return result
}

const results = {}
try {
  for (const scenario of cases) {
    for (let i = 0; i < 3; i++) {
      for (const dist of builds) {
        const result = await run(dist, scenario)
        const target = (results[dist] ??= {})[scenario.url] ??= {...result, samples:[], lookupMs:[]}
        target.samples.push(...result.samples)
        target.lookupMs.push(...result.lookupMs)
        if (existsSync(path.join(dist, 'nsh/host.js'))) {
          const list = await compact(dist, scenario, i === 0)
          const nsh = target.nsh ??= {elements:list.elements, bytes:list.bytes, openMs:[], lookupMs:[]}
          nsh.openMs.push(list.openMs)
          nsh.lookupMs.push(...list.lookupMs)
        }
      }
    }
  }
  for (const [dist, pages] of Object.entries(results)) {
    for (const [url, data] of Object.entries(pages)) {
      const samples = data.samples.sort((a,b) => a-b)
      data.medianMs = +((samples[5]+samples[6])/2).toFixed(2)
      data.samples = samples.map(v => +v.toFixed(2))
      data.findMedianMs = median(data.lookupMs)
      if (!data.nsh) continue
      data.nsh.findMedianMs = median(data.nsh.lookupMs)
      data.nsh.openMedianMs = median(data.nsh.openMs)
      const scenario = cases.find(c => c.url === url)
      const {page} = await open(dist, scenario, true)
      await page.locator('.list-mode button').click()
      await page.getByText(/Compact view unavailable/).waitFor()
      await page.waitForSelector(scenario.input)
      await page.close()
    }
  }
  for (const dist of builds) {
    if (!existsSync(path.join(dist, 'nsh/host.js'))) continue
    const blocked = await open(dist, cases[0], false, true)
    await blocked.page.locator('.list-mode button').click()
    await blocked.page.frameLocator('iframe').getByRole('textbox', {name:'Search'}).waitFor()
    await blocked.page.locator('.list-mode button').click()
    await blocked.page.waitForSelector(cases[0].input)
    await blocked.page.close()
    // List preference follows the current account between pages. Both views
    // use the existing editors, and no private subscription URLs are visible.
    const {page} = await open(dist, {url:'/subscriptions', ready:'.sub-card'})
    await page.locator('.list-mode button').click()
    const frame = page.frameLocator('.nsh-list iframe')
    await frame.getByText('Test subscription', {exact:true}).first().click()
    assert.equal(await page.locator('.modal input').first().inputValue(), 'Test subscription')
    assert(!(await frame.locator('body').innerText()).includes('private'))
    await page.locator('.modal button[type=button]').first().click()
    await page.locator('a[href="/profiles"]').first().click()
    await frame.getByText('Test profile', {exact:true}).first().click()
    assert.equal(await page.locator('.modal input').first().inputValue(), 'Test profile')
    await page.close()
  }
  assert.deepEqual(errors, [])
  console.log(JSON.stringify({chromium: browser.version(), results}, null, 2))
} finally { await browser.close() }

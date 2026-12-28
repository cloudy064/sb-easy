#!/usr/bin/env node
// Run against the built panel in an isolated browser. No account or network required.
const assert = require('node:assert/strict')
const path = require('node:path')
const manifest = require('../config/client-releases.json')
const { chromium } = require(process.env.SB_EASY_PLAYWRIGHT_PACKAGE || 'playwright')
const dist = path.resolve(process.argv[2] || path.join(__dirname, '../frontend/dist'))

async function check(browser, locale, width) {
  const page = await browser.newPage({ locale, viewport: { width, height: 920 } })
  const errors = []
  page.on('pageerror', e => errors.push(e.message))
  await page.addInitScript(() => localStorage.setItem('sb-easy-token', 'offline-test'))
  await page.route('**/*', route => {
    const { origin, pathname } = new URL(route.request().url())
    if (origin !== 'http://downloads.test') return route.abort()
    if (pathname === '/downloads') return route.fulfill({ path: path.join(dist, 'index.html') })
    if (/^\/assets\/[\w.-]+$/.test(pathname)) return route.fulfill({ path: path.join(dist, pathname) })
    return route.abort()
  })
  async function verify(channel) {
    await page.waitForSelector(`[data-channel="${channel}"][aria-pressed=true]`)
    for (const platform of ['android', 'windows', 'linux', 'apple']) {
      const card = page.locator(`[data-platform="${platform}"]`)
      const release = manifest[channel][platform]
      const urls = await card.locator('.download-button').evaluateAll(items => items.map(node => node.href))
      assert.deepEqual(urls, release?.artifacts.map(item => item.url) || [])
      if (!release) continue
      if (release.nsh_packages) {
        const labels = await card.locator('.download-button').allTextContents()
        assert.equal(labels.filter(label => label.includes('NSH')).length, 4)
        assert.equal(labels.filter(label => /兼容版|Compatibility/.test(label)).length, 2)
        assert.match(await card.locator('.version-details').innerText(), /8\.0\+.*7\.0\+/s)
      }
      assert.equal(await card.locator('.release-links a').last().getAttribute('href'), release.source_url)
      await card.locator('details').evaluate(el => { el.open = true })
      assert.deepEqual(await card.locator('details code').allTextContents(), release.artifacts.map(item => item.sha256))
    }
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth))
  }
  await page.goto('http://downloads.test/downloads?classic=1')
  await verify('published')
  await page.locator('[data-channel="previews"]').click()
  await verify('previews')
  await page.reload()
  await verify('previews')
  await page.locator('[data-channel="published"]').click()
  await verify('published')
  assert.deepEqual(errors, [])
  await page.close()
}

async function main() {
  const browser = await chromium.launch(process.env.SB_EASY_CHROMIUM ? { executablePath: process.env.SB_EASY_CHROMIUM } : {})
  try {
    await check(browser, 'zh-CN', 390)
    await check(browser, 'en-US', 1366)
    console.log('Download channels, persistence, links, hashes and mobile layout passed.')
  } finally { await browser.close() }
}
main().catch(error => { console.error(error); process.exitCode = 1 })

#!/usr/bin/env node
// Real C server and built panel, private DB and loopback ports only.
const assert = require('node:assert/strict')
const fs = require('node:fs/promises')
const os = require('node:os')
const path = require('node:path')
const net = require('node:net')
const { once } = require('node:events')
const { spawn } = require('node:child_process')
const { randomBytes } = require('node:crypto')

async function main() {
  const { chromium } = require(process.env.SB_EASY_PLAYWRIGHT_PACKAGE || 'playwright')
  const repo = path.resolve(__dirname, '..')
  const scratch = await fs.mkdtemp(path.join(os.tmpdir(), 'sb-config-ui-'))
  const socket = net.createServer().listen(0, '127.0.0.1')
  await once(socket, 'listening')
  const port = socket.address().port
  await new Promise(resolve => socket.close(resolve))
  const origin = `http://127.0.0.1:${port}`
  const password = randomBytes(24).toString('hex')
  const child = spawn(path.resolve(process.argv[2] || path.join(repo, 'build/c-product-audit/sb-easy-c-server')), [], {
    cwd: repo, env: { PATH: process.env.PATH, HOME: scratch,
      BIND_ADDR: `127.0.0.1:${port}`, DATABASE_URL: `sqlite:${path.join(scratch, 'panel.db')}`,
      MIGRATIONS_DIR: path.join(repo, 'migrations'), PUBLIC_SERVER: origin,
      STATIC_DIR: path.resolve(process.argv[3] || path.join(repo, 'frontend/dist')),
      JWT_SECRET: randomBytes(32).toString('hex'), ADMIN_PASSWORD: password,
      WG_ENABLED: 'false', SINGBOX_MANAGED: 'false', SUBSCRIPTION_AUTO_REFRESH: 'false', LOG_LEVEL: 'warn',
    }, stdio: ['ignore', 'ignore', 'pipe'],
  })
  let logs = '', browser
  child.stderr.on('data', data => { logs += data.toString() })
  try {
    let ready = false
    for (let i = 0; i < 100; ++i) {
      if (child.exitCode !== null) throw new Error(`Server exited: ${logs}`)
      try { if ((await fetch(origin + '/api/health')).ok) { ready = true; break } } catch {}
      await new Promise(resolve => setTimeout(resolve, 100))
    }
    assert(ready)
    const login = await fetch(origin + '/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password }) })
    const { token } = await login.json()
    async function api(url, body, method, credential = token) {
      const response = await fetch(origin + '/api' + url, { method: method || (body ? 'POST' : 'GET'),
        headers: { Authorization: `Bearer ${credential}`, 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined })
      const value = await response.json()
      assert.equal(response.status, 200, JSON.stringify(value))
      return value
    }
    const host = await api('/hosts', { name: 'Config sync browser fixture', profile_id: 'default', capabilities: { runs_singbox: false, is_wg_member: false } })
    const endpoint = `/hosts/${host.id}/config-state`
    browser = await chromium.launch({ headless: true, ...(process.env.SB_EASY_CHROMIUM ? { executablePath: process.env.SB_EASY_CHROMIUM } : {}) })
    const page = await browser.newPage({ viewport: { width: 1365, height: 1000 } })
    const errors = []
    const overviewRequests = []
    page.on('pageerror', error => errors.push(error.message))
    function trackOverview(request) {
      const path = new URL(request.url()).pathname
      if (['/api/hosts', '/api/subscriptions', '/api/proxy/nodes', '/api/system/dashboard'].includes(path))
        overviewRequests.push(path)
    }
    page.on('request', trackOverview)
    await page.addInitScript(() => localStorage.setItem('sb-easy-locale', 'en'))
    await page.goto(origin + '/login?classic=1')
    await page.locator('input[type=password]').fill(password)
    await page.locator('button[type=submit]').click()
    await page.waitForURL(origin + '/')
    await page.getByRole('link', { name: /Config sync browser fixture/ }).waitFor()
    page.off('request', trackOverview)
    assert.deepEqual(overviewRequests, ['/api/system/dashboard'])
    await page.getByRole('button', { name: 'Add device', exact: true }).click()
    await page.waitForURL(url => url.pathname === '/devices')
    const enrollment = page.locator('.enrollment-modal')
    await enrollment.locator('input').first().fill('Shared default with Tailscale')
    await enrollment.locator('.tailscale-settings input[type=checkbox]').first().check()
    const createdResponse = page.waitForResponse(response => response.url() === origin + '/api/hosts' && response.request().method() === 'POST')
    await enrollment.getByRole('button', { name: 'Create authorization', exact: true }).click()
    const created = await (await createdResponse).json()
    await enrollment.getByText('Device authorization is ready', { exact: true }).waitFor()
    assert.equal(created.profile_id, 'default')
    assert.equal(created.tailscale.enabled, true)
    assert.deepEqual((await api(`/hosts/${created.id}/config-state`)).patch, {})
    await page.goto(`${origin}/devices/${created.id}?classic=1`)
    await page.locator('.page-header').getByRole('button', { name: 'Edit', exact: true }).click()
    const management = page.locator('.modal-wide')
    await management.locator('input').first().fill('Renamed synchronized Tailscale device')
    const updatedResponse = page.waitForResponse(response => response.url() === `${origin}/api/hosts/${created.id}` && response.request().method() === 'PUT')
    await management.getByRole('button', { name: 'Save', exact: true }).click()
    const updated = await (await updatedResponse).json()
    await management.waitFor({ state: 'hidden' })
    assert.equal(updated.profile_id, 'default')
    assert.equal(updated.tailscale.enabled, true)
    assert.equal(updated.name, 'Renamed synchronized Tailscale device')
    // Simulate a legacy full-array override on the first read. Verify the
    // warning leaves the draft editable, then test real server validation.
    const warning = 'Device outbounds override node DNS bindings. Review outbounds and dns.servers together'
    await page.route(origin + '/api' + endpoint, async route => {
      const response = await route.fetch()
      await route.fulfill({ response, json: { ...await response.json(), node_dns_warning: warning, node_dns_overridden_count: 2 } })
    }, { times: 1 })
    await page.goto(`${origin}/devices/${host.id}?classic=1`)
    const panel = page.locator('.sync-panel')
    const draft = panel.locator('textarea').first()
    await draft.waitFor()
    assert.deepEqual(JSON.parse(await draft.inputValue()), {})
    await panel.getByText(warning, { exact: true }).waitFor()
    await draft.fill(JSON.stringify({ outbounds: [
      { type: 'socks', tag: 'node', server: 'node.example.test', server_port: 1080, domain_resolver: 'missing' },
    ] }))
    await panel.getByRole('button', { name: 'Save to server', exact: true }).click()
    await panel.getByText(/Node DNS resolver not found/).waitFor()
    assert.deepEqual((await api(endpoint)).patch, {})
    await draft.fill('{"log":{"level":"debug"}}')
    await panel.getByRole('button', { name: 'Save to server', exact: true }).click()
    await page.waitForFunction(() => !document.querySelector('.sync-panel button').disabled)
    assert.deepEqual((await api(endpoint)).patch, { log: { level: 'debug' } })
    assert.equal(await panel.getByText(warning, { exact: true }).count(), 0)

    const receipts = page.locator('.receipts')
    const { agent_token } = await api('/hosts/' + host.id + '/token')
    const agent = (path, body) => api('/agent/' + path, body, undefined, agent_token)
    await receipts.getByText('Saved, waiting for device').waitFor()
    await agent('status', { singbox_running: true, config_etag: 'previous' })
    const fetched = await agent('config-state')
    await receipts.getByText('Delivered, awaiting confirmation').waitFor()
    await agent('status', { singbox_running: true, config_etag: fetched.etag, last_error: 'Fixture failed' })
    await receipts.getByText('Fixture failed').waitFor()
    await agent('status', { singbox_running: true, config_etag: fetched.etag })
    await receipts.getByText('Applied and running').waitFor()
    const queue = async () => {
      await page.getByRole('button', { name: 'Reload', exact: true }).click()
      await receipts.getByText('Queued', { exact: true }).waitFor()
    }
    const operate = async (name, action) => {
      page.once('dialog', dialog => dialog.accept())
      const sent = page.waitForResponse(r => r.url().endsWith('/' + action) && r.request().method() === 'POST')
      await receipts.getByRole('button', { name, exact: true }).click()
      const response = await sent
      assert.equal(response.status(), 200)
      return response.json()
    }
    await queue()
    await operate('Cancel delivery', 'cancel')
    await receipts.getByText('Cancelled before delivery').waitFor()
    assert.deepEqual(await agent('commands'), [])

    await queue()
    const [first] = await agent('commands')
    assert.equal(first.command, 'reload')
    assert.deepEqual(await agent('commands'), [])
    await receipts.getByText('Dispatched, awaiting receipt').waitFor()
    assert.equal(await receipts.getByText('Cancel delivery').count(), 0)
    await agent('commands/' + first.id + '/ack', { status: 'failed', result: 'fixture failure' })
    await receipts.getByText('Device reported failure').waitFor()
    const again = await operate('Retry manually', 'retry')
    assert.notEqual(again.id, first.id)
    const history = await api('/hosts/' + host.id + '/commands')
    assert.equal(history.find(row => row.id === again.id).retry_of, first.id)
    assert.equal(history.find(row => row.id === first.id).retry_id, again.id)
    const pending = await agent('commands')
    assert.deepEqual(pending.map(row => row.id), [again.id])
    await agent('commands/' + again.id + '/ack', { status: 'done', result: 'test receipt' })
    await receipts.getByText('Completed', { exact: true }).waitFor()
    await receipts.getByRole('button', { name: /Recent operations/ }).click()
    await receipts.getByText('Cancelled before delivery').waitFor()
    assert.equal(await receipts.getByRole('button', { name: 'Retry manually' }).count(), 0)
    assert.equal(await receipts.locator('.command').count(), 3)

    await draft.fill('{"log":{"level":"error"}}')
    const current = await api(endpoint)
    await api(endpoint, { base_version: current.base_version, patch_version: current.patch_version, patch: { log: { level: 'warn' } }, agent_settings: {} }, 'PUT')
    await panel.getByRole('button', { name: 'Save to server', exact: true }).click()
    await panel.getByText('Latest server changes', { exact: true }).waitFor()
    assert.deepEqual(JSON.parse(await draft.inputValue()), { log: { level: 'error' } })
    assert.deepEqual((await api(endpoint)).patch, { log: { level: 'warn' } })
    await panel.getByRole('button', { name: 'Use server version', exact: true }).click()
    assert.deepEqual(JSON.parse(await draft.inputValue()), { log: { level: 'warn' } })
    await panel.getByRole('button', { name: 'Use default (clear draft patch)', exact: true }).click()
    await panel.getByRole('button', { name: 'Save to server', exact: true }).click()
    await page.waitForFunction(() => !document.querySelector('.sync-panel button').disabled)
    assert.deepEqual((await api(endpoint)).patch, {})
    assert((await api(endpoint)).patch_version > current.patch_version)
    await page.goto(origin + '/profiles?classic=1')
    const defaultCard = page.locator('.profile-card').filter({ has: page.locator('.profile-id').filter({ hasText: 'default' }) })
    await defaultCard.getByRole('button', { name: 'Edit', exact: true }).click()
    const modal = page.locator('.modal')
    await modal.locator('input').first().fill('Shared default browser fixture')
    await modal.getByRole('button', { name: 'Save', exact: true }).click()
    await modal.waitFor({ state: 'hidden' })
    assert.equal((await api('/config/default')).profile.name, 'Shared default browser fixture')
    await defaultCard.getByRole('button', { name: 'Edit', exact: true }).click()
    await modal.locator('input').first().fill('Unsaved local default draft')
    const base = await api('/config/default')
    await api('/config/default', { base_version: base.base_version,
      profile: { ...base.profile, name: 'Concurrent server default', template: JSON.parse(base.profile.template) } }, 'PUT')
    await modal.getByRole('button', { name: 'Save', exact: true }).click()
    await modal.locator('.json-err').waitFor()
    assert.equal(await modal.locator('input').first().inputValue(), 'Unsaved local default draft')
    assert.equal((await api('/config/default')).profile.name, 'Concurrent server default')
    await page.goto(origin + '/profiles?classic=1')
    page.on('dialog', dialog => dialog.accept())
    async function restorePrevious(history) {
      await history.getByRole('button', { name: 'Version history' }).click()
      const revisions = history.getByRole('combobox')
      await revisions.locator('option').nth(1).waitFor({ state: 'attached' })
      await revisions.selectOption({ index: 1 })
      await history.getByRole('button', { name: 'Restore this version' }).click()
      await history.getByText(/Restored on the server/).waitFor()
    }
    await restorePrevious(defaultCard.locator('.revisions'))
    assert.equal((await api('/config/default')).profile.name, 'Shared default browser fixture')

    // Verify a real two-device rollout: a pilot must report success before
    // the next batch. Preserve the other device's existing settings.
    const other = await api('/hosts', { name: 'Second rollout fixture', profile_id: 'default', capabilities: { runs_singbox: false } })
    const otherEndpoint = '/hosts/' + other.id + '/config-state'
    const original = await api(otherEndpoint)
    await api(otherEndpoint, { base_version: original.base_version, patch_version: original.patch_version,
      patch: { log: { timestamp: true } }, agent_settings: { fixture: { keep: 5 } } }, 'PUT')
    await page.goto(origin + '/devices?classic=1')
    const rollout = page.locator('.rollout')
    await rollout.locator('summary').first().click()
    await rollout.getByRole('combobox').first().selectOption(host.id)
    await rollout.getByRole('checkbox', { name: 'Second rollout fixture', exact: true }).check()
    await rollout.locator('textarea').fill('{"log":{"level":"error"}}')
    await rollout.getByText('Preview changes', { exact: true }).click()
    const key = randomBytes(18).toString('hex')
    await rollout.getByLabel(/Optional task passphrase/).fill(key)
    await rollout.getByRole('button', { name: 'Save encrypted progress' }).click()
    await rollout.getByText(/Saving encrypted progress/).waitFor()
    await rollout.getByRole('button', { name: /Apply to pilot/ }).click()
    const proceed = rollout.getByRole('button', { name: /Apply next batch/ })
    await proceed.waitFor()
    assert(await proceed.isDisabled())
    assert.deepEqual((await api(otherEndpoint)).patch, { log: { timestamp: true } })
    await rollout.getByRole('button', {name:'End session'}).waitFor()
    await rollout.locator('p[role=status]').waitFor({state:'hidden'})
    const checkpoint = await api('/auth/preferences/web-rollout-v1')
    assert.equal(checkpoint.revision, 3)
    assert(!JSON.stringify(checkpoint).includes(host.id))
    assert(!JSON.stringify(checkpoint).includes(key))
    await page.reload()
    await rollout.locator('summary').first().click()
    await rollout.getByLabel('Task passphrase').fill(key + '-wrong')
    await rollout.getByText('Resume task',{ exact:true }).click()
    await rollout.getByText(/Could not resume/).waitFor()
    await rollout.getByLabel('Task passphrase').fill(key)
    await rollout.getByText('Resume task',{ exact:true }).click()
    await proceed.waitFor()
    assert(await proceed.isDisabled())
    const trial = await agent('config-state')
    assert.equal(trial.patch.log.level, 'error')
    await agent('status', { singbox_running: true, config_etag: trial.etag })
    await rollout.getByText('Refresh status', { exact: true }).click()
    await proceed.click()
    await rollout.locator('p[role=status]').waitFor({state:'hidden'})
    const applied = await api(otherEndpoint)
    assert.deepEqual(applied.patch, { log: { level: 'error', timestamp: true } })
    assert.deepEqual(applied.agent_settings, { fixture: { keep: 5 } })
    await rollout.getByRole('button',{name:/Revert last batch/}).click()
    await rollout.getByText(/Rollback started/).waitFor()
    await rollout.getByText('End session', { exact: true }).click()
    assert.equal((await api(endpoint)).etag, trial.etag)
    assert.deepEqual((await api(otherEndpoint)).agent_settings, { fixture: { keep: 5 } })
    const restored = await api(otherEndpoint)
    assert.deepEqual(restored.patch, { log: { timestamp: true } })
    // A repeated payload must get a fresh receipt. Previous success cannot
    // release the next batch when the sequence is A -> B -> A.
    const repeated = await api(otherEndpoint, { base_version: restored.base_version, patch_version: restored.patch_version,
      patch: applied.patch, agent_settings: applied.agent_settings }, 'PUT')
    assert.deepEqual(repeated.config, applied.config)
    assert.notEqual(repeated.etag, applied.etag)
    await rollout.getByLabel('Task passphrase').fill(key)
    await rollout.getByText('Resume task',{ exact:true }).click()
    await rollout.getByText(/Could not resume/).waitFor()
    assert.equal((await api(otherEndpoint)).etag, repeated.etag)
    await rollout.getByText('Delete saved progress', {exact:true}).click()
    await rollout.getByText('Resume task',{ exact:true }).waitFor({state:'hidden'})
    // Delete a saved plan from another session. The first device must stay
    // untouched when this tab next tries to publish the stale checkpoint.
    await rollout.getByRole('combobox').first().selectOption(host.id)
    await rollout.locator('textarea').fill('{"log":{"level":"info"}}')
    await rollout.getByText('Preview changes', {exact:true}).click()
    await rollout.getByLabel(/Optional task passphrase/).fill(key)
    await rollout.getByRole('button',{name:'Save encrypted progress'}).click()
    await rollout.getByText(/Saving encrypted progress/).waitFor()
    const saved = await api('/auth/preferences/web-rollout-v1')
    const removed = await fetch(origin + '/api/auth/preferences/web-rollout-v1', {method:'DELETE',
      headers:{Authorization:'Bearer '+token, 'If-Match':'"'+saved.revision+'"'}})
    assert.equal(removed.status, 200)
    await rollout.getByRole('button',{name:/Apply to pilot/}).click()
    await rollout.getByText(/Progress save failed/).waitFor()
    assert.equal((await api(endpoint)).etag, trial.etag)
    await page.goto(origin + '/devices/' + other.id + '?classic=1')
    await restorePrevious(page.locator('.sync-panel .revisions'))
    assert.deepEqual((await api(otherEndpoint)).patch, restored.patch)
    assert.deepEqual(errors, [])
    console.log('PASS enrollment, patch conflicts, device receipts, command cancellation, dispatch, retry and acknowledgement, encrypted rollout resume, rollback, stale task rejection and history restores')
  } finally {
    if (browser) await browser.close()
    if (child.exitCode === null) { const exited = once(child, 'exit'); child.kill('SIGTERM'); await exited }
    await fs.rm(scratch, { recursive: true, force: true })
  }
}
main().catch(error => { console.error(error); process.exitCode = 1 })

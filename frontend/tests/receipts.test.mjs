import assert from 'node:assert/strict'
import test from 'node:test'
import { progress } from '../src/lib/receipts.ts'

const active = { target_etag: 'A', applied_etag: 'A', online: true, running: true, applied_at: 30, last_error: '' }

test('delivery, status and application are independent signals', () => {
  assert.equal(progress(), 'unknown')
  assert.equal(progress({ ...active, target_etag: '' }), 'unknown')
  assert.equal(progress(active, 'B'), 'waiting')
  assert.equal(progress({ ...active, target_etag: 'B' }, 'B'), 'received')
  assert.equal(progress({ ...active, applied_at: 0 }), 'received')
  assert.equal(progress(active, 'A'), 'applied')
  assert.equal(progress({ ...active, online: false }), 'offline')
  assert.equal(progress({ ...active, running: false }), 'stopped')
})

test('old failures do not get attributed to the new draft', () => {
  const failed = { ...active, last_error: 'Unable to apply settings' }
  assert.equal(progress(failed), 'failed')
  assert.equal(progress(failed, 'B'), 'waiting')
})

test('last report and last success must not predate delivery', () => {
  const row = { ...active, target_since: 31, status_at: 32 }
  assert.equal(progress(row), 'received')
  assert.equal(progress({ ...row, status_at: 29, last_error: 'old error' }), 'received')
  assert.equal(progress({ ...row, applied_at: 32 }), 'applied')
})

import assert from 'node:assert/strict'
import test from 'node:test'
import { progress, commandAction, commandStage, awaitingReceipt } from '../src/lib/receipts.ts'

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

test('command controls require write permission and explicit lifecycle information', () => {
  const row = { command: 'restart', status: 'pending', deadline_at: '2030-01-01 00:00:00', retry_id: null }
  assert.equal(commandAction(row, true), 'cancel')
  assert.equal(commandAction({ ...row, deadline_at: undefined }, true), undefined)
  assert.equal(commandAction({ ...row, dispatched_at: '2029-12-31 23:59:00' }, true), undefined)
  assert.equal(commandAction({ ...row, command: 'unknown' }, true), undefined)
  assert.equal(commandAction(row, false), undefined)
  const failure = { ...row, status: 'failed' }
  assert.equal(commandAction(failure, true), 'retry')
  assert.equal(commandAction({ ...failure, retry_id: 'child' }, true), undefined)
  assert.equal(commandAction(failure, false), undefined)
  assert.equal(commandAction({ ...failure, retry_id: undefined }, true), undefined)
  for (const status of ['done', 'cancelled', 'expired', 'dispatched', 'unconfirmed'])
    assert.equal(commandAction({ ...row, status }, true), undefined)
})

test('a dispatch still needs a receipt, and a timeout does not mean failure', () => {
  assert.equal(awaitingReceipt({ status: 'dispatched' }), true)
  assert.equal(awaitingReceipt({ status: 'pending' }), true)
  assert.equal(awaitingReceipt({ status: 'unconfirmed' }), false)
  assert.match(commandStage({ status: 'unconfirmed', dispatched_at: '2029-12-31' })[0], /超时/)
  assert.match(commandStage({ status: 'unconfirmed' })[0], /升级前/)
})

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { alertChanges } from '../src/lib/alertChanges.ts'

test('notification baseline, reads, duplicates and dropped rows are quiet', () => {
  const active = { id: 1 }, read = { ...active, acknowledged_at: 5 }
  const quiet = { added: [], resolved: [] }
  assert.deepEqual(alertChanges(undefined, [active]), quiet)
  assert.deepEqual(alertChanges([active], [active]), quiet)
  assert.deepEqual(alertChanges([active], [read]), quiet)
  assert.deepEqual(alertChanges([active], []), quiet)
  assert.deepEqual(alertChanges([read], [{...read, resolved_at: 10}, { id: 2 }]), { added: [2], resolved: [1] })
})

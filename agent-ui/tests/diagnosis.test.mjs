import { test } from 'node:test'
import assert from 'node:assert/strict'
import { diagnosis } from '../src/lib/diagnosis.ts'

test('route, HTTP access and service availability have separate results', () => {
  assert.match(diagnosis(), /未确认/)
  assert.match(diagnosis({ error: 'proxy' }), /本机代理/)
  assert.match(diagnosis({ error: 'certificate' }), /证书/)
  assert.match(diagnosis({ status: 204 }), /已回应/)
  assert.match(diagnosis({ status: 302 }), /没有访问跳转地址/)
  assert.match(diagnosis({ status: 403 }), /不能据此判断/)
  assert.match(diagnosis({ status: 405 }), /不支持/)
  assert.match(diagnosis({ status: 429 }), /频率/)
  assert.match(diagnosis({ status: 503 }), /上游/)
})

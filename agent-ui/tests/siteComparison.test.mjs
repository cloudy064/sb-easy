import { test } from 'node:test'
import assert from 'node:assert/strict'
import { probeGroups, quality, rank, targetUrl } from '../src/lib/siteComparison.ts'

test('only leaf proxies in live selector and automatic groups are eligible', () => {
  const proxies = {
    auto: { type:'URLTest', all:['node','direct','nested','node','missing','reject','toString'] },
    nested: { type:'Selector', all:['node'], now:'node' },
    node: { type:'VLESS' }, direct:{ type:'Direct' }, reject:{ type:'Reject' },
    fake: { type:'Fallback', all:['node'] },
  }
  assert.deepEqual(probeGroups({ proxies }).map(g=>[g.manual,g.nodes]), [[false,['node']],[true,['node']]])
  assert.deepEqual(probeGroups({ proxies, error:'offline' }), [])
})

test('a fast denial or redirect cannot win, and only ten samples count', () => {
  const ok = { status:204, elapsed_ms:200 }
  const denied = { status:403, elapsed_ms:5 }
  assert.equal(quality([]).score, null)
  assert.equal(quality([100,1100].map(elapsed_ms=>({status:204,elapsed_ms}))).score,78)
  assert.deepEqual(quality([denied,...Array(10).fill(ok)]), {score:98,count:10,successes:10})
  assert.equal(quality([ok,denied]).score,49)
  assert.equal(quality([ok, {status:200,elapsed_ms:1200}]).score,76)
  const result=rank(new Map([['denied',[ok,denied]],['redirect',[{status:302,elapsed_ms:1}]],['good',[ok]],['down',[{error:'timeout',elapsed_ms:6000}]]]))
  assert.deepEqual(result.filter(row=>row.ok).map(row=>row.name),['good'])
  assert.equal(result[0].name,'good')
  assert.equal(quality([denied]).score,0)
})

test('clean the website before either request', () => {
  assert.equal(targetUrl('example.org/path?private#ignored').href,'https://example.org/path')
  assert.throws(()=>targetUrl('https://user:password@site.example/'))
  assert.throws(()=>targetUrl('file:///etc/hosts'))
})

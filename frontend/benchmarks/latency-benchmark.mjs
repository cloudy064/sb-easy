// Measure the Pinia store's handling of returned latency results in isolation.
// Pass frontend source directories (each with node_modules), not dist directories.
import assert from 'node:assert/strict'
import { createServer } from 'vite'
import { createPinia } from 'pinia'

const size = 2000
const roots = process.argv.length > 2 ? process.argv.slice(2) : ['.']
for (const root of roots) {
  const server = await createServer({
    root, configFile: false, server: {middlewareMode: true, watch: null},
    optimizeDeps: {noDiscovery: true},
  })
  try {
    const {default: client} = await server.ssrLoadModule('/src/api/client.ts')
    const {useProxyNodesStore} = await server.ssrLoadModule('/src/stores/proxyNodes.ts')
    const store = useProxyNodesStore(createPinia())
    client.get = async () => ({data: Array.from({length: size}, (_, i) => ({id:'n'+i, latency:null}))})
    client.post = async url => ({data: {latency:Number(url.split('/')[3].slice(1))%991, tested_at:'fixture'}})
    const samples = []
    for (let run = 0; run < 7; run++) {
      await store.fetchNodes()
      const start = performance.now()
      for (let i = 0; i < size; i++) await store.testLatency('n'+i)
      const elapsed = performance.now() - start
      assert.equal(store.nodes.length, size)
      store.nodes.forEach((n,i) => assert.equal(n.latency, i%991))
      if (run >= 2) samples.push(+elapsed.toFixed(2))
    }
    samples.sort((a,b) => a-b)
    console.log(JSON.stringify({root, size, samples, medianMs:samples[2]}))
  } finally {
    await server.close()
  }
}

import { defineStore } from 'pinia'
import { computed, ref } from 'vue'
import client from '../api/client.ts'
import type { ProxyNode } from '../types'

const dnsFailures = ['empty_result', 'refused', 'timeout', 'missing_resolver', 'invalid_resolver'] as const
type DnsFailure = typeof dnsFailures[number]

export const useProxyNodesStore = defineStore('proxyNodes', () => {
  const nodes = ref<ProxyNode[]>([])
  const loading = ref(false)
  // Latency writes do not alter IDs, so the index survives a full batch.
  const byId = computed(() => new Map(nodes.value.map(node => [node.id, node])))
  // Diagnostics describe one probe, never a persistent property of a node.
  const dnsErrors = ref(new Map<string, DnsFailure>())

  async function fetchNodes() {
    loading.value = true
    try {
      const { data } = await client.get('/proxy/nodes')
      nodes.value = data
      dnsErrors.value.clear()
    } finally {
      loading.value = false
    }
  }

  async function createNode(req: any) {
    const { data } = await client.post('/proxy/nodes', req)
    nodes.value.push(data)
    return data
  }

  async function updateNode(id: string, req: any) {
    const { data } = await client.put(`/proxy/nodes/${id}`, req)
    const idx = nodes.value.findIndex(n => n.id === id)
    if (idx >= 0) nodes.value[idx] = data
    dnsErrors.value.delete(id)
    return data
  }

  async function deleteNode(id: string) {
    await client.delete(`/proxy/nodes/${id}`)
    nodes.value = nodes.value.filter(n => n.id !== id)
    dnsErrors.value.delete(id)
  }

  async function testLatency(id: string) {
    const { data } = await client.post<{ latency: number | null; tested_at: string; dns_error?: string }>(
      `/proxy/nodes/${id}/test-latency`,
    )
    const node = byId.value.get(id)
    if (node) {
      node.latency = data.latency
      node.last_latency_test = data.tested_at
      const failure = data.latency === null && dnsFailures.find(code => code === data.dns_error)
      if (failure) dnsErrors.value.set(id, failure)
      else dnsErrors.value.delete(id)
    }
    return data.latency
  }

  // Import proxy nodes from an existing config profile or pasted sing-box JSON.
  // Additive (dedupes by fingerprint); does not change any running config.
  async function importNodes(body: { profile_id?: string; config?: string }) {
    const { data } = await client.post('/proxy/nodes/import', body)
    await fetchNodes()
    return data as { found: number; added: number; updated: number; skipped: string[]; errors: string[] }
  }

  return { nodes, loading, dnsErrors, fetchNodes, createNode, updateNode, deleteNode, testLatency, importNodes }
})

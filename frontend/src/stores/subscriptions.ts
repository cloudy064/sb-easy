import { isAxiosError } from 'axios'
import { defineStore } from 'pinia'
import { ref } from 'vue'
import client from '../api/client.ts'
import type { Subscription, FetchResult } from '../types'

// Allow one 30s download ahead of ours, our own 30s download and time to import.
const FETCH_TIMEOUT_MS = 75_000

export function isSubscriptionFetchTimeout(error: unknown): boolean {
  if (!isAxiosError(error)) return false
  // A gateway can time out while the server is still importing.
  if (error.response) return error.response.status === 504
  return error.code === 'ECONNABORTED' || error.code === 'ETIMEDOUT'
}

export const useSubscriptionsStore = defineStore('subscriptions', () => {
  const subs = ref<Subscription[]>([])
  const loading = ref(false)
  // A poll sent before a newer refresh or a successful edit must not undo it.
  let revision = 0
  let foregroundRequest = 0

  async function fetchAll(quiet = false, signal?: AbortSignal) {
    const request = ++revision
    if (!quiet) {
      foregroundRequest = request
      loading.value = true
    }
    try {
      const { data } = await client.get('/subscriptions', { signal })
      if (request === revision && !signal?.aborted) subs.value = data
    } finally {
      if (request === foregroundRequest) loading.value = false
    }
  }

  async function create(req: { name: string; url: string; refresh_interval?: number }) {
    const { data } = await client.post('/subscriptions', req)
    revision++
    if (!subs.value.some(sub => sub.id === data.id)) subs.value.push(data)
    return data
  }

  async function remove(id: string) {
    await client.delete(`/subscriptions/${id}`)
    revision++
    subs.value = subs.value.filter(s => s.id !== id)
  }

  async function update(id: string, req: Partial<Pick<Subscription, 'name' | 'url' | 'enabled' | 'refresh_interval'>>) {
    const { data } = await client.put<Subscription>(`/subscriptions/${id}`, req)
    revision++
    const index = subs.value.findIndex(s => s.id === id)
    if (index >= 0) subs.value[index] = { ...subs.value[index], ...data }
    return data
  }

  async function fetchOne(id: string): Promise<FetchResult> {
    try {
      const { data } = await client.post<FetchResult>(`/subscriptions/${id}/fetch`, undefined, {
        timeout: FETCH_TIMEOUT_MS,
      })
      return data
    } finally {
      // Both success and failure update the attempt metadata. Keep the import result intact.
      void fetchAll(true).catch(() => {})
    }
  }

  return { subs, loading, fetchAll, create, update, remove, fetchOne }
})

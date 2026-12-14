import type { Host } from '../types'
import { serverTimestampAgeMs } from '../api/time'

export function hostOnline(host: Host): boolean {
  if (host.capabilities?.is_self) return true
  if (!host.last_seen) return false
  const age = serverTimestampAgeMs(host.last_seen)
  return age !== null && age < (host.capabilities?.platform === 'lite' ? 150_000 : 60_000)
}

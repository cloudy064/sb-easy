export function formatBytes(b: number): string {
  const n = Number(b)
  if (!Number.isFinite(n) || n <= 0) return '0 B'
  if (n < 1024) return Math.round(n) + ' B'
  if (n < 1048576) return (n / 1024).toFixed(1) + ' KB'
  if (n < 1073741824) return (n / 1048576).toFixed(1) + ' MB'
  return (n / 1073741824).toFixed(2) + ' GB'
}

export function formatRate(bytesPerSec: number): string {
  return formatBytes(bytesPerSec) + '/s'
}

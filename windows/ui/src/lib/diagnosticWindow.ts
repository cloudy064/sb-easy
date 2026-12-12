// Use elapsed wall time so a sleeping PC cannot extend the user's consent.
// A delayed timer sends one fresh report, never a backlog of missed reports.
export function diagnosticWindow(started: number) {
  const end = started + 15 * 60_000
  let previous = started
  let next = started
  return (now: number) => {
    if (now < previous || now >= end) return null
    previous = now
    const due = now >= next
    if (due) next = now + 60_000
    return { due, seconds: Math.ceil((end - now) / 1000) }
  }
}

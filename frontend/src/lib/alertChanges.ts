interface AlertEvent { id: number; resolved_at: number | null; acknowledged_at: number | null }
export function alertChanges(previous: AlertEvent[] | undefined, current: AlertEvent[]) {
  // An alert which falls out of the server's latest 500 is not proof of recovery.
  const known = new Map(previous?.map(row => [row.id, row]))
  const added: number[] = [], resolved: number[] = []
  if (previous) {
    for (const row of current) {
      const old = known.get(row.id)
      if (old && !old.resolved_at && row.resolved_at) resolved.push(row.id)
      if (!old && !row.resolved_at && !row.acknowledged_at) added.push(row.id)
    }
  }
  return { added, resolved }
}

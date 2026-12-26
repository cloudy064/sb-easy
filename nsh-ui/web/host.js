// The signal also covers the interval before mountList returns a handle.
// A tab or group can disappear while the frame is still downloading WASM.
export async function mountList(container, snapshot, onSelect, signal) {
  const root = document.documentElement
  const dark = () => root.dataset.theme ? root.dataset.theme === 'dark' : undefined
  const frame = document.createElement('iframe')
  frame.title = snapshot.title
  frame.src = new URL('frame.html', import.meta.url).href
  frame.style.cssText = 'display:block;width:100%;height:100%;border:0'
  let current = snapshot
  let timer, player, theme, rejectStartup
  let closed = false

  function clearStartup() {
    clearTimeout(timer)
    frame.onload = frame.onerror = null
    rejectStartup = undefined
  }
  function destroy() {
    if (closed) return
    closed = true
    signal?.removeEventListener('abort', destroy)
    rejectStartup?.(new DOMException('NSH startup cancelled', 'AbortError'))
    clearStartup()
    theme?.disconnect()
    try { player?.stop() } finally { frame.remove() }
  }

  try {
    await new Promise((resolve, reject) => {
      rejectStartup = reject
      if (signal?.aborted) return destroy()
      signal?.addEventListener('abort', destroy, { once: true })
      timer = setTimeout(() => reject(new Error('NSH startup timeout')), 20000)
      frame.onerror = () => reject(new Error('NSH unavailable'))
      frame.onload = async () => {
        frame.onload = null
        try {
          const instance = await frame.contentWindow.startDirectory(snapshot, id => {
            if (!closed && frame.isConnected && current.rows.some(row => row.id === id && !row.disabled)) onSelect(id)
          }, dark())
          // Some WebViews finish asynchronous setup after frame removal.
          if (closed) { instance.stop(); return }
          player = instance
          resolve()
        } catch (error) {
          reject(error)
        }
      }
      container.append(frame)
    })
    clearStartup()
    if (closed) throw new DOMException('NSH startup cancelled', 'AbortError')
    theme = new MutationObserver(() => player.setDark(dark()))
    if (root.dataset.theme) theme.observe(root, { attributes: true, attributeFilter: ['data-theme'] })
    return {
      update(next) {
        if (closed) return
        current = next
        frame.title = next.title
        player.hostEvent('snapshot', next)
      },
      destroy
    }
  } catch (error) {
    destroy()
    throw error
  }
}

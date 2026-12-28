export const supportsWorkspace = true

// A delayed event from a removed row or a disabled control is inert. Hosts
// still check their own permissions and pending operations before dispatch.
export function enabled(snapshot, id) {
  const live = entry => entry && entry.id === id && !entry.disabled
  if (typeof id !== 'string' || !id) return false
  if (snapshot.mode === 'workspace' && (
    live(snapshot.back) || live(snapshot.hero?.action) ||
    snapshot.tabs?.some(live) || snapshot.actions?.some(live) ||
    snapshot.sections?.some(section => section.items.some(live)))) return true
  return snapshot.rows.some(live)
}

// The signal also covers the interval before mountList returns a handle.
// A tab or group can disappear while the frame is still downloading WASM.
export async function mountList(container, snapshot, onSelect, signal, onFind) {
  const root = document.documentElement
  const dark = () => root.dataset.theme ? root.dataset.theme === 'dark' : undefined
  const frame = document.createElement('iframe')
  frame.title = snapshot.title
  frame.src = new URL('frame.html', import.meta.url).href
  frame.style.cssText = 'display:block;width:100%;height:100%;border:0'
  let current = snapshot
  let timer, player, theme, rejectStartup
  let closed = false

  // Keyboard events stay inside the frame. Only the management panel opts
  // into its page finder shortcut, and receives no input or event data.
  function finderShortcut(event) {
    if (closed || !frame.isConnected || event.isComposing || event.altKey || event.shiftKey ||
        !(event.ctrlKey || event.metaKey) || event.key.toLowerCase() !== 'k') return
    event.preventDefault()
    event.stopPropagation()
    if (!event.repeat) onFind()
  }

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
    if (onFind) frame.contentWindow?.removeEventListener('keydown', finderShortcut, true)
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
            if (!closed && frame.isConnected && enabled(current, id)) onSelect(id)
          }, dark())
          // Some WebViews finish asynchronous setup after frame removal.
          if (closed) { instance.stop(); return }
          player = instance
          if (onFind) frame.contentWindow.addEventListener('keydown', finderShortcut, true)
          resolve()
        } catch (error) {
          reject(error)
        }
      }
      container.append(frame)
    })
    clearStartup()
    if (closed) throw new DOMException('NSH startup cancelled', 'AbortError')
    theme = new MutationObserver(() => { if (!closed) player.setDark(dark()) })
    theme.observe(root, { attributes: true, attributeFilter: ['data-theme'] })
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

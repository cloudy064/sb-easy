// Read the runtime and the corresponding linked module from the same package.
document.body.style.margin = '0'
document.getElementById('app').style.cssText = 'position:absolute;inset:0'
const app = JSON.parse(document.getElementById('nsh-app').textContent)
async function loadRuntime() {
  if (!window.DecompressionStream) return fetch(app.wasm)
  const response = await fetch(app.wasm + '.bin')
  if (!response.ok || !response.body) return fetch(app.wasm)
  return new Response(response.body.pipeThrough(new DecompressionStream('gzip')), {
    headers: { 'Content-Type': 'application/wasm' }
  })
}

window.startDirectory = async (params, choose, dark) => {
  // NSH reads imported typefaces synchronously during module initialization.
  const fonts = new Map()
  const [{ createPlayer }] = await Promise.all([
    import(app.runtime),
    ...(app.fonts || []).map(async name => {
      const response = await fetch(app.assets[name])
      if (!response.ok) throw new Error('Missing bundled font')
      fonts.set(name, new Uint8Array(await response.arrayBuffer()))
    })
  ])
  let ready, timer
  const handshake = new Promise(resolve => { ready = resolve })
  const player = await createPlayer(document.getElementById('app'), {
    assets: app.assets,
    readAsset: uri => fonts.get(uri.replace(/^asset:\/+/, '')) ?? null,
    wasm: loadRuntime(), data: app.data, history: false, embedded: true, overlay: false, dark,
    host: {
      call() { throw new Error('Unsupported host call') },
      post(name, payload) {
        if (name === 'ready' && payload?.version === 1) ready()
        if (name === 'select' && typeof payload?.id === 'string') choose(payload.id)
      }
    }
  })
  try {
    await player.runModule(app.code, {
      appId: app.id, capabilities: app.capabilities, nativeExports: app.nativeExports,
      linked: app.linked, params
    })
    if (params.mode === 'workspace') {
      const deadline = new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('NSH workspace version mismatch')), 5000)
      })
      await Promise.race([handshake, deadline])
    }
    return player
  } catch (error) {
    player.stop()
    throw error
  } finally {
    clearTimeout(timer)
  }
}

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
  const { createPlayer } = await import(app.runtime)
  const player = await createPlayer(document.getElementById('app'), {
    wasm: loadRuntime(), data: app.data, history: false, embedded: true, overlay: false, dark,
    host: {
      call() { throw new Error('Unsupported host call') },
      post(name, payload) {
        if (name === 'select' && typeof payload?.id === 'string') choose(payload.id)
      }
    }
  })
  await player.runModule(app.code, {
    appId: app.id, capabilities: app.capabilities, nativeExports: app.nativeExports,
    linked: app.linked, params
  })
  return player
}

import { existsSync } from 'node:fs'
import { defineConfig } from 'vite'
import { svelte } from '@sveltejs/vite-plugin-svelte'

export default defineConfig({
  define: {
    'import.meta.env.SB_EASY_NSH': existsSync(new URL('./public/nsh/host.js', import.meta.url)),
  },
  plugins: [svelte()],
  server: {
    port: 51823,
    proxy: {
      '/api': 'http://127.0.0.1:51822',
      '/health': 'http://127.0.0.1:51822',
    },
  },
})

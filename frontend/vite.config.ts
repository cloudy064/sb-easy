import { existsSync } from 'node:fs'
import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

export default defineConfig({
  plugins: [vue()],
  define: {
    'import.meta.env.SB_EASY_NSH': existsSync(new URL('./public/nsh/host.js', import.meta.url)),
  },
  server: {
    proxy: {
      '/api': 'http://localhost:51821',
      '/ws': {
        target: 'ws://localhost:51821',
        ws: true,
      },
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
  },
})

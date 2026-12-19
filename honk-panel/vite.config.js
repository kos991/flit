import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

// Dev proxy so the browser never hits CORS while talking to honk / honkd.
// Override with HONK_ORIGIN or HONKD_ORIGIN when testing against another gateway.
const HONK_ORIGIN = process.env.HONK_ORIGIN || 'http://192.168.0.142:9527'
const HONKD_ORIGIN = process.env.HONKD_ORIGIN || HONK_ORIGIN

export default defineConfig({
  plugins: [vue()],
  base: './',
  server: {
    port: 5199,
    proxy: {
      '/api': {
        target: HONK_ORIGIN,
        changeOrigin: true,
      },
      '/sys': {
        target: HONKD_ORIGIN,
        changeOrigin: true,
      },
    },
  },
  build: {
    outDir: 'dist',
    // honk serves the built UI from disk; keep assets relative.
    assetsDir: 'assets',
    chunkSizeWarningLimit: 900,
    sourcemap: false,
    minify: 'esbuild',
  },
})

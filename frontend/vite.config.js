import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// Backend the dev server proxies /api requests to.
const apiTarget = process.env.API_PROXY_TARGET || 'http://localhost:5000'

export default defineConfig({
  plugins: [react()],
  server: {
    port: 3000,
    strictPort: false,
    proxy: {
      '/api': {
        target: apiTarget,
        changeOrigin: true
      }
    }
  }
})

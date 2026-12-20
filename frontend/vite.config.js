import react from '@vitejs/plugin-react'
import { defineConfig, loadEnv } from 'vite'

export default defineConfig(({ mode }) => {
  // Values from .env, .env.local and .env.<mode>, plus anything already exported
  // in the shell. The mock build lives in .env.mock.
  const env = loadEnv(mode, process.cwd(), '')
  const apiTarget = process.env.API_PROXY_TARGET || env.API_PROXY_TARGET || 'http://localhost:5000'

  return {
    // './' makes the built assets relative, which is what lets the mock build run
    // from a plain file host (or straight off disk). The default build stays '/'.
    base: env.VITE_BASE || '/',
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
  }
})

/// <reference types="vitest/config" />
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import { fileURLToPath, URL } from 'node:url'

const API_TARGET = process.env.VITE_API_PROXY_TARGET || 'http://127.0.0.1:8000'

// Every backend call goes through this one namespaced prefix instead of proxying bare
// paths like /reports or /plugins directly - those are also SPA page routes (see
// src/App.tsx), and a bare-path proxy would swallow the document request on a hard
// refresh of those pages, returning the backend's JSON instead of index.html.
const BACKEND_PROXY_PREFIX = '/backend-api'

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  server: {
    port: 5173,
    proxy: {
      [BACKEND_PROXY_PREFIX]: {
        target: API_TARGET,
        changeOrigin: true,
        rewrite: (path) => path.replace(new RegExp(`^${BACKEND_PROXY_PREFIX}`), ''),
      },
      '/ws': { target: API_TARGET, ws: true, changeOrigin: true },
    },
  },
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['./src/test/setup.ts'],
    css: true,
  },
})

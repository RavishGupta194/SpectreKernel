import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173
    // host: true — REMOVED: was exposing dashboard on LAN/WiFi. Only enable for intentional demos.
  },
  build: {
    rollupOptions: {
      output: {
        manualChunks: {
          vendor: ['react', 'react-dom'],
          three: ['three'],
          animations: ['gsap'],
          icons: ['lucide-react']
        }
      }
    },
    chunkSizeWarningLimit: 600
  }
})

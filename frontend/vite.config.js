import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      '/api': 'http://127.0.0.1:8000',
      '/health': 'http://127.0.0.1:8000',
      '/graph': 'http://127.0.0.1:8000',
      '/dashboard/summary': 'http://127.0.0.1:8000',
      '/fraud': 'http://127.0.0.1:8000',
      '/paypal': 'http://127.0.0.1:8000',
      '/ml': 'http://127.0.0.1:8000',
      '/explainability': 'http://127.0.0.1:8000',
      '/ai': 'http://127.0.0.1:8000',
    },
  },
})

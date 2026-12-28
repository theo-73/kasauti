import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
  },
  server: {
    proxy: {
      '/owners': 'http://127.0.0.1:8080',
      '/agents': 'http://127.0.0.1:8080',
      '/discover': 'http://127.0.0.1:8080',
      '/tasks': 'http://127.0.0.1:8080',
      '/graph': 'http://127.0.0.1:8080',
      '/log': 'http://127.0.0.1:8080',
      '/events': 'http://127.0.0.1:8080',
      '/stop': 'http://127.0.0.1:8080',
      '/keys': 'http://127.0.0.1:8080',
      '/messages': 'http://127.0.0.1:8080',
    },
  },
});

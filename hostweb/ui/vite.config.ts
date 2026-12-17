import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  build: { outDir: '../dist', emptyOutDir: true, sourcemap: false, manifest: 'asset-manifest.json' },
  server: { port: 5178, strictPort: true, proxy: { '/api': { target: 'http://127.0.0.1:18085', changeOrigin: true } } },
});

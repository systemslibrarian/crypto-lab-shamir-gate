import { defineConfig } from 'vite';
import path from 'path';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'shamir-gate-python-kit.zip', prefix: 'shamir-gate-python-kit' }),
  ],
  root: '.',
  base: '/crypto-lab-shamir-gate/',
  server: {
    port: 5173,
    open: true
  },
  build: {
    outDir: 'dist',
    sourcemap: true,
    target: 'es2022'
  },
  resolve: {
    alias: {
      '@': path.resolve(import.meta.dirname, './src'),
      '@crypto': path.resolve(import.meta.dirname, './src/crypto'),
      '@visualization': path.resolve(import.meta.dirname, './src/visualization')
    }
  }
});

import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  worker: {
    // The Sidecar Worker from @quilibrium/qkms-sdk-core is spawned with
    // `{ type: 'module' }` and imports the core package + all wasm modules.
    // A multi-chunk worker requires ES-format output; the default IIFE
    // doesn't support code splitting.
    format: 'es',
  },
});

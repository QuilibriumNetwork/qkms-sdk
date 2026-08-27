import './wasm_exec.js';
import { loadRuntime } from './runtime.js';

export function loadMpcWasm(opts) {
  return loadRuntime(async () => {
    const url = opts?.wasmUrl ?? new URL('./mpc.wasm', import.meta.url);
    const response = await fetch(url);
    if (!response.ok) {
      throw new Error(`mpc-wasm: failed to fetch ${url}: ${response.status}`);
    }
    return response.arrayBuffer();
  });
}

export const loadFrostWasm = loadMpcWasm;

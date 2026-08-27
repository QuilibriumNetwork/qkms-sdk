import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import './wasm_exec.js';
import { loadRuntime } from './runtime.js';

export function loadMpcWasm(opts) {
  return loadRuntime(async () => {
    const path = opts?.wasmPath ?? fileURLToPath(new URL('./mpc.wasm', import.meta.url));
    const bytes = await readFile(path);
    return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
  });
}

export const loadFrostWasm = loadMpcWasm;

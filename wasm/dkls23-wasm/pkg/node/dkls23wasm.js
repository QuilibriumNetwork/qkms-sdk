import { readFile } from 'node:fs/promises';
import initWasm from '../browser/dkls23wasm.js';

export * from '../browser/dkls23wasm.js';

export default async function init(input) {
  if (input !== undefined) return initWasm(input);
  const bytes = await readFile(new URL('../browser/dkls23wasm_bg.wasm', import.meta.url));
  return initWasm({ module_or_path: bytes });
}

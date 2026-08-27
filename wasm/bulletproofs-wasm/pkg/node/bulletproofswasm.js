import { readFile } from 'node:fs/promises';
import initWasm from '../browser/bulletproofswasm.js';

export * from '../browser/bulletproofswasm.js';

export default async function init(input) {
  if (input !== undefined) return initWasm(input);
  const bytes = await readFile(new URL('../browser/bulletproofswasm_bg.wasm', import.meta.url));
  return initWasm({ module_or_path: bytes });
}

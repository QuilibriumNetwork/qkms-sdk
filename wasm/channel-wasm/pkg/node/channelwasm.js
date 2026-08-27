import { readFile } from 'node:fs/promises';
import initWasm from '../browser/channelwasm.js';

export * from '../browser/channelwasm.js';

export default async function init(input) {
  if (input !== undefined) return initWasm(input);
  const bytes = await readFile(new URL('../browser/channelwasm_bg.wasm', import.meta.url));
  return initWasm({ module_or_path: bytes });
}

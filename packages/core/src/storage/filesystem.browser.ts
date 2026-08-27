import type { StorageAdapter } from './adapter.js';

const unavailableMessage =
  'FilesystemStorage is only available in Node.js; use IndexedDbStorage or MemoryStorage in browsers.';

/**
 * Browser placeholder that preserves the public API without importing Node's
 * filesystem modules into browser bundles.
 */
export class FilesystemStorage implements StorageAdapter {
  constructor(_dir: string) {}

  async get(_key: string): Promise<Uint8Array | null> {
    throw new Error(unavailableMessage);
  }

  async put(_key: string, _value: Uint8Array): Promise<void> {
    throw new Error(unavailableMessage);
  }

  async delete(_key: string): Promise<void> {
    throw new Error(unavailableMessage);
  }

  async list(_prefix: string): Promise<string[]> {
    throw new Error(unavailableMessage);
  }
}

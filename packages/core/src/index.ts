// Node/default entrypoint. Browser-aware bundlers resolve browser.ts instead,
// which substitutes a no-Node filesystem placeholder for this implementation.
export * from './browser.js';
export { FilesystemStorage } from './storage/filesystem.js';

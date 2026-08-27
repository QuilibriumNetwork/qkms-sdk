let cachedApi = null;
let inflight = null;

export async function loadRuntime(loadBytes) {
  if (cachedApi) return cachedApi;
  if (inflight) return inflight;

  inflight = (async () => {
    if (typeof globalThis.Go !== 'function') {
      throw new Error('mpc-wasm: wasm_exec.js did not install globalThis.Go');
    }

    const wasmBytes = await loadBytes();
    const go = new globalThis.Go();
    const result = await WebAssembly.instantiate(wasmBytes, go.importObject);

    // The Go main function blocks forever after registering the API, so its
    // promise must not be awaited.
    void go.run(result.instance);

    const deadline = Date.now() + 2000;
    while (Date.now() < deadline) {
      const api = globalThis.mpcWasm;
      if (api?.ready) {
        cachedApi = api;
        inflight = null;
        return api;
      }
      await new Promise((resolve) => setTimeout(resolve, 1));
    }

    inflight = null;
    throw new Error('mpc-wasm: globalThis.mpcWasm did not appear within 2s after go.run()');
  })();

  return inflight;
}

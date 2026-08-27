# WASM package artifacts

The directories under `wasm/*/pkg` are npm workspaces. Their browser entrypoints contain no Node built-in imports; their Node entrypoints load the same colocated browser artifacts lazily.

The Rust artifacts were generated with `wasm-pack --target web --release` from `QuilibriumNetwork/ceremonyclient` commit `62b60eeabf3dee7a992c33b0a248d2df9ba9fc73`. The channel wrapper at that commit needs `channel-wasm/ceremonyclient-compat.patch` before it compiles with the underlying channel crate.

From a ceremonyclient checkout at that commit:

```bash
git apply /path/to/qkms-sdk/wasm/channel-wasm/ceremonyclient-compat.patch
wasm-pack build crates/dkls23-wasm --target web --release --out-dir /path/to/qkms-sdk/wasm/dkls23-wasm/pkg/browser
wasm-pack build crates/channel-wasm --target web --release --out-dir /path/to/qkms-sdk/wasm/channel-wasm/pkg/browser
wasm-pack build crates/bls48581-wasm --target web --release --out-dir /path/to/qkms-sdk/wasm/bls48581-wasm/pkg/browser
wasm-pack build crates/bulletproofs-wasm --target web --release --out-dir /path/to/qkms-sdk/wasm/bulletproofs-wasm/pkg/browser
```

Keep the checked-in package manifests and Node wrappers when regenerating; wasm-pack creates nested `package.json` and `.gitignore` files that are not part of the published layout.

The Go artifact is self-contained and can be regenerated directly from this repository:

```bash
cd wasm/mpc-wasm
GOOS=js GOARCH=wasm go build -trimpath -ldflags='-s -w' -o pkg/mpc.wasm .
```

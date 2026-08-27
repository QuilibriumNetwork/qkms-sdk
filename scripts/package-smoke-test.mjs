import { mkdtemp, mkdir, readdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('..', import.meta.url)));
const temp = await mkdtemp(join(tmpdir(), 'qkms-package-smoke-'));
const packs = join(temp, 'packs');
const consumer = join(temp, 'consumer');
await mkdir(packs);
await mkdir(consumer);

const packageDirs = [
  'wasm/dkls23-wasm/pkg',
  'wasm/channel-wasm/pkg',
  'wasm/bls48581-wasm/pkg',
  'wasm/bulletproofs-wasm/pkg',
  'wasm/mpc-wasm/pkg',
  'packages/core',
  'packages/vanilla',
  'packages/react',
  'packages/node',
];

function run(command, args, options = {}) {
  const result = spawnSync(command, args, {
    cwd: options.cwd ?? root,
    encoding: 'utf8',
    stdio: options.capture ? 'pipe' : 'inherit',
  });
  if (result.status !== 0) {
    const detail = options.capture ? `\n${result.stdout}\n${result.stderr}` : '';
    throw new Error(`${command} ${args.join(' ')} failed with ${result.status}${detail}`);
  }
  return result.stdout?.trim() ?? '';
}

function tarText(tarball, path) {
  return run('tar', ['-xOzf', tarball, path], { capture: true });
}

function exportTargets(value, targets = []) {
  if (typeof value === 'string') {
    if (value.startsWith('./')) targets.push(value);
    return targets;
  }
  if (value && typeof value === 'object') {
    for (const child of Object.values(value)) exportTargets(child, targets);
  }
  return targets;
}

run('pnpm', ['build']);

for (const dir of packageDirs) {
  run('pnpm', ['pack', '--pack-destination', packs], { cwd: join(root, dir), capture: true });
}

const tarballs = (await readdir(packs))
  .filter((file) => file.endsWith('.tgz'))
  .map((file) => join(packs, file));

if (tarballs.length !== packageDirs.length) {
  throw new Error(`expected ${packageDirs.length} tarballs, found ${tarballs.length}`);
}

const dependencies = {};
for (const tarball of tarballs) {
  const manifest = JSON.parse(tarText(tarball, 'package/package.json'));
  dependencies[manifest.name] = `file:${tarball}`;

  for (const [name, spec] of Object.entries(manifest.dependencies ?? {})) {
    if (/^(file|link|workspace):/.test(spec) || spec.includes('ceremonyclient')) {
      throw new Error(`${manifest.name} has non-publishable dependency ${name}: ${spec}`);
    }
  }

  const entries = new Set(
    run('tar', ['-tzf', tarball], { capture: true })
      .split('\n')
      .filter(Boolean),
  );
  const exported = exportTargets(manifest.exports);
  for (const entry of exported) {
    if (!entries.has(`package/${entry.slice(2)}`)) {
      throw new Error(`${manifest.name} export is missing from tarball: ${entry}`);
    }
  }

  const browserEntry = manifest.exports?.['.']?.browser;
  if (browserEntry) {
    const source = tarText(tarball, `package/${browserEntry.slice(2)}`);
    if (/node:|from\s+['"](?:fs|path|url)['"]|require\(['"](?:fs|path|url)['"]\)/.test(source)) {
      throw new Error(`${manifest.name} browser entrypoint contains a Node builtin import`);
    }
  }
}

await writeFile(
  join(consumer, 'package.json'),
  JSON.stringify({ name: 'qkms-package-consumer', private: true, type: 'module', dependencies }, null, 2),
);
await writeFile(
  join(consumer, 'index.html'),
  '<div id="app"></div><script type="module" src="/src.js"></script>\n',
);
await writeFile(
  join(consumer, 'src.js'),
  "import { Qkms } from '@quilibrium/qkms-sdk';\ndocument.querySelector('#app').textContent = Qkms.name;\n",
);

run('npm', ['install', '--ignore-scripts', '--no-audit', '--no-fund'], { cwd: consumer });
run('node', ['--input-type=module', '--eval', [
  "await import('@quilibrium/qkms-sdk')",
  "const channel = await import('@quilibrium/channel-wasm')",
  'await channel.default()',
  "if (!channel.js_generate_x448()) throw new Error('channel wasm did not execute')",
  "const { loadMpcWasm } = await import('@quilibrium/mpc-wasm')",
  'const api = await loadMpcWasm()',
  "if (!api.ready) throw new Error('mpc wasm did not execute')",
  'process.exit(0)',
].join(';')], { cwd: consumer });

const vite = join(root, 'examples', 'qkms-vanilla-starter', 'node_modules', '.bin', 'vite');
run(vite, ['build'], { cwd: consumer });
const assets = await readdir(join(consumer, 'dist', 'assets'));
if (!assets.some((file) => file.endsWith('.wasm'))) {
  throw new Error('browser consumer build did not emit any WASM assets');
}

console.log(`package smoke test passed (${tarballs.map((tarball) => basename(tarball)).join(', ')})`);

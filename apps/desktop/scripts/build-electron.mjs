import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import esbuild from 'esbuild';

const desktopDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const rootDir = path.resolve(desktopDir, '../..');
const stageDir = path.join(desktopDir, 'stage');
const stageResDir = path.join(desktopDir, 'stage-resources');
const webDistDir = path.join(rootDir, 'apps/web/dist');
const resourcesDir = path.join(desktopDir, 'resources');

if (!fs.existsSync(path.join(webDistDir, 'index.html'))) {
  throw new Error('apps/web/dist/index.html is missing. Run "npm run build" first.');
}

const rootPkg = JSON.parse(fs.readFileSync(path.join(rootDir, 'package.json'), 'utf8'));

// Clean stage directories
fs.rmSync(stageDir, { recursive: true, force: true });
fs.rmSync(stageResDir, { recursive: true, force: true });
fs.mkdirSync(path.join(stageDir, 'dist-electron'), { recursive: true });
fs.mkdirSync(path.join(stageDir, 'splash'), { recursive: true });
fs.mkdirSync(path.join(stageResDir, 'web'), { recursive: true });
fs.mkdirSync(path.join(stageResDir, 'assets'), { recursive: true });

// Bundle Electron main process + @cyberforge/server + @cyberforge/sim-core into single CJS bundle
await esbuild.build({
  entryPoints: [path.join(desktopDir, 'src/main.ts')],
  bundle: true,
  platform: 'node',
  format: 'cjs',
  target: 'node22',
  outfile: path.join(stageDir, 'dist-electron/main.cjs'),
  external: ['electron', 'node:sqlite'],
  sourcemap: false,
  minify: false,
  define: {
    'process.env.NODE_ENV': '"production"',
  },
  logLevel: 'info',
});

// Bundle sandboxed preload script
await esbuild.build({
  entryPoints: [path.join(desktopDir, 'src/preload.ts')],
  bundle: true,
  platform: 'node',
  format: 'cjs',
  target: 'node22',
  outfile: path.join(stageDir, 'dist-electron/preload.cjs'),
  external: ['electron'],
  sourcemap: false,
  minify: false,
  logLevel: 'info',
});

// Copy splash screen files
fs.cpSync(path.join(desktopDir, 'splash'), path.join(stageDir, 'splash'), { recursive: true });

// Copy compiled frontend & brand icons into stage-resources (shipped via extraResources)
fs.cpSync(webDistDir, path.join(stageResDir, 'web'), { recursive: true });
for (const iconName of ['icon.ico', 'icon.png']) {
  const src = path.join(resourcesDir, iconName);
  if (fs.existsSync(src)) {
    fs.copyFileSync(src, path.join(stageResDir, 'assets', iconName));
  }
}

// Write minimal zero-dependency runtime package.json for electron-builder (no devDependencies!)
const stagePkg = {
  name: 'CyberForge',
  productName: 'CyberForge',
  version: rootPkg.version,
  description: rootPkg.description,
  author: 'Aswany-dev',
  license: 'MIT',
  main: 'dist-electron/main.cjs',
  dependencies: {},
};
fs.writeFileSync(path.join(stageDir, 'package.json'), JSON.stringify(stagePkg, null, 2) + '\n', 'utf8');

console.log(`Built CyberForge desktop stage (v${rootPkg.version}) successfully.`);

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const desktopDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const releaseDir = path.join(desktopDir, 'release');

function findLinuxBinary() {
  const candidates = [
    path.join(releaseDir, 'linux-unpacked', 'CyberForge'),
    path.join(releaseDir, 'linux-unpacked', 'cyberforge'),
  ];
  const found = candidates.find((p) => fs.existsSync(p));
  if (!found) {
    throw new Error(`Packaged Linux binary not found. Run "npm run pack:linux-dir" first. Checked: ${candidates.join(', ')}`);
  }
  return found;
}

const bin = findLinuxBinary();
const tmpDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cyberforge-smoke-'));
console.log(`Running packaged Electron smoke tests against ${bin}`);
console.log(`Temporary data dir: ${tmpDataDir}`);

function runPass(label, extraEnv) {
  console.log(`\n--- ${label} ---`);
  const res = spawnSync('xvfb-run', ['-a', bin, '--no-sandbox'], {
    env: {
      ...process.env,
      CYBERFORGE_SMOKE_TEST: '1',
      CYBERFORGE_DATA_DIR: tmpDataDir,
      ...extraEnv,
    },
    stdio: 'inherit',
    timeout: 60000,
  });
  if (res.error) throw res.error;
  if (res.status !== 0) {
    const errReport = path.join(tmpDataDir, 'smoke-error.json');
    if (fs.existsSync(errReport)) {
      console.error('Smoke error report:', fs.readFileSync(errReport, 'utf8'));
    }
    throw new Error(`${label} exited with code ${res.status}`);
  }
}

try {
  runPass('Pass 1: Startup, node:sqlite, UI mount, Isolation Guard, nmap, NexBank SQLi & Patch', {});
  runPass('Pass 2: Restart persistence verification', {
    CYBERFORGE_SMOKE_TEST_VERIFY_PERSISTENCE: '1',
  });

  const pass1 = JSON.parse(fs.readFileSync(path.join(tmpDataDir, 'smoke-pass1.json'), 'utf8'));
  const pass2 = JSON.parse(fs.readFileSync(path.join(tmpDataDir, 'smoke-pass2.json'), 'utf8'));
  console.log('\nPackaged Electron smoke tests PASSED:');
  console.log('Pass 1:', JSON.stringify(pass1, null, 2));
  console.log('Pass 2:', JSON.stringify(pass2, null, 2));
} finally {
  fs.rmSync(tmpDataDir, { recursive: true, force: true });
}

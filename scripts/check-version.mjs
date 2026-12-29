import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const packageJsonPaths = [
  'package.json',
  'packages/sim-core/package.json',
  'apps/server/package.json',
  'apps/web/package.json',
  'apps/desktop/package.json',
];

const rootPkg = JSON.parse(fs.readFileSync(path.join(rootDir, 'package.json'), 'utf8'));
const expected = rootPkg.version;
const errors = [];

if (typeof expected !== 'string' || !/^\d+\.\d+\.\d+$/.test(expected)) {
  errors.push(`Root package.json version "${expected}" is not valid SemVer (MAJOR.MINOR.PATCH).`);
}

for (const rel of packageJsonPaths) {
  const full = path.join(rootDir, rel);
  if (!fs.existsSync(full)) {
    errors.push(`Missing manifest: ${rel}`);
    continue;
  }
  const pkg = JSON.parse(fs.readFileSync(full, 'utf8'));
  if (pkg.version !== expected) {
    errors.push(`${rel} version (${pkg.version}) does not match root (${expected}).`);
  }
  for (const field of ['dependencies', 'devDependencies']) {
    const deps = pkg[field] ?? {};
    for (const [dep, ver] of Object.entries(deps)) {
      if (dep.startsWith('@cyberforge/') && ver !== expected) {
        errors.push(`${rel} ${field}.${dep} (${ver}) does not match root (${expected}).`);
      }
    }
  }
}

const versionTsPath = path.join(rootDir, 'packages/sim-core/src/version.ts');
const versionTs = fs.readFileSync(versionTsPath, 'utf8');
const match = versionTs.match(/CYBERFORGE_VERSION\s*=\s*['"]([^'"]+)['"]/);
if (!match) {
  errors.push('Could not parse CYBERFORGE_VERSION from packages/sim-core/src/version.ts');
} else if (match[1] !== expected) {
  errors.push(`packages/sim-core/src/version.ts (${match[1]}) does not match root (${expected}).`);
}

if (errors.length > 0) {
  console.error('CyberForge version check failed:');
  for (const e of errors) console.error(`  - ${e}`);
  process.exit(1);
}

console.log(`CyberForge version check passed: v${expected} across all workspaces and version.ts`);

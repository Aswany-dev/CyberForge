import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const rootPkg = JSON.parse(fs.readFileSync(path.join(rootDir, 'package.json'), 'utf8'));
const expected = rootPkg.version;
const errors = [];

if (typeof expected !== 'string' || !/^\d+\.\d+\.\d+$/.test(expected)) {
  errors.push(`Root package.json version "${expected}" is not valid SemVer (MAJOR.MINOR.PATCH).`);
}

// apps/web/package.json
const webPkg = JSON.parse(fs.readFileSync(path.join(rootDir, 'apps/web/package.json'), 'utf8'));
if (webPkg.version !== expected) {
  errors.push(`apps/web/package.json version (${webPkg.version}) does not match root (${expected}).`);
}

// Root Cargo.toml [workspace.package] version
const cargoToml = fs.readFileSync(path.join(rootDir, 'Cargo.toml'), 'utf8');
const cargoSection = cargoToml.match(/\[workspace\.package\][\s\S]*?(?=\n\[|\z|$)/);
const cargoMatch = cargoSection?.[0]?.match(/^version\s*=\s*"([^"]+)"/m);
if (!cargoMatch) {
  errors.push('Could not parse [workspace.package] version from Cargo.toml');
} else if (cargoMatch[1] !== expected) {
  errors.push(`Cargo.toml [workspace.package] version (${cargoMatch[1]}) does not match root (${expected}).`);
}

// src-tauri/tauri.conf.json
const tauriConf = JSON.parse(fs.readFileSync(path.join(rootDir, 'src-tauri/tauri.conf.json'), 'utf8'));
if (tauriConf.version !== expected) {
  errors.push(`src-tauri/tauri.conf.json version (${tauriConf.version}) does not match root (${expected}).`);
}

// crates/cyberforge-core/src/lib.rs CYBERFORGE_VERSION
const libRs = fs.readFileSync(path.join(rootDir, 'crates/cyberforge-core/src/lib.rs'), 'utf8');
const libMatch = libRs.match(/pub const CYBERFORGE_VERSION:\s*&str\s*=\s*"([^"]+)"/);
if (!libMatch) {
  errors.push('Could not parse CYBERFORGE_VERSION from crates/cyberforge-core/src/lib.rs');
} else if (libMatch[1] !== expected) {
  errors.push(`crates/cyberforge-core/src/lib.rs CYBERFORGE_VERSION (${libMatch[1]}) does not match root (${expected}).`);
}

if (errors.length > 0) {
  console.error('CyberForge version check failed:');
  for (const e of errors) console.error(`  - ${e}`);
  process.exit(1);
}

console.log(`CyberForge version check passed: v${expected} across npm, Cargo, Tauri, and cyberforge-core`);

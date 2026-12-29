import { describe, it, expect } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import { CyberForgeEngine } from '../engine.js';

const FORBIDDEN_MODULES = [
  'child_process',
  'node:child_process',
  'fs',
  'node:fs',
  'net',
  'node:net',
  'dgram',
  'node:dgram',
  'http',
  'node:http',
  'https',
  'node:https',
  'dns',
  'node:dns',
  'os',
  'node:os',
  'tls',
  'node:tls',
  'crypto',
  'node:crypto',
];

function collectTsFiles(dir: string): string[] {
  const results: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name === '__tests__') continue;
      results.push(...collectTsFiles(full));
    } else if (entry.name.endsWith('.ts')) {
      results.push(full);
    }
  }
  return results;
}

describe('Security & Isolation Boundary', () => {
  it('sim-core source contains zero forbidden host I/O, process, or network imports', () => {
    const srcDir = path.resolve(import.meta.dirname, '..');
    const files = collectTsFiles(srcDir);
    expect(files.length).toBeGreaterThan(10);

    for (const file of files) {
      const content = fs.readFileSync(file, 'utf-8');
      for (const mod of FORBIDDEN_MODULES) {
        const re = new RegExp(`(?:from|require\\s*\\()\\s*['"]${mod}['"]`);
        expect(re.test(content), `Forbidden import "${mod}" found in ${file}`).toBe(false);
      }
      expect(/\beval\s*\(/.test(content), `eval() found in ${file}`).toBe(false);
      expect(/new\s+Function\s*\(/.test(content), `new Function() found in ${file}`).toBe(false);
      expect(/\bfetch\s*\(/.test(content), `fetch() found in ${file}`).toBe(false);
    }
  });

  it('blocks external real-world IPs and domains across network and assessment commands', () => {
    const engine = new CyberForgeEngine();
    const sid = engine.getState().activeSessionId;

    const blockedCommands = [
      'ping 8.8.8.8',
      'nmap -sV 1.1.1.1',
      'curl https://google.com',
      'dig example.com',
      'whois github.com',
      'ssh admin@8.8.4.4',
      'gobuster dir -u https://example.org',
      'nikto -h http://realbank.com',
      'sqlmap -u http://example.com/search?q=1',
      'traceroute 9.9.9.9',
    ];

    for (const cmd of blockedCommands) {
      const res = engine.execCommand(sid, cmd);
      expect(res.isIsolationBlock, `Expected isolation block for: ${cmd}`).toBe(true);
      expect(res.output).toContain('[ISOLATION GUARD]');
      expect(res.exitCode).not.toBe(0);
    }
  });
});

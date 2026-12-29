import { describe, it, expect, afterEach } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { prepareDatabasePath, resolveDesktopPaths } from '../paths.js';
import {
  ALLOWED_IPC_CHANNELS,
  buildDesktopCsp,
  isAllowedIpcChannel,
  isAllowedNavigationUrl,
  isAllowedRequestUrl,
} from '../security.js';
import { sanitizeWindowState } from '../windowState.js';
import { DesktopBackend } from '../backend.js';

describe('CyberForge Desktop Shell Core', () => {
  const tempDirs: string[] = [];

  const makeTempDir = () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cf-desktop-test-'));
    tempDirs.push(dir);
    return dir;
  };

  afterEach(() => {
    for (const d of tempDirs.splice(0)) {
      fs.rmSync(d, { recursive: true, force: true });
    }
  });

  it('resolves installed, portable, and override data directories accurately', () => {
    const appData = makeTempDir();
    const installed = resolveDesktopPaths({ appDataDir: appData });
    expect(installed.isPortable).toBe(false);
    expect(installed.dataDir).toBe(path.join(appData, 'CyberForge'));
    expect(installed.dbPath).toBe(path.join(appData, 'CyberForge', 'data', 'cyberforge.db'));
    expect(installed.logFile).toBe(path.join(appData, 'CyberForge', 'logs', 'cyberforge.log'));

    const portableRoot = makeTempDir();
    const portable = resolveDesktopPaths({ appDataDir: appData, portableDir: portableRoot });
    expect(portable.isPortable).toBe(true);
    expect(portable.dataDir).toBe(path.join(portableRoot, 'CyberForge-Data'));

    const override = makeTempDir();
    const overridden = resolveDesktopPaths({ appDataDir: appData, portableDir: portableRoot, overrideDataDir: override });
    expect(overridden.dataDir).toBe(override);
  });

  it('backs up corrupt SQLite database safely instead of deleting it', () => {
    const dir = makeTempDir();
    const dbPath = path.join(dir, 'data', 'cyberforge.db');
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    fs.writeFileSync(dbPath, 'not a valid sqlite database', 'utf8');

    const warnings: string[] = [];
    const res = prepareDatabasePath(dbPath, (lvl, msg) => {
      if (lvl === 'WARN') warnings.push(msg);
    });

    expect(res.backedUpCorruptFile).toBeDefined();
    expect(fs.existsSync(res.backedUpCorruptFile!)).toBe(true);
    expect(fs.existsSync(dbPath)).toBe(false);
    expect(warnings.length).toBeGreaterThanOrEqual(1);

    // Valid DB should remain untouched
    const valid = new DatabaseSync(dbPath);
    valid.exec('CREATE TABLE t (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1);');
    valid.close();
    const res2 = prepareDatabasePath(dbPath);
    expect(res2.backedUpCorruptFile).toBeUndefined();
    expect(fs.existsSync(dbPath)).toBe(true);
  });

  it('enforces strict CSP, loopback navigation, request blocking, and minimal IPC allowlist', () => {
    const csp = buildDesktopCsp();
    expect(csp).toContain("default-src 'self'");
    expect(csp).toContain("script-src 'self'");
    expect(csp).toContain("connect-src 'self'");
    expect(csp).toContain("object-src 'none'");
    expect(csp).not.toContain('googleapis');

    expect(isAllowedNavigationUrl('http://127.0.0.1:45123/', 45123)).toBe(true);
    expect(isAllowedNavigationUrl('http://127.0.0.1:45124/', 45123)).toBe(false);
    expect(isAllowedNavigationUrl('https://example.com/', 45123)).toBe(false);
    expect(isAllowedNavigationUrl('http://8.8.8.8/', 45123)).toBe(false);
    expect(isAllowedNavigationUrl('file:///etc/passwd', 45123)).toBe(false);

    expect(isAllowedRequestUrl('http://127.0.0.1:45123/api/state', 45123)).toBe(true);
    expect(isAllowedRequestUrl('data:image/png;base64,abc', 45123)).toBe(true);
    expect(isAllowedRequestUrl('https://fonts.googleapis.com/css', 45123)).toBe(false);
    expect(isAllowedRequestUrl('http://example.org', 45123)).toBe(false);

    expect(ALLOWED_IPC_CHANNELS).toContain('desktop:get-info');
    expect(isAllowedIpcChannel('desktop:get-info')).toBe(true);
    expect(isAllowedIpcChannel('shell:exec')).toBe(false);
    expect(isAllowedIpcChannel('fs:readFile')).toBe(false);
  });

  it('sanitizes window state bounds onto visible display work area', () => {
    const displays = [{ x: 0, y: 0, width: 1366, height: 768 }];
    const def = sanitizeWindowState(null, displays);
    expect(def.width).toBe(1366);
    expect(def.height).toBe(768);

    const offscreen = sanitizeWindowState({ width: 400, height: 300, x: 9999, y: -5000, isMaximized: false }, displays);
    expect(offscreen.width).toBe(1024);
    expect(offscreen.height).toBe(680);
    expect(offscreen.x).toBeUndefined();
    expect(offscreen.y).toBeUndefined();
  });

  it('starts embedded backend on 127.0.0.1, enforces isolation, persists SQLite, and shuts down cleanly', async () => {
    const dir = makeTempDir();
    const dbPath = path.join(dir, 'data', 'cyberforge.db');
    const staticDir = path.join(dir, 'web');
    fs.mkdirSync(staticDir, { recursive: true });
    fs.writeFileSync(path.join(staticDir, 'index.html'), '<!doctype html><html><body>ok</body></html>', 'utf8');

    const backend = new DesktopBackend();
    const { port, url } = await backend.start({ dbPath, staticDir });
    expect(url).toBe(`http://127.0.0.1:${port}`);

    const health = await fetch(`${url}/api/health`).then((r) => r.json());
    expect(health.status).toBe('ok');
    expect(health.isolation).toBe('strict-offline-sandbox');

    const blocked = await fetch(`${url}/api/terminal/exec`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ command: 'curl https://example.com' }),
    }).then((r) => r.json());
    expect(blocked.result.isIsolationBlock).toBe(true);

    const nmap = await fetch(`${url}/api/terminal/exec`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ command: 'nmap -sn 10.42.0.0/24' }),
    }).then((r) => r.json());
    expect(nmap.state.discoveredHostsByEnv.corporate.length).toBeGreaterThan(4);

    await backend.stop();
    expect(backend.port).toBeNull();

    // Re-open on same DB to verify persistence
    const backend2 = new DesktopBackend();
    const second = await backend2.start({ dbPath, staticDir });
    const state = await fetch(`${second.url}/api/state`).then((r) => r.json());
    expect(state.state.discoveredHostsByEnv.corporate.length).toBeGreaterThan(4);
    await backend2.stop();
  });
});

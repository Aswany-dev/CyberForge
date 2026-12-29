import { describe, it, expect, afterEach } from 'vitest';
import type { Server } from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createApp } from '../index.js';

describe('CyberForge Express API & SQLite Persistence', () => {
  let server: Server | null = null;
  let closeManager: (() => void) | null = null;
  const tmpFiles: string[] = [];

  afterEach(async () => {
    if (server) {
      await new Promise<void>((resolve) => server!.close(() => resolve()));
      server = null;
    }
    if (closeManager) {
      closeManager();
      closeManager = null;
    }
    for (const f of tmpFiles.splice(0)) {
      if (fs.existsSync(f)) fs.unlinkSync(f);
    }
  });

  it('serves health, state, terminal execution, NexBank SQLi + remediation, and persists across restart', async () => {
    const dbPath = path.join(os.tmpdir(), `cf-test-${Date.now()}.db`);
    tmpFiles.push(dbPath);

    const app1 = createApp(dbPath);
    closeManager = () => app1.manager.close();
    await new Promise<void>((resolve) => {
      server = app1.app.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = server!.address() as { port: number };
    const base = `http://127.0.0.1:${addr.port}`;

    // Health check
    const health = await fetch(`${base}/api/health`).then((r) => r.json());
    expect(health.status).toBe('ok');
    expect(health.isolation).toBe('strict-offline-sandbox');

    // Exec nmap scan
    const execRes = await fetch(`${base}/api/terminal/exec`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ command: 'nmap -sn 10.42.0.0/24' }),
    }).then((r) => r.json());
    expect(execRes.result.exitCode).toBe(0);
    expect(execRes.state.discoveredHostsByEnv.corporate.length).toBeGreaterThan(4);

    // Trigger NexBank SQLi and verify alert
    const sqliRes = await fetch(`${base}/api/webapp/nexbank/action`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'search_transactions', payload: { query: "' OR '1'='1" } }),
    }).then((r) => r.json());
    expect(sqliRes.result.sqliTriggered).toBe(true);

    // Patch SQLi and confirm neutralized
    await fetch(`${base}/api/vulnerabilities/nb-v-sqli/remediate`, { method: 'POST' });
    const afterPatch = await fetch(`${base}/api/webapp/nexbank/action`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'search_transactions', payload: { query: "' OR '1'='1" } }),
    }).then((r) => r.json());
    expect(afterPatch.result.blockedByPatch).toBe(true);

    // Close server & reopen from same SQLite DB to prove persistence!
    await new Promise<void>((resolve) => server!.close(() => resolve()));
    app1.manager.close();

    const app2 = createApp(dbPath);
    closeManager = () => app2.manager.close();
    await new Promise<void>((resolve) => {
      server = app2.app.listen(0, '127.0.0.1', () => resolve());
    });
    const addr2 = server!.address() as { port: number };
    const persisted = await fetch(`http://127.0.0.1:${addr2.port}/api/state`).then((r) => r.json());
    expect(persisted.state.discoveredHostsByEnv.corporate.length).toBeGreaterThan(4);
    expect(persisted.state.environments.nexbank.sqliPatched).toBe(true);
    expect(persisted.state.progression.commandsExecuted).toBeGreaterThanOrEqual(1);
  });
});

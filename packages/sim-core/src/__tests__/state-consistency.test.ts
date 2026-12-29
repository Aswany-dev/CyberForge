import { describe, it, expect } from 'vitest';
import { CyberForgeEngine } from '../engine.js';

describe('Cross-Subsystem State Consistency', () => {
  it('syncs nmap host discovery into Network Explorer, SOC alerts, and Attack Chain', () => {
    const engine = new CyberForgeEngine();
    const sid = engine.getState().activeSessionId;
    const initialDiscovered = engine.getState().discoveredHostsByEnv.corporate.length;
    const initialAlerts = engine.getState().socAlerts.length;

    const res = engine.execCommand(sid, 'nmap -sn 10.42.0.0/24');
    expect(res.exitCode).toBe(0);
    expect(engine.getState().discoveredHostsByEnv.corporate.length).toBeGreaterThan(initialDiscovered);
    expect(engine.getState().socAlerts.length).toBeGreaterThan(initialAlerts);
    expect(engine.getState().attackChain.some((a) => a.stage === 'network')).toBe(true);
  });

  it('reflects firewall deny rules immediately in subsequent nmap scans', () => {
    const engine = new CyberForgeEngine();
    const sid = engine.getState().activeSessionId;

    expect(engine.execCommand(sid, 'nmap -sV 10.42.0.25').output).toMatch(/5432\/tcp\s+open/);
    engine.addFirewallRule('corporate', {
      enabled: true,
      action: 'deny',
      direction: 'inbound',
      src: '10.42.0.5',
      dst: '10.42.0.25',
      port: '5432',
      protocol: 'tcp',
      comment: 'Block DB direct probe',
    });
    expect(engine.execCommand(sid, 'nmap -sV 10.42.0.25').output).toMatch(/5432\/tcp\s+filtered/);
  });

  it('leaks synthetic rows on NexBank SQLi when open and blocks cleanly after remediation', () => {
    const engine = new CyberForgeEngine();
    const sid = engine.getState().activeSessionId;

    const before = engine.nexbankAction('search_transactions', { query: "' OR '1'='1" }) as { sqliTriggered: boolean; rows: unknown[] };
    expect(before.sqliTriggered).toBe(true);
    expect(before.rows.length).toBeGreaterThan(3);
    expect(engine.getState().socAlerts.some((a) => a.ruleId === 'rule-sqli')).toBe(true);

    // Patch SQLi
    const patch = engine.applyRemediation('nb-v-sqli');
    expect(patch.ok).toBe(true);

    const after = engine.nexbankAction('search_transactions', { query: "' OR '1'='1" }) as { blockedByPatch: boolean; rows: unknown[] };
    expect(after.blockedByPatch).toBe(true);
    expect(after.rows.length).toBe(0);

    // sqlmap also confirms patched state
    const sqlmapAfter = engine.execCommand(sid, 'sqlmap -u http://web.nexbank.sim/api/transactions?q=test --dbs');
    expect(sqlmapAfter.output).toContain('NOT VULNERABLE');
  });

  it('captures NexBank and VulnShop HTTP clicks in burpsuite and tcpdump buffers', () => {
    const engine = new CyberForgeEngine();
    const sid = engine.getState().activeSessionId;

    engine.nexbankAction('debug_endpoint', {});
    expect(engine.execCommand(sid, 'burpsuite --list').output).toContain('/api/dev/debug');
    expect(engine.execCommand(sid, 'tcpdump -n').output).toContain('api.nexbank.sim');
  });

  it('audits synthetic weak hashes while showing bcrypt resistance', () => {
    const engine = new CyberForgeEngine();
    const sid = engine.getState().activeSessionId;
    const johnRes = engine.execCommand(sid, 'john ~/labs/corp_hashes.txt --wordlist=~/wordlists/common.txt');
    expect(johnRes.output).toContain('[WEAK/MATCH]');
    expect(johnRes.output).toContain('[RESISTANT]');
    expect(johnRes.output).toContain('a.patel');
  });
});

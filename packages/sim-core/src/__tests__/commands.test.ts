import { describe, it, expect } from 'vitest';
import { CyberForgeEngine } from '../engine.js';
import { COMMAND_CATALOG } from '../commands/catalog.js';
import { sha256Hex, md5Hex } from '../utils/hash.js';

describe('Command Interpreter & VFS', () => {
  it('supports basic Linux utilities, pipes, redirects, chmod, chown, find, grep, and man', () => {
    const engine = new CyberForgeEngine();
    const sid = engine.getState().activeSessionId;

    expect(engine.execCommand(sid, 'pwd').output).toBe('/home/kali');
    expect(engine.execCommand(sid, 'whoami').output).toBe('kali');
    expect(engine.execCommand(sid, 'mkdir ~/testdir').exitCode).toBe(0);
    expect(engine.execCommand(sid, 'echo "alpha beta" > ~/testdir/note.txt').exitCode).toBe(0);
    expect(engine.execCommand(sid, 'cat ~/testdir/note.txt').output).toContain('alpha beta');
    expect(engine.execCommand(sid, 'cat /var/log/auth.log | grep Failed | head -n 2').output.split('\n')).toHaveLength(2);
    expect(engine.execCommand(sid, 'find /home/kali -name "*.txt"').output).toContain('README.txt');
    expect(engine.execCommand(sid, 'chmod 0600 ~/testdir/note.txt').output).toContain('0600');
    expect(engine.execCommand(sid, 'chown root:adm ~/testdir/note.txt').output).toContain('root:adm');
    expect(engine.execCommand(sid, 'ps aux').output).toContain('.sync_agent');
    expect(engine.execCommand(sid, 'top').output).toContain('PID');
    expect(engine.execCommand(sid, 'ls -la ~/labs').output).toContain('.secret_hint.txt');
    expect(engine.execCommand(sid, 'man nmap').output).toContain('NMAP(1)');
    expect(engine.execCommand(sid, 'sudo id').output).toContain('uid=0(root)');
    expect(engine.execCommand(sid, 'rm /var/log/auth.log').exitCode).toBe(1);
    expect(engine.getState().socAlerts.some((a) => a.ruleId === 'rule-tamper')).toBe(true);
  });

  it('computes deterministic SHA-256 and MD5 checksums matching standard test vectors', () => {
    // Known NIST/RFC vectors for empty string and "abc"
    expect(sha256Hex('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    expect(md5Hex('abc')).toBe('900150983cd24fb0d6963f7d28e17f72');
  });

  it('provides autocomplete suggestions and live syntax hints', () => {
    const engine = new CyberForgeEngine();
    const sid = engine.getState().activeSessionId;

    expect(engine.autocomplete(sid, 'nm').suggestions).toContain('nmap');
    expect(engine.autocomplete(sid, 'nmap -').suggestions).toContain('-sV');
    expect(engine.autocomplete(sid, 'unknowncmd').validation.valid).toBe(false);
    expect(COMMAND_CATALOG.length).toBeGreaterThanOrEqual(35);
  });

  it('supports simulated msfconsole workflow without real exploits', () => {
    const engine = new CyberForgeEngine();
    const sid = engine.getState().activeSessionId;
    const res = engine.execCommand(
      sid,
      'msfconsole -x "use auxiliary/scanner/http/http_header_audit; set RHOSTS 10.88.0.10; check"'
    );
    expect(res.exitCode).toBe(0);
    expect(res.output).toContain('Safe Validation Complete');
    expect(res.output).toContain('10.88.0.10');
  });
});

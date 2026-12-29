import { CommandResult, SimulationState, TerminalSessionState } from '../types.js';
import { extractHostFromTarget, findHostAcrossEnvs, isSimulatedTarget, markHostDiscovered } from '../network/topology.js';
import { getFlagValue, hasFlag } from './parser.js';
import { simulateHttpRequest } from '../services/http.js';
import { emitSocEvent, pushAttackStage } from '../events/eventEngine.js';
import { discoverVulnerability } from '../vulnerabilities/vulnEngine.js';
import { normalizePath } from '../filesystem/vfs.js';

export function runWebPasswordPentestCommand(
  state: SimulationState,
  session: TerminalSessionState,
  cmd: string,
  args: string[]
): CommandResult | null {
  const env = state.environments[state.activeEnvId];

  switch (cmd) {
    case 'gobuster': {
      const url = getFlagValue(args, '-u') ?? args.find((a) => a.startsWith('http'));
      if (!url) return { output: 'Usage: gobuster dir -u <http://target.sim> [-w wordlist]', exitCode: 1 };
      const host = extractHostFromTarget(url);
      if (!isSimulatedTarget(host)) {
        return { output: `[ISOLATION GUARD] Refused external URL "${url}".`, exitCode: 1, isIsolationBlock: true };
      }
      const match = findHostAcrossEnvs(state, host);
      if (!match) return { output: `gobuster: target ${host} not found in virtual ranges.`, exitCode: 1 };
      markHostDiscovered(state, match.env.id, match.host.id);

      const findings: string[] = [
        '/login                (Status: 200) [Public]',
        '/robots.txt           (Status: 200) [Hints disallowed routes]',
      ];
      if (!match.env.devEndpointDisabled) {
        if (match.env.id === 'nexbank') {
          findings.push('/api/dev/debug        (Status: 200) [EXPOSED DEBUG ENDPOINT]');
          findings.push('/portal               (Status: 302) [Employee Portal]');
          findings.push('/api/v1/accounts/1001 (Status: 200) [Check Object Auth]');
          discoverVulnerability(state, 'nb-v-dev');
        } else {
          findings.push('/admin-backup         (Status: 200) [EXPOSED BACKUP DIRECTORY]');
          const v = state.vulnerabilities.find((x) => x.envId === match.env.id && x.id.endsWith('-backup'));
          if (v) discoverVulnerability(state, v.id);
        }
      } else {
        findings.push('/admin-backup         (Status: 403) [Hardened / Blocked]');
        findings.push('/api/dev/debug        (Status: 403) [Disabled]');
      }

      emitSocEvent(state, {
        envId: match.env.id,
        sourceIp: match.env.attackerIp,
        destIp: match.host.ip,
        destPort: 80,
        protocol: 'HTTP',
        hostId: match.host.id,
        category: 'web',
        eventType: 'DIR_ENUMERATION',
        severity: 'medium',
        summary: `Directory enumeration detected against ${match.host.fqdn}`,
        rawLog: `waf: dir_enum src=${match.env.attackerIp} target=${url} hits=${findings.length}`,
        suspicious: true,
      });

      return {
        output: [
          `Gobuster (CyberForge Simulated) — Target: ${url}`,
          '===============================================================',
          ...findings,
          '===============================================================',
          'Finished simulated directory scan (SOC alert emitted).',
        ].join('\n'),
        exitCode: 0,
      };
    }

    case 'nikto': {
      const target = getFlagValue(args, '-h') ?? args.find((a) => !a.startsWith('-'));
      if (!target) return { output: 'Usage: nikto -h <http://target.sim>', exitCode: 1 };
      if (!isSimulatedTarget(target)) {
        return { output: `[ISOLATION GUARD] Refused external host "${target}".`, exitCode: 1, isIsolationBlock: true };
      }
      const res = simulateHttpRequest(state, { method: 'GET', url: target, sourceIp: env.attackerIp });
      const targetEnv = state.environments[res.envId];
      const findings: string[] = [];
      if (!targetEnv.securityHeaders.csp) findings.push('+ Missing Content-Security-Policy header (defense-in-depth XSS risk).');
      if (!targetEnv.securityHeaders.hsts) findings.push('+ Missing Strict-Transport-Security (HSTS) header.');
      if (!targetEnv.securityHeaders.xFrameOptions) findings.push('+ Missing X-Frame-Options header (clickjacking risk).');
      if (!targetEnv.securityHeaders.xContentTypeOptions) findings.push('+ Missing X-Content-Type-Options: nosniff header.');
      if (!targetEnv.devEndpointDisabled) findings.push('+ Potentially exposed debug/backup route detected (/admin-backup or /api/dev/debug).');
      if (!targetEnv.sqliPatched) findings.push('+ Dynamic query parameter detected — recommend testing parameterization (sqlmap).');
      if (findings.length === 0) findings.push('+ No baseline header or exposure misconfigurations detected.');

      emitSocEvent(state, {
        envId: targetEnv.id,
        sourceIp: targetEnv.attackerIp,
        destIp: target,
        protocol: 'HTTP',
        hostId: res.hostId,
        category: 'web',
        eventType: 'VULN_SCAN',
        severity: 'medium',
        summary: `Automated web vulnerability scan (nikto) on ${target}`,
        rawLog: `nikto_sig src=${targetEnv.attackerIp} target=${target} findings=${findings.length}`,
        suspicious: true,
      });

      return {
        output: [
          `- Nikto v2.5.0 (CyberForge Simulated Scanner)`,
          `+ Target: ${target}`,
          `+ Server: ${res.headers['Server'] ?? 'unknown'}`,
          ...findings,
          `+ Scan complete (${findings.length} observation(s)).`,
        ].join('\n'),
        exitCode: 0,
      };
    }

    case 'sqlmap': {
      const url = getFlagValue(args, '-u');
      if (!url) return { output: 'Usage: sqlmap -u <http://target.sim/path?q=test> [--dbs]', exitCode: 1 };
      if (!isSimulatedTarget(url)) {
        return { output: `[ISOLATION GUARD] Refused external target "${url}".`, exitCode: 1, isIsolationBlock: true };
      }
      const match = findHostAcrossEnvs(state, extractHostFromTarget(url));
      if (!match) return { output: `sqlmap: could not resolve simulated target ${url}`, exitCode: 1 };
      const enumerateDbs = hasFlag(args, '--dbs');
      if (match.env.sqliPatched) {
        emitSocEvent(state, {
          envId: match.env.id,
          sourceIp: match.env.attackerIp,
          destIp: match.host.ip,
          destPort: 80,
          protocol: 'HTTP/SQL',
          hostId: match.host.id,
          category: 'database',
          eventType: 'SQL_INJECTION_ATTEMPT',
          severity: 'medium',
          summary: `sqlmap probe blocked on hardened target ${match.host.fqdn}`,
          rawLog: `sqlmap_blocked target=${url} control=prepared_statements`,
          suspicious: true,
        });
        return {
          output: [
            `[CyberForge sqlmap] Testing parameter on ${url}`,
            '[INFO] Parameterized query detected — payload escaped safely.',
            '[INFO] Result: NOT VULNERABLE (remediation verified).',
          ].join('\n'),
          exitCode: 0,
        };
      }

      const vId = match.env.id === 'nexbank' ? 'nb-v-sqli' : 'vs-v-sqli';
      discoverVulnerability(state, vId);
      emitSocEvent(state, {
        envId: match.env.id,
        sourceIp: match.env.attackerIp,
        destIp: match.host.ip,
        destPort: 80,
        protocol: 'HTTP/SQL',
        hostId: match.host.id,
        category: 'database',
        eventType: 'SQL_INJECTION_SUCCESS',
        severity: 'critical',
        summary: `sqlmap validated SQL injection on ${match.host.fqdn}`,
        rawLog: `sqli_probe target=${url} dbs_flag=${enumerateDbs}`,
        suspicious: true,
      });
      pushAttackStage(
        state,
        match.env.id,
        'vulnerability',
        'SQL Injection Validated (sqlmap)',
        `sqlmap -u ${url}`,
        match.host.fqdn,
        'Query parameter was concatenated into simulated SQL without prepared-statement binding.',
        'CRITICAL SQL_INJECTION_SUCCESS logged in SOC monitoring.',
        'Use parameterized queries everywhere and restrict database role privileges.',
        'critical'
      );

      const dbs =
        match.env.id === 'nexbank'
          ? ['nexbank_customers_sim', 'nexbank_transactions_sim', 'nexbank_audit_sim']
          : ['vulnshop_catalog_sim', 'vulnshop_users_sim'];

      return {
        output: [
          `[CyberForge sqlmap (Synthetic Sandbox)] Target: ${url}`,
          '[INFO] Heuristic test indicates parameter appears injectable (boolean-based / UNION).',
          '[WARNING] Real SQL exploitation is never executed — synthetic confirmation only.',
          ...(enumerateDbs ? ['available simulated databases:', ...dbs.map((d) => `[*] ${d}`)] : ['Tip: add --dbs to enumerate synthetic schema names.']),
        ].join('\n'),
        exitCode: 0,
      };
    }

    case 'burpsuite': {
      const inspectId = getFlagValue(args, '--inspect');
      if (inspectId) {
        const idx = Number(inspectId) - 1;
        const entry = state.capturedTraffic[idx];
        if (!entry) return { output: `burpsuite: no captured request at index ${inspectId}`, exitCode: 1 };
        return {
          output: [
            `=== Request #${inspectId} (${entry.method} ${entry.url}) ===`,
            ...Object.entries(entry.requestHeaders).map(([k, v]) => `${k}: ${v}`),
            entry.requestBody ? `\nBody: ${entry.requestBody}` : '',
            `\n=== Response (${entry.status}) ===`,
            ...Object.entries(entry.responseHeaders).map(([k, v]) => `${k}: ${v}`),
            entry.flags.length ? `\nFlags: ${entry.flags.join(', ')}` : '',
            `\nPreview:\n${entry.responsePreview}`,
          ].join('\n'),
          exitCode: 0,
        };
      }
      const list = state.capturedTraffic.slice(0, 12);
      if (list.length === 0) {
        return {
          output: 'Burp Proxy (Simulated) history is empty. Run curl or interact with NexBank/VulnShop first.',
          exitCode: 0,
        };
      }
      return {
        output: [
          'Burp Proxy (Simulated) — Intercepted HTTP History',
          '#   METHOD  STATUS  URL                                          FLAGS',
          ...list.map((e, i) =>
            `${String(i + 1).padEnd(3)} ${e.method.padEnd(7)} ${String(e.status).padEnd(7)} ${e.url.slice(0, 44).padEnd(44)} ${e.flags.join(', ')}`
          ),
          '',
          'Inspect details: burpsuite --inspect 1',
        ].join('\n'),
        exitCode: 0,
      };
    }

    case 'john':
    case 'hashcat': {
      const fileArg =
        args.find((a) => !a.startsWith('-') && (a.includes('hash') || a.endsWith('.txt'))) ??
        '/home/kali/labs/corp_hashes.txt';
      const p = normalizePath(fileArg, session.cwd);
      const node = state.vfs[p];
      if (!node || node.type !== 'file') {
        return { output: `${cmd}: cannot open hash file '${fileArg}' (try ~/labs/corp_hashes.txt or ~/labs/nexbank_hashes.txt)`, exitCode: 1 };
      }

      const relevantHashes = fileArg.includes('nexbank')
        ? state.hashes.filter((h) => h.envId === 'nexbank')
        : state.hashes.filter((h) => h.envId === 'corporate');

      const lines = [
        `${cmd === 'john' ? 'John the Ripper (Simulated Audit)' : 'Hashcat (Simulated Dictionary Check)'} — ${p}`,
        'Loaded synthetic password hashes for educational strength evaluation.',
        '',
      ];
      let crackedCount = 0;
      for (const h of relevantHashes) {
        if (h.algorithm === 'bcrypt-sim' || (h.salted && h.algorithm === 'SHA256')) {
          lines.push(`[RESISTANT] ${h.account.padEnd(15)} (${h.algorithm}, salted=${h.salted}) — Not cracked by mini wordlist.`);
        } else {
          h.cracked = true;
          crackedCount += 1;
          lines.push(`[WEAK/MATCH] ${h.account.padEnd(14)} (${h.algorithm}) -> "${h.plaintext}"`);
        }
      }
      lines.push('');
      lines.push(`Summary: ${crackedCount}/${relevantHashes.length} synthetic hashes recovered using common dictionary.`);
      lines.push('Defense: Migrate immediately to salted Argon2id or bcrypt + enforce MFA and >=12-char passphrases.');

      if (crackedCount > 0) {
        const authVuln = state.vulnerabilities.find((v) => v.remediationActionId === 'harden_passwords' && (fileArg.includes('nexbank') ? v.envId === 'nexbank' : v.envId === 'corporate'));
        if (authVuln) discoverVulnerability(state, authVuln.id);
      }

      return { output: lines.join('\n'), exitCode: 0 };
    }

    case 'airodump-ng':
    case 'iwlist': {
      const aps = state.environments.homenet.wirelessAps;
      emitSocEvent(state, {
        envId: 'homenet',
        sourceIp: '192.168.100.5',
        destIp: '192.168.100.2',
        protocol: '802.11',
        hostId: 'hn-ap',
        category: 'wireless',
        eventType: 'WIRELESS_AUDIT',
        severity: 'low',
        summary: `Simulated wireless survey performed (${cmd})`,
        rawLog: `wifi_audit tool=${cmd} aps_seen=${aps.length}`,
        suspicious: true,
      });
      if (aps.some((a) => a.encryption === 'WEP' || a.wpsEnabled)) discoverVulnerability(state, 'hn-v-wep');
      if (aps.some((a) => a.encryption === 'OPEN')) discoverVulnerability(state, 'hn-v-open-wifi');

      const lines = [
        `[${cmd}] CyberForge Simulated Wireless Survey (Zero real radio access)`,
        'BSSID              CH  PWR   ENC        WPS   CLIENTS  ESSID',
        ...aps.map(
          (ap) =>
            `${ap.bssid}  ${String(ap.channel).padEnd(3)} ${String(ap.signalDbm).padEnd(5)} ${ap.encryption.padEnd(10)} ${(ap.wpsEnabled ? 'YES!' : 'no').padEnd(5)} ${String(ap.clients).padEnd(8)} ${ap.ssid}`
        ),
        '',
        'Assessment Notes:',
        ...aps.map((ap) => `  • ${ap.ssid}: ${ap.securityNotes}`),
      ];
      return { output: lines.join('\n'), exitCode: 0 };
    }

    case 'msfconsole': {
      const execBatch = getFlagValue(args, '-x');
      const modules = [
        'auxiliary/scanner/http/http_header_audit',
        'auxiliary/scanner/ftp/anonymous_check',
        'auxiliary/scanner/postgres/exposed_port_check',
        'auxiliary/scanner/mysql/acl_check',
        'auxiliary/scanner/http/debug_endpoint_check',
      ];
      const runSub = (sub: string): string => {
        const s = sub.trim();
        if (s === 'exit' || s === 'quit') {
          session.msf.active = false;
          return 'Exited simulated msfconsole.';
        }
        if (s.startsWith('search')) {
          return 'Matching Educational Check Modules:\n' + modules.map((m) => `  ${m}`).join('\n');
        }
        if (s.startsWith('use ')) {
          session.msf.module = s.slice(4).trim();
          session.msf.active = true;
          return `Selected simulated module: ${session.msf.module}`;
        }
        if (s === 'show options') {
          return `Module: ${session.msf.module ?? '(none)'}\n  RHOSTS => ${session.msf.rhosts || '(not set)'}\n  RPORT  => ${session.msf.rport || '(auto)'}`;
        }
        if (s.toLowerCase().startsWith('set rhosts ')) {
          const val = s.split(/\s+/)[2] ?? '';
          if (!isSimulatedTarget(val)) return `[ISOLATION GUARD] Refused external RHOSTS "${val}".`;
          session.msf.rhosts = val;
          return `RHOSTS => ${val}`;
        }
        if (s === 'check' || s === 'run' || s === 'exploit') {
          if (!session.msf.module) return 'Select a module first with: use auxiliary/scanner/...';
          const targetHost = session.msf.rhosts || env.hosts[1]?.ip || env.attackerIp;
          emitSocEvent(state, {
            envId: env.id,
            sourceIp: env.attackerIp,
            destIp: targetHost,
            protocol: 'SIM-MSF',
            hostId: env.hosts[1]?.id ?? env.hosts[0].id,
            category: 'network',
            eventType: 'VULN_SCAN',
            severity: 'high',
            summary: `Simulated msfconsole validation check (${session.msf.module})`,
            rawLog: `msf_sim module=${session.msf.module} rhosts=${targetHost}`,
            suspicious: true,
          });
          return `[+] CyberForge Safe Validation Complete\n    Module: ${session.msf.module}\n    Target: ${targetHost}\n    Note: No exploit payloads exist in CyberForge — validation telemetry logged to SOC.`;
        }
        return `Simulated msfconsole commands: search, use <module>, show options, set RHOSTS <ip>, check, run, exit`;
      };

      if (execBatch) {
        return { output: execBatch.split(';').map(runSub).join('\n'), exitCode: 0 };
      }
      if (args.length > 0) {
        return { output: runSub(args.join(' ')), exitCode: 0 };
      }
      session.msf.active = true;
      return {
        output: [
          '       =[ metasploit v6.4-sim (CyberForge Safe Educational Mode) ]',
          '+ -- --=[ 5 harmless validation modules — zero real exploits   ]=-- -- +',
          '',
          'Available modules:',
          ...modules.map((m) => `  • ${m}`),
          '',
          'Use: msfconsole -x "use auxiliary/scanner/http/http_header_audit; set RHOSTS 10.88.0.10; check"',
          'Or run interactive commands directly (type "exit" to return).',
        ].join('\n'),
        exitCode: 0,
      };
    }

    default:
      return null;
  }
}

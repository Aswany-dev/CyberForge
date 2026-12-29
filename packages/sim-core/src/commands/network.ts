import { CommandResult, SimulationState, TerminalSessionState } from '../types.js';
import {
  effectivePortState,
  extractHostFromTarget,
  findHostAcrossEnvs,
  isSimulatedTarget,
  markHostDiscovered,
} from '../network/topology.js';
import { formatWhois, resolveDns } from '../services/dns.js';
import { simulateHttpRequest } from '../services/http.js';
import { getFlagValue, hasFlag } from './parser.js';
import { emitSocEvent, pushAttackStage } from '../events/eventEngine.js';

function isolationBlock(target: string): CommandResult {
  return {
    output: [
      `[ISOLATION GUARD] Refused target: "${target}"`,
      'CyberForge operates in a strictly closed, offline simulation sandbox.',
      'Real-world IP addresses and external domains cannot be contacted or scanned.',
      '',
      'Try an authorized virtual target instead:',
      '  • Corporate : 10.42.0.0/24  (web01.meridian.sim, files01.meridian.sim, db01.meridian.sim)',
      '  • NexBank   : 10.88.0.0/24  (web.nexbank.sim, portal.nexbank.sim, api.nexbank.sim)',
      '  • HomeNet   : 192.168.100.0/24 (router-home.sim, cam-porch.sim)',
      '  • VulnShop  : 10.55.0.0/24  (app.vulnshop.sim)',
    ].join('\n'),
    exitCode: 1,
    isIsolationBlock: true,
  };
}

export function runNetworkCommand(
  state: SimulationState,
  _session: TerminalSessionState,
  cmd: string,
  args: string[]
): CommandResult | null {
  const env = state.environments[state.activeEnvId];
  const attacker = env.hosts.find((h) => h.role === 'attacker') ?? env.hosts[0];

  switch (cmd) {
    case 'ip': {
      const sub = args[0] ?? 'addr';
      if (sub === 'route' || sub === 'r') {
        const gw = env.hosts.find((h) => h.role === 'router' || h.role === 'firewall');
        return {
          output: [
            `default via ${gw?.ip ?? env.subnet.replace('.0/24', '.1')} dev eth0 proto static`,
            `${env.subnet} dev eth0 proto kernel scope link src ${env.attackerIp}`,
          ].join('\n'),
          exitCode: 0,
        };
      }
      return {
        output: [
          '1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN',
          '    inet 127.0.0.1/8 scope host lo',
          ...attacker.interfaces.map((iface, i) =>
            [
              `${i + 2}: ${iface.name}: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP`,
              `    link/ether ${iface.mac} brd ff:ff:ff:ff:ff:ff`,
              `    inet ${iface.ip}/24 brd ${env.subnet.replace('.0/24', '.255')} scope global ${iface.name}`,
            ].join('\n')
          ),
        ].join('\n'),
        exitCode: 0,
      };
    }

    case 'ifconfig':
      return {
        output: attacker.interfaces
          .map((iface) =>
            [
              `${iface.name}: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500`,
              `        inet ${iface.ip}  netmask ${iface.subnet}`,
              `        ether ${iface.mac}  txqueuelen 1000  (Simulated Ethernet)`,
            ].join('\n')
          )
          .join('\n\n'),
        exitCode: 0,
      };

    case 'ping': {
      const target = args.find((a) => !a.startsWith('-') && !/^\d+$/.test(a));
      if (!target) return { output: 'Usage: ping [-c count] <virtual-host|ip>', exitCode: 1 };
      if (!isSimulatedTarget(target)) return isolationBlock(target);
      const count = Math.min(5, Math.max(1, Number(getFlagValue(args, '-c')) || 3));
      const match = findHostAcrossEnvs(state, target);
      if (!match) {
        return {
          output: `PING ${target}: Destination Host Unreachable inside virtual range ${env.name}.`,
          exitCode: 1,
        };
      }
      markHostDiscovered(state, match.env.id, match.host.id);
      const lines = [`PING ${match.host.fqdn} (${match.host.ip}) 56(84) bytes of data.`];
      for (let i = 1; i <= count; i++) {
        lines.push(`64 bytes from ${match.host.ip}: icmp_seq=${i} ttl=64 time=${(0.9 + i * 0.14).toFixed(2)} ms`);
      }
      lines.push('');
      lines.push(`--- ${match.host.fqdn} ping statistics ---`);
      lines.push(`${count} packets transmitted, ${count} received, 0% packet loss`);
      return { output: lines.join('\n'), exitCode: 0, discoveredHosts: [match.host.id] };
    }

    case 'traceroute': {
      const target = args.find((a) => !a.startsWith('-'));
      if (!target) return { output: 'Usage: traceroute <virtual-host|ip>', exitCode: 1 };
      if (!isSimulatedTarget(target)) return isolationBlock(target);
      const match = findHostAcrossEnvs(state, target);
      if (!match) return { output: `traceroute: unknown virtual host ${target}`, exitCode: 1 };
      markHostDiscovered(state, match.env.id, match.host.id);
      const hops = match.env.hosts.filter((h) => h.role === 'router' || h.role === 'firewall');
      const lines = [`traceroute to ${match.host.fqdn} (${match.host.ip}), 30 hops max, simulated packets`];
      let hopNum = 1;
      for (const h of hops) {
        if (h.id !== match.host.id) {
          lines.push(` ${hopNum++}  ${h.fqdn} (${h.ip})  0.84 ms  0.79 ms  0.82 ms`);
          markHostDiscovered(state, match.env.id, h.id);
        }
      }
      lines.push(` ${hopNum}  ${match.host.fqdn} (${match.host.ip})  1.42 ms  1.38 ms  1.40 ms`);
      return { output: lines.join('\n'), exitCode: 0 };
    }

    case 'netstat':
    case 'ss': {
      const lines = [
        cmd === 'ss'
          ? 'Netid  State    Local Address:Port      Peer Address:Port  Process'
          : 'Proto  Local Address:Port      Foreign Address:Port    State       PID/Program',
        `tcp    ${env.attackerIp}:51204        0.0.0.0:*               LISTEN      1188/cyberforge-agent`,
      ];
      for (const h of env.hosts.filter((x) => x.discovered && x.services.length > 0)) {
        for (const s of h.services) {
          const st = effectivePortState(env, h, s.port, s.protocol);
          if (st === 'open') {
            lines.push(
              `${s.protocol.padEnd(6)} ${h.ip}:${String(s.port).padEnd(10)} 0.0.0.0:*               LISTEN      ${s.service}`
            );
          }
        }
      }
      return { output: lines.join('\n'), exitCode: 0 };
    }

    case 'dig':
    case 'nslookup': {
      const target = args.find((a) => !a.startsWith('-'));
      if (!target) return { output: `Usage: ${cmd} <domain.sim>`, exitCode: 1 };
      if (!isSimulatedTarget(target)) return isolationBlock(target);
      const rec = resolveDns(state, target);
      if (!rec) return { output: `${cmd}: NXDOMAIN — '${target}' not found in CyberForge virtual DNS.`, exitCode: 1 };
      if (cmd === 'nslookup') {
        return {
          output: [
            `Server:\t\t10.42.0.10 (CyberForge Virtual DNS)`,
            `Address:\t10.42.0.10#53`,
            '',
            `Name:\t${rec.fqdn}`,
            `Address: ${rec.ip}`,
          ].join('\n'),
          exitCode: 0,
        };
      }
      return {
        output: [
          `;; <<>> CyberForge DiG (Simulated) <<>> ${target}`,
          ';; QUESTION SECTION:',
          `;${rec.fqdn}.\t\tIN\t${rec.recordType}`,
          '',
          ';; ANSWER SECTION:',
          `${rec.fqdn}.\t${rec.ttl}\tIN\t${rec.recordType}\t${rec.ip}`,
          '',
          `;; Simulated authoritative zone: ${rec.zone}`,
        ].join('\n'),
        exitCode: 0,
      };
    }

    case 'whois': {
      const target = args[0];
      if (!target) return { output: 'Usage: whois <domain.sim>', exitCode: 1 };
      if (!isSimulatedTarget(target)) return isolationBlock(target);
      return { output: formatWhois(target), exitCode: 0 };
    }

    case 'curl': {
      const headersOnly = hasFlag(args, '-I');
      const method = getFlagValue(args, '-X') ?? (headersOnly ? 'HEAD' : 'GET');
      const url = args.find((a, i) => !a.startsWith('-') && args[i - 1] !== '-X' && args[i - 1] !== '-d');
      if (!url) return { output: 'Usage: curl [-I] [-X METHOD] <http://host.sim/path>', exitCode: 1 };
      const host = extractHostFromTarget(url);
      if (!isSimulatedTarget(host)) return isolationBlock(host);
      const res = simulateHttpRequest(state, { method, url, sourceIp: env.attackerIp });
      const headerLines = [
        `HTTP/1.1 ${res.status} ${res.statusText}`,
        ...Object.entries(res.headers).map(([k, v]) => `${k}: ${v}`),
      ];
      if (headersOnly) {
        const missing = res.flags.filter((f) => f.startsWith('Missing'));
        return {
          output:
            headerLines.join('\n') +
            (missing.length > 0 ? `\n\n[Security Note] Absent headers: ${missing.join(', ')}` : '\n\n[Security Note] Core HTTP security headers present.'),
          exitCode: 0,
        };
      }
      return {
        output: `${headerLines.join('\n')}\n\n${res.body}`,
        exitCode: 0,
      };
    }

    case 'ssh': {
      const target = args.find((a) => !a.startsWith('-'));
      if (!target) return { output: 'Usage: ssh <user@virtual-host>', exitCode: 1 };
      const [userPart, hostPart] = target.includes('@') ? target.split('@') : ['kali', target];
      if (!isSimulatedTarget(hostPart)) return isolationBlock(hostPart);
      const match = findHostAcrossEnvs(state, hostPart);
      if (!match) return { output: `ssh: Could not resolve hostname ${hostPart}`, exitCode: 1 };
      const sshSvc = match.host.services.find((s) => s.port === 22);
      if (!sshSvc || effectivePortState(match.env, match.host, 22, 'tcp') !== 'open') {
        return { output: `ssh: connect to host ${match.host.ip} port 22: Connection refused or filtered`, exitCode: 255 };
      }
      emitSocEvent(state, {
        envId: match.env.id,
        sourceIp: match.env.attackerIp,
        destIp: match.host.ip,
        destPort: 22,
        protocol: 'SSH',
        hostId: match.host.id,
        category: 'auth',
        eventType: 'SSH_BRUTE_FORCE',
        severity: 'medium',
        summary: `Simulated SSH auth attempt for user "${userPart}" on ${match.host.fqdn}`,
        rawLog: `sshd: Failed password for ${userPart} from ${match.env.attackerIp} port 50214 ssh2 (sandbox demo)`,
        suspicious: true,
      });
      pushAttackStage(
        state,
        match.env.id,
        'service',
        'SSH Authentication Probe',
        `ssh ${userPart}@${hostPart}`,
        match.host.fqdn,
        'TCP port 22 is reachable; simulated server responded with its banner and rejected the unauthenticated session.',
        `AUTH_FAILURE / SSH_BRUTE_FORCE event recorded in SIEM for ${match.host.fqdn}.`,
        'Disable password auth, restrict SSH by source IP/jump host, and enforce MFA/keys.',
        'medium'
      );
      return {
        output: [
          `[Simulated SSH] Connecting to ${match.host.fqdn} (${match.host.ip}):22...`,
          `Banner: ${sshSvc.banner}`,
          `${userPart}@${match.host.fqdn}: Permission denied (publickey,password) — sandbox never stores real SSH sessions.`,
          `[SOC Telemetry] Auth failure logged for analyst inspection.`,
        ].join('\n'),
        exitCode: 255,
      };
    }

    default:
      return null;
  }
}

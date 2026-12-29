import { CommandResult, SimulationState, TerminalSessionState } from '../types.js';
import {
  effectivePortState,
  expandCidr24,
  isSimulatedTarget,
  markHostDiscovered,
} from '../network/topology.js';
import { getFlagValue, hasFlag } from './parser.js';
import { emitSocEvent, pushAttackStage } from '../events/eventEngine.js';
import { discoverVulnerability } from '../vulnerabilities/vulnEngine.js';
import { normalizePath } from '../filesystem/vfs.js';

export function runAssessmentCommand(
  state: SimulationState,
  session: TerminalSessionState,
  cmd: string,
  args: string[]
): CommandResult | null {
  const env = state.environments[state.activeEnvId];

  switch (cmd) {
    case 'nmap': {
      const target = args.find(
        (a, i) => !a.startsWith('-') && args[i - 1] !== '-p' && args[i - 1] !== '-T'
      );
      if (!target) {
        return { output: 'Usage: nmap [-sn] [-sV] [-p ports] <virtual-host|subnet/24>', exitCode: 1 };
      }
      if (!isSimulatedTarget(target)) {
        return {
          output: `[ISOLATION GUARD] Refused external scan target "${target}". Only virtual .sim ranges (10.42.0.0/24, 10.88.0.0/24, 10.55.0.0/24, 192.168.100.0/24) are permitted.`,
          exitCode: 1,
          isIsolationBlock: true,
        };
      }

      const pingOnly = hasFlag(args, '-sn');
      const serviceVersion = hasFlag(args, '-sV') || hasFlag(args, '-A');
      const portFilterRaw = getFlagValue(args, '-p');
      const portFilter = portFilterRaw
        ? portFilterRaw.split(',').map((p) => Number(p.trim())).filter((n) => !Number.isNaN(n))
        : null;

      // Locate matching environment if user targets another range subnet directly
      let scanEnv = env;
      for (const candidateEnv of Object.values(state.environments)) {
        if (expandCidr24(target, candidateEnv).length > 0) {
          scanEnv = candidateEnv;
          break;
        }
      }

      const hosts = expandCidr24(target, scanEnv);
      if (hosts.length === 0) {
        return {
          output: `Starting CyberForge Nmap (Simulated) at 08:15 UTC\nNote: Host seems down in virtual range ${scanEnv.name} (${scanEnv.subnet}).\nNmap done: 1 IP address (0 hosts up) scanned in 0.12 seconds`,
          exitCode: 0,
        };
      }

      const discoveredNow: string[] = [];
      const foundVulns: string[] = [];
      const lines = [
        `Starting CyberForge Nmap 7.95 (Simulated Sandbox) — Range: ${scanEnv.name}`,
      ];

      for (const h of hosts) {
        const wasNew = markHostDiscovered(state, scanEnv.id, h.id);
        if (wasNew) discoveredNow.push(h.id);
        lines.push('');
        lines.push(`Nmap scan report for ${h.fqdn} (${h.ip})`);
        lines.push('Host is up (0.0012s simulated latency).');

        if (!pingOnly) {
          h.portsScanned = true;
          const svcList = portFilter
            ? h.services.filter((s) => portFilter.includes(s.port))
            : h.services;

          if (svcList.length === 0) {
            lines.push('All scanned virtual ports are closed.');
          } else {
            lines.push(serviceVersion ? 'PORT      STATE    SERVICE      VERSION' : 'PORT      STATE    SERVICE');
            for (const s of svcList) {
              const effectiveState = effectivePortState(scanEnv, h, s.port, s.protocol);
              const portStr = `${s.port}/${s.protocol}`.padEnd(9);
              const stateStr = effectiveState.padEnd(8);
              const svcStr = s.service.padEnd(12);
              lines.push(serviceVersion ? `${portStr} ${stateStr} ${svcStr} ${s.version}` : `${portStr} ${stateStr} ${s.service}`);

              if (effectiveState === 'open' && s.vulnerabilityIds) {
                for (const vid of s.vulnerabilityIds) {
                  if (vid.includes('db') || vid.includes('ftp') || vid.includes('telnet') || vid.includes('mqtt')) {
                    discoverVulnerability(state, vid);
                    foundVulns.push(vid);
                  }
                }
              }
              if (effectiveState === 'open' && (s.port === 3306 || s.port === 5432)) {
                emitSocEvent(state, {
                  envId: scanEnv.id,
                  sourceIp: scanEnv.attackerIp,
                  destIp: h.ip,
                  destPort: s.port,
                  protocol: 'TCP',
                  hostId: h.id,
                  category: 'database',
                  eventType: 'DB_PORT_PROBE',
                  severity: 'high',
                  summary: `Direct database port ${s.port} probed on ${h.fqdn}`,
                  rawLog: `ids: db_port_probe src=${scanEnv.attackerIp} dst=${h.ip}:${s.port}`,
                  suspicious: true,
                });
              }
            }
          }
          if (serviceVersion) {
            lines.push(`OS guess (simulated): ${h.os} ${h.osVersion}`);
          }
        }
      }

      emitSocEvent(state, {
        envId: scanEnv.id,
        sourceIp: scanEnv.attackerIp,
        destIp: target,
        protocol: pingOnly ? 'ICMP' : 'TCP',
        hostId: hosts[0].id,
        category: 'network',
        eventType: pingOnly ? 'HOST_SWEEP' : 'PORT_SCAN',
        severity: pingOnly ? 'low' : 'medium',
        summary: pingOnly
          ? `Host discovery sweep detected across ${target} (${hosts.length} hosts)`
          : `TCP port scan detected targeting ${target}${serviceVersion ? ' with service probing' : ''}`,
        rawLog: `ids_scan src=${scanEnv.attackerIp} target=${target} mode=${pingOnly ? 'sn' : serviceVersion ? 'sV' : 'tcp'} hosts=${hosts.length}`,
        suspicious: true,
      });

      pushAttackStage(
        state,
        scanEnv.id,
        'network',
        pingOnly ? 'Virtual Subnet Discovery' : 'Active Port & Service Scan',
        `nmap ${args.join(' ')}`,
        hosts.length === 1 ? hosts[0].fqdn : scanEnv.subnet,
        'Active probes elicited ICMP/TCP replies from allowed services inside the virtual ACL.',
        `SOC logged ${pingOnly ? 'HOST_SWEEP' : 'PORT_SCAN'} telemetry; ${hosts.length} host(s) synced to Network Explorer.`,
        'Restrict east-west visibility via VLAN firewall rules and alert on sequential port sweeps.',
        pingOnly ? 'low' : 'medium'
      );

      lines.push('');
      lines.push(`Nmap done: ${hosts.length} virtual host(s) up — Network Explorer updated.`);
      return {
        output: lines.join('\n'),
        exitCode: 0,
        discoveredHosts: discoveredNow,
        discoveredVulns: foundVulns,
        eventsGenerated: 1,
      };
    }

    case 'tcpdump': {
      const limit = Number(getFlagValue(args, '-c')) || 12;
      const entries = state.capturedTraffic.slice(0, limit);
      if (entries.length === 0) {
        return {
          output: [
            `tcpdump: listening on eth0 (simulated ${env.subnet})`,
            'No live HTTP packets captured yet. Try running "curl http://web.nexbank.sim" or interacting with NexBank/VulnShop!',
          ].join('\n'),
          exitCode: 0,
        };
      }
      const lines = [`tcpdump: verbose output suppressed, listening on eth0 (simulated)`];
      for (const e of entries) {
        const ts = e.timestamp.slice(11, 19);
        lines.push(`${ts} IP ${e.sourceIp} > ${e.host}: HTTP ${e.method} ${e.path}${e.query ? '?' + e.query : ''} -> ${e.status}${e.flags.length ? ' [' + e.flags.join(', ') + ']' : ''}`);
      }
      return { output: lines.join('\n'), exitCode: 0 };
    }

    case 'wireshark': {
      const readFile = getFlagValue(args, '-r');
      if (readFile) {
        const p = normalizePath(readFile, session.cwd);
        const node = state.vfs[p];
        if (!node || node.type !== 'file') {
          return { output: `wireshark: cannot read '${readFile}': No such file`, exitCode: 1 };
        }
        return {
          output: [
            `CyberForge Packet Analyzer (Simulated tshark view) — Source: ${p}`,
            '-----------------------------------------------------------------',
            node.content ?? '',
          ].join('\n'),
          exitCode: 0,
        };
      }
      const entries = state.capturedTraffic.slice(0, 15);
      const lines = [
        'CyberForge Packet Analyzer — Live Virtual Capture Buffer',
        'No.  Time      Source         Destination           Proto  Info',
      ];
      if (entries.length === 0) {
        lines.push('(Buffer empty — use "wireshark -r ~/labs/packet_sample.log" or browse NexBank/VulnShop.)');
      } else {
        entries.forEach((e, idx) => {
          lines.push(
            `${String(idx + 1).padEnd(4)} ${e.timestamp.slice(11, 19)}  ${e.sourceIp.padEnd(14)} ${e.host.padEnd(21)} HTTP   ${e.method} ${e.path} (${e.status})`
          );
        });
      }
      return { output: lines.join('\n'), exitCode: 0 };
    }

    default:
      return null;
  }
}

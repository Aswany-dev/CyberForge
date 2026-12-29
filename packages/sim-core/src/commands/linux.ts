import { CommandResult, SimulationState, TerminalSessionState } from '../types.js';
import {
  applyChmod,
  baseName,
  findNodes,
  formatPermissions,
  listDir,
  makeDir,
  normalizePath,
  writeFile,
} from '../filesystem/vfs.js';
import { getCommandDoc } from './catalog.js';
import { getFlagValue, hasFlag } from './parser.js';
import { md5Hex, sha256Hex } from '../utils/hash.js';
import { emitSocEvent } from '../events/eventEngine.js';
import { isoNow } from '../utils/common.js';

export function runLinuxCommand(
  state: SimulationState,
  session: TerminalSessionState,
  cmd: string,
  args: string[],
  stdin: string
): CommandResult | null {
  const cwd = session.cwd;

  switch (cmd) {
    case 'pwd':
      return { output: cwd, exitCode: 0 };

    case 'whoami':
      return { output: session.user, exitCode: 0 };

    case 'id':
      return {
        output:
          session.user === 'root'
            ? 'uid=0(root) gid=0(root) groups=0(root)'
            : 'uid=1000(kali) gid=1000(kali) groups=1000(kali),27(sudo),4(adm)',
        exitCode: 0,
      };

    case 'uname':
      return {
        output: hasFlag(args, '-a')
          ? 'Linux cyberforge-sim 6.12.0-kali-amd64 #1 SMP CyberForge Sandbox x86_64 GNU/Linux'
          : 'Linux',
        exitCode: 0,
      };

    case 'clear':
      return { output: '', exitCode: 0, clearScreen: true };

    case 'history':
      return {
        output: session.history.map((h, i) => `${String(i + 1).padStart(4)}  ${h}`).join('\n'),
        exitCode: 0,
      };

    case 'help':
      return {
        output: [
          'CyberForge Kali Linux Simulator — Command Groups',
          '------------------------------------------------',
          'Linux      : pwd ls cd mkdir touch cat less head tail echo cp mv rm grep find chmod chown ps top whoami id sudo man ufw',
          'Forensics  : stat sha256sum md5sum',
          'Networking : ip ifconfig ping traceroute netstat ss dig nslookup whois curl ssh',
          'Assessment : nmap tcpdump wireshark',
          'Web Sec    : gobuster nikto sqlmap burpsuite',
          'Passwords  : john hashcat',
          'Pentest    : msfconsole',
          'Wireless   : airodump-ng iwlist',
          '',
          'Tip: Use "man <cmd>" for detailed syntax & examples, Tab for autocomplete,',
          '     or open the Command Reference panel in the top bar.',
        ].join('\n'),
        exitCode: 0,
      };

    case 'man': {
      const target = args[0];
      if (!target) return { output: 'What manual page do you want?\nFor example, try: man nmap', exitCode: 1 };
      const doc = getCommandDoc(target);
      if (!doc) return { output: `No manual entry for ${target} in CyberForge simulator.`, exitCode: 1 };
      return { output: doc.manPage, exitCode: 0 };
    }

    case 'ls': {
      const showAll = hasFlag(args, '-a');
      const longFmt = hasFlag(args, '-l');
      const pathArg = args.find((a) => !a.startsWith('-'));
      const targetPath = pathArg ? normalizePath(pathArg, cwd) : cwd;
      const node = state.vfs[targetPath];
      if (!node) return { output: `ls: cannot access '${pathArg ?? targetPath}': No such file or directory`, exitCode: 2 };
      if (node.type === 'file') {
        return {
          output: longFmt
            ? `${formatPermissions(node)} 1 ${node.owner.padEnd(6)} ${node.group.padEnd(6)} ${String(node.size).padStart(5)} ${node.modifiedAt.slice(0, 16).replace('T', ' ')} ${baseName(node.path)}`
            : baseName(node.path),
          exitCode: 0,
        };
      }
      const items = listDir(state.vfs, targetPath, showAll);
      if (items.length === 0) return { output: '', exitCode: 0 };
      if (!longFmt) {
        return {
          output: items.map((i) => (i.type === 'dir' ? `${baseName(i.path)}/` : baseName(i.path))).join('  '),
          exitCode: 0,
        };
      }
      const lines = items.map((i) => {
        const perm = formatPermissions(i);
        const dt = i.modifiedAt.slice(0, 16).replace('T', ' ');
        const suffix = i.type === 'dir' ? '/' : '';
        return `${perm} 1 ${i.owner.padEnd(8)} ${i.group.padEnd(8)} ${String(i.size).padStart(5)} ${dt} ${baseName(i.path)}${suffix}`;
      });
      return { output: `total ${items.length}\n` + lines.join('\n'), exitCode: 0 };
    }

    case 'cd': {
      const target = args[0] ?? '~';
      const resolved = normalizePath(target, cwd);
      const node = state.vfs[resolved];
      if (!node) return { output: `cd: ${target}: No such file or directory`, exitCode: 1 };
      if (node.type !== 'dir') return { output: `cd: ${target}: Not a directory`, exitCode: 1 };
      session.cwd = resolved;
      return { output: '', exitCode: 0 };
    }

    case 'mkdir': {
      if (!args[0]) return { output: 'mkdir: missing operand', exitCode: 1 };
      const res = makeDir(state.vfs, normalizePath(args[0], cwd), session.user);
      return res.ok ? { output: '', exitCode: 0 } : { output: res.error ?? 'mkdir failed', exitCode: 1 };
    }

    case 'touch': {
      if (!args[0]) return { output: 'touch: missing file operand', exitCode: 1 };
      const p = normalizePath(args[0], cwd);
      const existing = state.vfs[p];
      if (existing) {
        existing.modifiedAt = isoNow();
        existing.accessedAt = isoNow();
        return { output: '', exitCode: 0 };
      }
      const res = writeFile(state.vfs, p, '', { owner: session.user });
      return res.ok ? { output: '', exitCode: 0 } : { output: res.error ?? 'touch failed', exitCode: 1 };
    }

    case 'echo':
      return { output: args.join(' '), exitCode: 0 };

    case 'cat':
    case 'less': {
      const target = args.find((a) => !a.startsWith('-'));
      if (!target) {
        return stdin ? { output: stdin, exitCode: 0 } : { output: `${cmd}: missing file operand`, exitCode: 1 };
      }
      const p = normalizePath(target, cwd);
      const node = state.vfs[p];
      if (!node) return { output: `${cmd}: ${target}: No such file or directory`, exitCode: 1 };
      if (node.type === 'dir') return { output: `${cmd}: ${target}: Is a directory`, exitCode: 1 };
      node.accessedAt = isoNow();
      return { output: node.content ?? '', exitCode: 0 };
    }

    case 'head':
    case 'tail': {
      const nRaw = getFlagValue(args, '-n');
      const count = nRaw ? Math.max(1, Number(nRaw) || 10) : 10;
      const nonFlag = args.filter((a, i) => !a.startsWith('-') && args[i - 1] !== '-n');
      let text = stdin;
      if (nonFlag[0]) {
        const p = normalizePath(nonFlag[0], cwd);
        const node = state.vfs[p];
        if (!node || node.type !== 'file') return { output: `${cmd}: cannot open '${nonFlag[0]}'`, exitCode: 1 };
        text = node.content ?? '';
      }
      const lines = text.split('\n');
      const sliced = cmd === 'head' ? lines.slice(0, count) : lines.slice(-count);
      return { output: sliced.join('\n'), exitCode: 0 };
    }

    case 'grep': {
      const caseInsensitive = hasFlag(args, '-i');
      const showNumbers = hasFlag(args, '-n');
      const invert = hasFlag(args, '-v');
      const positional = args.filter((a) => !a.startsWith('-'));
      const pattern = positional[0];
      if (!pattern) return { output: 'Usage: grep [OPTIONS] PATTERN [FILE]', exitCode: 2 };
      let text = stdin;
      if (positional[1]) {
        const p = normalizePath(positional[1], cwd);
        const node = state.vfs[p];
        if (!node || node.type !== 'file') return { output: `grep: ${positional[1]}: No such file or directory`, exitCode: 2 };
        text = node.content ?? '';
      }
      const re = new RegExp(pattern.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), caseInsensitive ? 'i' : '');
      const matches: string[] = [];
      text.split('\n').forEach((line, idx) => {
        const hit = re.test(line);
        if (invert ? !hit : hit) {
          matches.push(showNumbers ? `${idx + 1}:${line}` : line);
        }
      });
      return { output: matches.join('\n'), exitCode: matches.length > 0 ? 0 : 1 };
    }

    case 'find': {
      const rootArg = args[0] && !args[0].startsWith('-') ? args[0] : '.';
      const root = normalizePath(rootArg, cwd);
      const namePattern = getFlagValue(args, '-name');
      const typeRaw = getFlagValue(args, '-type');
      const type = typeRaw === 'f' || typeRaw === 'd' ? typeRaw : undefined;
      if (!state.vfs[root]) return { output: `find: '${rootArg}': No such file or directory`, exitCode: 1 };
      const results = findNodes(state.vfs, root, { namePattern, type });
      return { output: results.join('\n'), exitCode: 0 };
    }

    case 'chmod': {
      const mode = args[0];
      const target = args[1];
      if (!mode || !target) return { output: 'Usage: chmod <mode> <file>', exitCode: 1 };
      const p = normalizePath(target, cwd);
      const node = state.vfs[p];
      if (!node) return { output: `chmod: cannot access '${target}': No such file or directory`, exitCode: 1 };
      const updated = applyChmod(node.permissions, mode);
      if (!updated) return { output: `chmod: invalid mode: '${mode}'`, exitCode: 1 };
      node.permissions = updated;
      node.modifiedAt = isoNow();
      if (updated.endsWith('7') || p.includes('/var/log')) {
        emitSocEvent(state, {
          envId: state.activeEnvId,
          sourceIp: state.environments[state.activeEnvId].attackerIp,
          destIp: state.environments[state.activeEnvId].attackerIp,
          protocol: 'LOCAL',
          hostId: state.environments[state.activeEnvId].hosts[0]?.id ?? 'kali',
          category: 'filesystem',
          eventType: 'PERMISSION_CHANGE',
          severity: 'medium',
          summary: `Permission change chmod ${mode} on ${p}`,
          rawLog: `auditd: chmod path=${p} new_mode=${updated} user=${session.user}`,
          suspicious: true,
        });
      }
      return { output: `Updated mode of '${p}' to ${updated} (${formatPermissions(node)})`, exitCode: 0 };
    }

    case 'chown': {
      const spec = args[0];
      const target = args[1];
      if (!spec || !target) return { output: 'Usage: chown <owner[:group]> <file>', exitCode: 1 };
      const p = normalizePath(target, cwd);
      const node = state.vfs[p];
      if (!node) return { output: `chown: cannot access '${target}': No such file or directory`, exitCode: 1 };
      const [owner, group] = spec.split(':');
      if (owner) node.owner = owner;
      if (group) node.group = group;
      node.modifiedAt = isoNow();
      return { output: `Changed ownership of '${p}' to ${node.owner}:${node.group}`, exitCode: 0 };
    }

    case 'cp': {
      if (args.length < 2) return { output: 'Usage: cp <source> <dest>', exitCode: 1 };
      const src = normalizePath(args[0], cwd);
      const dst = normalizePath(args[1], cwd);
      const node = state.vfs[src];
      if (!node || node.type !== 'file') return { output: `cp: cannot stat '${args[0]}': No such file`, exitCode: 1 };
      const res = writeFile(state.vfs, dst, node.content ?? '', { owner: session.user, permissions: node.permissions });
      return res.ok ? { output: '', exitCode: 0 } : { output: res.error ?? 'cp failed', exitCode: 1 };
    }

    case 'mv': {
      if (args.length < 2) return { output: 'Usage: mv <source> <dest>', exitCode: 1 };
      const src = normalizePath(args[0], cwd);
      const dst = normalizePath(args[1], cwd);
      const node = state.vfs[src];
      if (!node) return { output: `mv: cannot stat '${args[0]}': No such file or directory`, exitCode: 1 };
      const res = writeFile(state.vfs, dst, node.content ?? '', { owner: node.owner, permissions: node.permissions });
      if (!res.ok) return { output: res.error ?? 'mv failed', exitCode: 1 };
      delete state.vfs[src];
      return { output: '', exitCode: 0 };
    }

    case 'rm': {
      const target = args.find((a) => !a.startsWith('-'));
      if (!target) return { output: 'rm: missing operand', exitCode: 1 };
      const p = normalizePath(target, cwd);
      const node = state.vfs[p];
      if (!node) return { output: `rm: cannot remove '${target}': No such file or directory`, exitCode: 1 };
      if (p.startsWith('/var/log') || p.includes('forensics')) {
        emitSocEvent(state, {
          envId: state.activeEnvId,
          sourceIp: state.environments[state.activeEnvId].attackerIp,
          destIp: state.environments[state.activeEnvId].attackerIp,
          protocol: 'LOCAL',
          hostId: state.environments[state.activeEnvId].hosts[0]?.id ?? 'kali',
          category: 'forensics',
          eventType: 'EVIDENCE_TAMPERING',
          severity: 'critical',
          summary: `Blocked deletion attempt on protected log/evidence file ${p}`,
          rawLog: `fim_alert: rm_blocked path=${p} user=${session.user} reason=chain_of_custody`,
          suspicious: true,
        });
        return {
          output: `rm: protected forensic artifact '${p}' cannot be deleted (EVIDENCE_TAMPERING alert raised in SOC).`,
          exitCode: 1,
        };
      }
      if (node.type === 'dir') return { output: `rm: cannot remove '${target}': Is a directory`, exitCode: 1 };
      delete state.vfs[p];
      return { output: '', exitCode: 0 };
    }

    case 'stat': {
      const target = args[0];
      if (!target) return { output: 'stat: missing operand', exitCode: 1 };
      const p = normalizePath(target, cwd);
      const node = state.vfs[p];
      if (!node) return { output: `stat: cannot stat '${target}': No such file or directory`, exitCode: 1 };
      return {
        output: [
          `  File: ${node.path}`,
          `  Size: ${node.size}\tType: ${node.type === 'dir' ? 'directory' : 'regular file'}`,
          `Access: (${node.permissions}/${formatPermissions(node)})  Uid: (${node.owner})  Gid: (${node.group})`,
          `Access: ${node.accessedAt}`,
          `Modify: ${node.modifiedAt}`,
          `Change: ${node.modifiedAt}`,
          ` Birth: ${node.createdAt}`,
          ...(node.forensicTag ? [`Forensic-Tag: ${node.forensicTag}`] : []),
        ].join('\n'),
        exitCode: 0,
      };
    }

    case 'sha256sum':
    case 'md5sum': {
      const target = args[0];
      if (!target) return { output: `${cmd}: missing file operand`, exitCode: 1 };
      const p = normalizePath(target, cwd);
      const node = state.vfs[p];
      if (!node || node.type !== 'file') return { output: `${cmd}: ${target}: No such file`, exitCode: 1 };
      const digest = cmd === 'sha256sum' ? sha256Hex(node.content ?? '') : md5Hex(node.content ?? '');
      return { output: `${digest}  ${target}`, exitCode: 0 };
    }

    case 'ps': {
      const header = 'USER       PID  %CPU %MEM TTY      STAT START COMMAND';
      const rows = state.processes.map((p) =>
        `${p.user.padEnd(9)} ${String(p.pid).padStart(4)}  ${p.cpu.toFixed(1).padStart(4)} ${p.mem.toFixed(1).padStart(4)} ${p.tty.padEnd(8)} ${p.stat.padEnd(4)} ${p.start.padEnd(5)} ${p.command}`
      );
      return { output: [header, ...rows].join('\n'), exitCode: 0 };
    }

    case 'top': {
      const header = [
        'top - 08:15:10 up 1 day,  2:14,  1 user,  load average: 0.42, 0.31, 0.25',
        `Tasks: ${state.processes.length} total,   1 running,   ${state.processes.length - 1} sleeping,   0 stopped`,
        '%Cpu(s):  6.3 us,  1.2 sy,  0.0 ni, 92.5 id',
        'MiB Mem :   8192.0 total,   6204.2 free,   1142.8 used,    845.0 buff/cache',
        '',
        '  PID USER      %CPU %MEM  COMMAND',
      ];
      const sorted = [...state.processes].sort((a, b) => b.cpu - a.cpu);
      return {
        output: [
          ...header,
          ...sorted.map((p) => `${String(p.pid).padStart(5)} ${p.user.padEnd(9)} ${p.cpu.toFixed(1).padStart(4)} ${p.mem.toFixed(1).padStart(4)}  ${p.command}`),
        ].join('\n'),
        exitCode: 0,
      };
    }

    case 'ufw': {
      const env = state.environments[state.activeEnvId];
      const lines = [
        `Status: active (Virtual Range: ${env.name} / ${env.subnet})`,
        '',
        'ORDER  ACTION  PROTO  SRC              DST              PORT      COMMENT',
        ...env.firewallRules
          .filter((r) => r.enabled)
          .sort((a, b) => a.order - b.order)
          .map(
            (r) =>
              `${String(r.order).padEnd(6)} ${r.action.toUpperCase().padEnd(7)} ${r.protocol.toUpperCase().padEnd(6)} ${r.src.padEnd(16)} ${r.dst.padEnd(16)} ${r.port.padEnd(9)} ${r.comment}`
          ),
      ];
      return { output: lines.join('\n'), exitCode: 0 };
    }

    default:
      return null;
  }
}

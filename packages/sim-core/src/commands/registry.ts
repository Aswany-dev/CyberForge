import { CommandResult, SimulationState, TerminalSessionState } from '../types.js';
import { COMMAND_CATALOG } from './catalog.js';
import { parseCommandLine } from './parser.js';
import { runLinuxCommand } from './linux.js';
import { runNetworkCommand } from './network.js';
import { runAssessmentCommand } from './assessment.js';
import { runWebPasswordPentestCommand } from './webAndPassword.js';
import { normalizePath, writeFile } from '../filesystem/vfs.js';

export function dispatchCommand(
  state: SimulationState,
  session: TerminalSessionState,
  rawInput: string
): CommandResult {
  const trimmed = rawInput.trim();
  if (!trimmed) return { output: '', exitCode: 0 };

  // Handle stateful msfconsole shortcut if active and command is msf subcommand
  if (
    session.msf.active &&
    /^(search|use|show|set|check|run|exploit|exit|quit)\b/i.test(trimmed)
  ) {
    const res = runWebPasswordPentestCommand(state, session, 'msfconsole', trimmed.split(/\s+/));
    if (res) return res;
  }

  const parsed = parseCommandLine(trimmed);
  if (parsed.stages.length === 0) return { output: '', exitCode: 0 };

  let lastOutput = '';
  let lastResult: CommandResult = { output: '', exitCode: 0 };

  for (let i = 0; i < parsed.stages.length; i++) {
    const stage = parsed.stages[i];
    let cmd = stage.command;
    let args = stage.args;
    const prevUser = session.user;

    // Handle sudo wrapper cleanly
    if (cmd === 'sudo') {
      if (args.length === 0) {
        return { output: 'usage: sudo <command>', exitCode: 1 };
      }
      session.user = 'root';
      cmd = args[0];
      args = args.slice(1);
    }

    const res =
      runLinuxCommand(state, session, cmd, args, lastOutput) ??
      runNetworkCommand(state, session, cmd, args) ??
      runAssessmentCommand(state, session, cmd, args) ??
      runWebPasswordPentestCommand(state, session, cmd, args);

    session.user = prevUser;

    if (!res) {
      return {
        output: `cyberforge: command not found: ${cmd}\nType "help" to list all supported simulated commands.`,
        exitCode: 127,
        hint: `Did you mean one of: ${suggestSimilar(cmd).join(', ') || 'help, ls, nmap, curl'}?`,
      };
    }

    lastResult = res;
    lastOutput = res.output;
    if (res.clearScreen || res.isIsolationBlock) break;
  }

  // Handle > and >> redirection into Virtual Filesystem
  if (parsed.redirectOut && !lastResult.clearScreen && !lastResult.isIsolationBlock) {
    const targetPath = normalizePath(parsed.redirectOut.path, session.cwd);
    const writeRes = writeFile(state.vfs, targetPath, lastOutput + '\n', {
      append: parsed.redirectOut.append,
      owner: session.user,
    });
    if (!writeRes.ok) {
      return { output: writeRes.error ?? 'Redirect failed', exitCode: 1 };
    }
    return { ...lastResult, output: '' };
  }

  return lastResult;
}

function suggestSimilar(cmd: string): string[] {
  const lower = cmd.toLowerCase();
  return COMMAND_CATALOG.map((c) => c.name)
    .filter((name) => name.startsWith(lower.slice(0, 2)) || name.includes(lower.slice(0, 2)))
    .slice(0, 4);
}

export function getAutocompleteSuggestions(
  state: SimulationState,
  session: TerminalSessionState,
  input: string
): string[] {
  const raw = input.replace(/^\s+/, '');
  if (!raw) return COMMAND_CATALOG.slice(0, 8).map((c) => c.name);
  const parts = raw.split(/\s+/);
  const trailingSpace = /\s$/.test(input);

  // Command name completion
  if (parts.length === 1 && !trailingSpace) {
    const prefix = parts[0].toLowerCase();
    return COMMAND_CATALOG.map((c) => c.name)
      .filter((n) => n.startsWith(prefix))
      .slice(0, 12);
  }

  const cmdName = parts[0].toLowerCase();
  const currentTok = trailingSpace ? '' : parts[parts.length - 1];

  // Flags completion
  if (currentTok.startsWith('-')) {
    const doc = COMMAND_CATALOG.find((c) => c.name === cmdName);
    if (doc) {
      return doc.flags.map((f) => f.flag).filter((f) => f.startsWith(currentTok));
    }
  }

  // Hostname / IP suggestions for network/assessment commands
  if (['nmap', 'ping', 'traceroute', 'dig', 'nslookup', 'whois', 'ssh'].includes(cmdName)) {
    const env = state.environments[state.activeEnvId];
    const candidates = [
      env.subnet,
      ...env.hosts.flatMap((h) => [h.ip, h.fqdn]),
    ];
    return [...new Set(candidates)].filter((c) => c.toLowerCase().startsWith(currentTok.toLowerCase())).slice(0, 10);
  }

  // URL suggestions for web commands
  if (['curl', 'gobuster', 'nikto', 'sqlmap'].includes(cmdName)) {
    const urls = [
      'http://web.nexbank.sim',
      'http://api.nexbank.sim/api/dev/debug',
      'http://api.nexbank.sim/api/v1/accounts/1001',
      'http://app.vulnshop.sim',
      'http://web01.meridian.sim',
    ];
    return urls.filter((u) => u.startsWith(currentTok)).slice(0, 8);
  }

  // VFS path completion
  const normBase = currentTok.includes('/')
    ? normalizePath(currentTok.slice(0, currentTok.lastIndexOf('/') + 1), session.cwd)
    : session.cwd;
  const prefix = normBase === '/' ? '/' : normBase + '/';
  const typedLeaf = currentTok.includes('/')
    ? currentTok.slice(currentTok.lastIndexOf('/') + 1)
    : currentTok;

  return Object.values(state.vfs)
    .filter((n) => n.path.startsWith(prefix) && !n.path.slice(prefix.length).includes('/'))
    .map((n) => n.path.slice(prefix.length) + (n.type === 'dir' ? '/' : ''))
    .filter((name) => name.startsWith(typedLeaf))
    .slice(0, 10);
}

export function validateCommandSyntax(input: string): {
  valid: boolean;
  commandRecognized: boolean;
  hint?: string;
} {
  const trimmed = input.trim();
  if (!trimmed) return { valid: true, commandRecognized: true };
  const first = trimmed.split(/\s+/)[0].replace(/^sudo$/, '');
  const cmd = first === '' ? trimmed.split(/\s+/)[1] ?? '' : first;
  if (!cmd) return { valid: true, commandRecognized: true };
  const doc = COMMAND_CATALOG.find((c) => c.name === cmd.toLowerCase());
  if (!doc) {
    return { valid: false, commandRecognized: false, hint: `Unknown command "${cmd}". Type "help" for available tools.` };
  }
  return { valid: true, commandRecognized: true, hint: `${doc.syntax} — ${doc.description}` };
}

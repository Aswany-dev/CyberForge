import { EnvironmentId, FirewallRule, SimulationState, VirtualEnvironment, VirtualHost } from '../types.js';

const SIM_SUBNET_PREFIXES = ['10.42.0.', '10.88.0.', '10.55.0.', '192.168.100.', '127.0.0.'];

export function isSimulatedTarget(rawTarget: string): boolean {
  const cleaned = rawTarget
    .replace(/^https?:\/\//i, '')
    .replace(/^ftp:\/\//i, '')
    .split('/')[0]
    .split(':')[0]
    .toLowerCase()
    .trim();

  if (!cleaned) return false;
  if (cleaned === 'localhost') return true;
  if (cleaned.endsWith('.sim')) return true;
  if (SIM_SUBNET_PREFIXES.some((prefix) => cleaned.startsWith(prefix))) return true;
  // Allow CIDR on simulated subnets
  const baseIp = cleaned.split('/')[0];
  if (SIM_SUBNET_PREFIXES.some((prefix) => baseIp.startsWith(prefix))) return true;
  return false;
}

export function extractHostFromTarget(rawTarget: string): string {
  return rawTarget
    .replace(/^https?:\/\//i, '')
    .replace(/^ftp:\/\//i, '')
    .split('/')[0]
    .split('?')[0]
    .split(':')[0]
    .toLowerCase()
    .trim();
}

export function findHostInEnv(env: VirtualEnvironment, target: string): VirtualHost | undefined {
  const clean = extractHostFromTarget(target);
  return env.hosts.find(
    (h) =>
      h.ip === clean ||
      h.hostname.toLowerCase() === clean ||
      h.fqdn.toLowerCase() === clean ||
      h.id.toLowerCase() === clean
  );
}

export function findHostAcrossEnvs(
  state: SimulationState,
  target: string
): { env: VirtualEnvironment; host: VirtualHost } | null {
  const activeEnv = state.environments[state.activeEnvId];
  const inActive = findHostInEnv(activeEnv, target);
  if (inActive) return { env: activeEnv, host: inActive };
  for (const env of Object.values(state.environments)) {
    const h = findHostInEnv(env, target);
    if (h) return { env, host: h };
  }
  return null;
}

function ipMatchesRule(ip: string, rulePattern: string): boolean {
  const pat = rulePattern.trim().toLowerCase();
  if (pat === 'any' || pat === '*') return true;
  if (pat === ip.toLowerCase()) return true;
  if (pat.endsWith('/24')) {
    const prefix = pat.split('/')[0].split('.').slice(0, 3).join('.') + '.';
    return ip.startsWith(prefix);
  }
  return false;
}

function portMatchesRule(port: number | undefined, rulePort: string): boolean {
  const pat = rulePort.trim().toLowerCase();
  if (pat === 'any' || pat === '*') return true;
  if (port === undefined) return false;
  return pat
    .split(',')
    .map((p) => p.trim())
    .some((p) => {
      if (p.includes('-')) {
        const [a, b] = p.split('-').map(Number);
        return port >= a && port <= b;
      }
      return Number(p) === port;
    });
}

export function evaluateFirewall(
  rules: FirewallRule[],
  srcIp: string,
  dstIp: string,
  port: number | undefined,
  protocol: 'tcp' | 'udp' | 'icmp'
): { action: 'allow' | 'deny'; matchedRule?: FirewallRule } {
  const sorted = [...rules].filter((r) => r.enabled).sort((a, b) => a.order - b.order);
  for (const rule of sorted) {
    if (rule.protocol !== 'any' && rule.protocol !== protocol) continue;
    if (!ipMatchesRule(srcIp, rule.src)) continue;
    if (!ipMatchesRule(dstIp, rule.dst)) continue;
    if (!portMatchesRule(port, rule.port)) continue;
    return { action: rule.action, matchedRule: rule };
  }
  return { action: 'allow' };
}

export function effectivePortState(
  env: VirtualEnvironment,
  host: VirtualHost,
  port: number,
  protocol: 'tcp' | 'udp' = 'tcp'
): 'open' | 'closed' | 'filtered' {
  const svc = host.services.find((s) => s.port === port && s.protocol === protocol);
  if (!svc) return 'closed';
  if (svc.state === 'closed') return 'closed';
  const fw = evaluateFirewall(env.firewallRules, env.attackerIp, host.ip, port, protocol);
  if (fw.action === 'deny') return 'filtered';
  return svc.state;
}

export function markHostDiscovered(state: SimulationState, envId: EnvironmentId, hostId: string): boolean {
  const env = state.environments[envId];
  const host = env.hosts.find((h) => h.id === hostId);
  if (!host) return false;
  const list = state.discoveredHostsByEnv[envId];
  const wasNew = !host.discovered;
  host.discovered = true;
  if (!list.includes(hostId)) list.push(hostId);
  return wasNew;
}

export function expandCidr24(cidrOrIp: string, env: VirtualEnvironment): VirtualHost[] {
  const clean = extractHostFromTarget(cidrOrIp);
  if (cidrOrIp.includes('/24')) {
    const prefix = clean.split('.').slice(0, 3).join('.') + '.';
    return env.hosts.filter((h) => h.ip.startsWith(prefix));
  }
  const single = findHostInEnv(env, clean);
  return single ? [single] : [];
}

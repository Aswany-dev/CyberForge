import { SimulationState } from '../types.js';
import { extractHostFromTarget, findHostAcrossEnvs } from '../network/topology.js';

export function resolveDns(state: SimulationState, query: string): {
  fqdn: string;
  ip: string;
  recordType: string;
  ttl: number;
  zone: string;
} | null {
  const clean = extractHostFromTarget(query);
  const match = findHostAcrossEnvs(state, clean);
  if (match) {
    return {
      fqdn: match.host.fqdn,
      ip: match.host.ip,
      recordType: 'A',
      ttl: 300,
      zone: match.env.domain,
    };
  }
  // Base domain lookups
  if (clean === 'meridian.sim') return { fqdn: 'meridian.sim', ip: '10.42.0.15', recordType: 'A', ttl: 300, zone: 'meridian.sim' };
  if (clean === 'nexbank.sim') return { fqdn: 'nexbank.sim', ip: '10.88.0.10', recordType: 'A', ttl: 300, zone: 'nexbank.sim' };
  if (clean === 'vulnshop.sim') return { fqdn: 'vulnshop.sim', ip: '10.55.0.10', recordType: 'A', ttl: 300, zone: 'vulnshop.sim' };
  if (clean === 'homenet.sim') return { fqdn: 'homenet.sim', ip: '192.168.100.1', recordType: 'A', ttl: 300, zone: 'homenet.sim' };
  return null;
}

export function formatWhois(domain: string): string {
  const clean = extractHostFromTarget(domain);
  const base = clean.includes('nexbank')
    ? { name: 'NexBank Virtual Banking (Synthetic Training Org)', net: '10.88.0.0/24', ns: 'ns1.nexbank.sim' }
    : clean.includes('vulnshop')
    ? { name: 'VulnShop Web Application Lab (Synthetic)', net: '10.55.0.0/24', ns: 'ns1.vulnshop.sim' }
    : clean.includes('homenet')
    ? { name: 'Personal Device Training Network (Synthetic)', net: '192.168.100.0/24', ns: 'router-home.sim' }
    : { name: 'Meridian Tech Corp (Synthetic Training Org)', net: '10.42.0.0/24', ns: 'dc01.meridian.sim' };

  return [
    `Domain Name: ${clean.toUpperCase()}`,
    `Registry Status: SIMULATED-INTERNAL-ONLY`,
    `Registrant Organization: ${base.name}`,
    `Allocated Virtual Range: ${base.net}`,
    `Name Server: ${base.ns}`,
    `Notice: Offline synthetic WHOIS record managed by CyberForge.`,
  ].join('\n');
}

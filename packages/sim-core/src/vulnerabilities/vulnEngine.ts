import { SimulationState, VulnerabilityRecord } from '../types.js';
import { isoNow, makeId } from '../utils/common.js';
import { emitSocEvent } from '../events/eventEngine.js';

export function discoverVulnerability(state: SimulationState, vulnId: string): VulnerabilityRecord | null {
  const v = state.vulnerabilities.find((x) => x.id === vulnId);
  if (!v) return null;
  if (v.status === 'open') {
    v.status = 'discovered';
    v.discoveredAt = isoNow();
  }
  return v;
}

export function validateVulnerability(state: SimulationState, vulnId: string): VulnerabilityRecord | null {
  const v = state.vulnerabilities.find((x) => x.id === vulnId);
  if (!v) return null;
  if (v.status !== 'remediated') {
    v.status = 'validated';
    v.discoveredAt = v.discoveredAt ?? isoNow();
  }
  return v;
}

export function remediateVulnerability(
  state: SimulationState,
  vulnId: string
): { ok: boolean; vuln?: VulnerabilityRecord; summary: string } {
  const v = state.vulnerabilities.find((x) => x.id === vulnId);
  if (!v) return { ok: false, summary: 'Vulnerability not found.' };
  if (v.status === 'remediated') return { ok: true, vuln: v, summary: 'Already remediated.' };

  const env = state.environments[v.envId];
  const host = env.hosts.find((h) => h.id === v.hostId);
  v.status = 'remediated';
  v.remediatedAt = isoNow();

  switch (v.remediationActionId) {
    case 'patch_sqli':
      env.sqliPatched = true;
      break;
    case 'patch_idor':
      env.idorPatched = true;
      break;
    case 'patch_xss':
      env.xssPatched = true;
      break;
    case 'patch_csrf':
      env.csrfPatched = true;
      break;
    case 'enable_security_headers':
      env.securityHeaders = {
        csp: true,
        hsts: true,
        xFrameOptions: true,
        xContentTypeOptions: true,
        referrerPolicy: true,
      };
      break;
    case 'disable_dev_endpoints':
      env.devEndpointDisabled = true;
      break;
    case 'enable_mfa':
      env.mfaEnabled = true;
      for (const c of state.databases.nexbank.customers) c.mfaEnabled = true;
      break;
    case 'harden_passwords':
      env.passwordPolicyStrong = true;
      env.mfaEnabled = true;
      for (const c of state.databases.nexbank.customers) {
        c.hashAlgo = 'bcrypt-sim';
        c.mfaEnabled = true;
        c.passwordHash = `$2b$12$SYNT.remediated.${c.id}`;
      }
      for (const h of state.hashes.filter((x) => x.envId === v.envId)) {
        h.algorithm = 'bcrypt-sim';
        h.salted = true;
        h.hash = `$2b$12$SYNT.upgraded.${h.account}`;
        h.policyNote = 'Remediated to salted adaptive bcrypt hash.';
      }
      break;
    case 'disable_anon_ftp':
      env.anonFtpDisabled = true;
      if (host) {
        const ftp = host.services.find((s) => s.port === 21);
        if (ftp) ftp.state = 'closed';
      }
      env.firewallRules.unshift({
        id: makeId('fw'),
        envId: env.id,
        order: 0,
        enabled: true,
        action: 'deny',
        direction: 'inbound',
        src: 'any',
        dst: '10.42.0.20',
        port: '21',
        protocol: 'tcp',
        comment: 'Auto-added remediation: block anonymous FTP',
      });
      break;
    case 'restrict_corp_db':
      env.firewallRules.unshift({
        id: makeId('fw'),
        envId: env.id,
        order: 0,
        enabled: true,
        action: 'deny',
        direction: 'inbound',
        src: '10.42.0.5',
        dst: '10.42.0.25',
        port: '5432',
        protocol: 'tcp',
        comment: 'Remediation: restrict PostgreSQL 5432 to web01 only',
      });
      break;
    case 'restrict_nexbank_db':
      env.firewallRules.unshift({
        id: makeId('fw'),
        envId: env.id,
        order: 0,
        enabled: true,
        action: 'deny',
        direction: 'inbound',
        src: '10.88.0.5',
        dst: '10.88.0.30',
        port: '3306',
        protocol: 'tcp',
        comment: 'Remediation: block direct MySQL access on customer DB',
      });
      break;
    case 'change_default_creds':
      env.defaultCredsChanged = true;
      break;
    case 'harden_wifi':
      for (const ap of env.wirelessAps) {
        if (ap.encryption !== 'WPA3-SAE' && ap.encryption !== 'WPA2-CCMP') {
          ap.encryption = 'WPA3-SAE';
        }
        ap.wpsEnabled = false;
        ap.remediated = true;
        ap.securityNotes = 'Hardened with strong encryption and WPS disabled.';
      }
      // Mark sibling wifi vulns remediated
      for (const other of state.vulnerabilities.filter((x) => x.envId === 'homenet' && x.remediationActionId === 'harden_wifi')) {
        other.status = 'remediated';
        other.remediatedAt = isoNow();
      }
      break;
    case 'disable_iot_telnet':
      if (host) {
        const telnet = host.services.find((s) => s.port === 23);
        if (telnet) telnet.state = 'closed';
      }
      env.firewallRules.unshift({
        id: makeId('fw'),
        envId: env.id,
        order: 0,
        enabled: true,
        action: 'deny',
        direction: 'inbound',
        src: 'any',
        dst: '192.168.100.20',
        port: '23',
        protocol: 'tcp',
        comment: 'Remediation: block cleartext Telnet on IoT camera',
      });
      break;
    case 'harden_mqtt':
      if (host) {
        const mqtt = host.services.find((s) => s.port === 1883);
        if (mqtt) {
          mqtt.port = 8883;
          mqtt.service = 'mqtts';
          mqtt.encrypted = true;
          mqtt.version = 'Mosquitto 2.0 (TLS)';
        }
      }
      break;
  }

  // Update host securityStatus dynamically based on remaining open vulns
  if (host) {
    const remaining = state.vulnerabilities.filter(
      (x) => x.envId === v.envId && x.hostId === host.id && x.status !== 'remediated'
    );
    if (remaining.length === 0) host.securityStatus = 'secure';
    else if (remaining.some((x) => x.severity === 'critical' || x.severity === 'high')) host.securityStatus = 'vulnerable';
    else host.securityStatus = 'warning';
  }

  emitSocEvent(state, {
    envId: v.envId,
    sourceIp: env.attackerIp,
    destIp: host?.ip ?? env.subnet,
    protocol: 'SYSTEM',
    hostId: v.hostId,
    category: 'defense',
    eventType: 'VULN_REMEDIATED',
    severity: 'info',
    summary: `Remediated: ${v.title}`,
    rawLog: `PATCH_APPLIED vuln=${v.id} host=${host?.fqdn ?? v.hostId} cwe=${v.cwe} action=${v.remediationActionId}`,
    suspicious: false,
  });

  state.attackChain.push({
    id: makeId('atk'),
    envId: v.envId,
    timestamp: isoNow(),
    stage: 'soc_detection',
    label: `Control Hardened: ${v.title}`,
    commandOrAction: `Remediate ${v.id}`,
    targetHost: host?.fqdn ?? v.hostId,
    whyItWorked: 'Defensive engineering closed the underlying weakness or restricted exposure.',
    evidenceCreated: `Audit record PATCH_APPLIED for ${v.cwe}`,
    howToPrevent: v.remediationSteps[0] ?? 'Maintain hardened baselines.',
    severity: 'info',
    blocked: true,
  });

  return { ok: true, vuln: v, summary: `Remediated ${v.title}. Virtual controls updated immediately.` };
}

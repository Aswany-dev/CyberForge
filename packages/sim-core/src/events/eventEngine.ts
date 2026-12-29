import {
  AttackStageEvent,
  DetectionRule,
  EnvironmentId,
  Severity,
  SocEvent,
  SimulationState,
} from '../types.js';
import { isoNow, makeId } from '../utils/common.js';

export function createDefaultDetectionRules(): DetectionRule[] {
  return [
    {
      id: 'rule-port-scan',
      name: 'Network Port Scan / Host Sweep',
      category: 'network',
      severity: 'medium',
      enabled: true,
      description: 'Detects active TCP/UDP port sweeps or ICMP discovery bursts from a single source IP.',
      matchEventTypes: ['PORT_SCAN', 'HOST_SWEEP'],
      threshold: 1,
      triggerCount: 0,
    },
    {
      id: 'rule-auth-fail',
      name: 'Repeated Authentication Failures',
      category: 'auth',
      severity: 'high',
      enabled: true,
      description: 'Flags failed login attempts or SSH brute-force activity against accounts.',
      matchEventTypes: ['AUTH_FAILURE', 'SSH_BRUTE_FORCE'],
      threshold: 1,
      triggerCount: 0,
    },
    {
      id: 'rule-sqli',
      name: 'SQL Injection Pattern Detected',
      category: 'database',
      severity: 'critical',
      enabled: true,
      description: 'Matches tautology, UNION SELECT, or SQLMap probes in HTTP query parameters and forms.',
      matchEventTypes: ['SQL_INJECTION_ATTEMPT', 'SQL_INJECTION_SUCCESS'],
      threshold: 1,
      triggerCount: 0,
    },
    {
      id: 'rule-dir-enum',
      name: 'Web Directory Brute-Force Burst',
      category: 'web',
      severity: 'medium',
      enabled: true,
      description: 'Detects automated directory enumeration tools such as gobuster or nikto scanning web paths.',
      matchEventTypes: ['DIR_ENUMERATION', 'VULN_SCAN'],
      threshold: 1,
      triggerCount: 0,
    },
    {
      id: 'rule-idor',
      name: 'IDOR Unauthorized Object Access',
      category: 'web',
      severity: 'high',
      enabled: true,
      description: 'Detects cross-account numeric identifier probes on REST API endpoints.',
      matchEventTypes: ['IDOR_ACCESS', 'ACCESS_CONTROL_VIOLATION'],
      threshold: 1,
      triggerCount: 0,
    },
    {
      id: 'rule-xss',
      name: 'Cross-Site Scripting Payload',
      category: 'web',
      severity: 'high',
      enabled: true,
      description: 'Flags script tags or event-handler payloads submitted to search or review forms.',
      matchEventTypes: ['XSS_ATTEMPT'],
      threshold: 1,
      triggerCount: 0,
    },
    {
      id: 'rule-dev-endpoint',
      name: 'Exposed Dev / Backup Endpoint Access',
      category: 'web',
      severity: 'high',
      enabled: true,
      description: 'Alerts when sensitive development, debug, or backup directories are requested.',
      matchEventTypes: ['DEV_ENDPOINT_ACCESS'],
      threshold: 1,
      triggerCount: 0,
    },
    {
      id: 'rule-db-probe',
      name: 'Direct Database Port Probe',
      category: 'database',
      severity: 'high',
      enabled: true,
      description: 'Flags unauthorized workstations probing TCP 3306 or 5432 directly.',
      matchEventTypes: ['DB_PORT_PROBE'],
      threshold: 1,
      triggerCount: 0,
    },
    {
      id: 'rule-perm-mod',
      name: 'Suspicious File / Permission Change',
      category: 'filesystem',
      severity: 'medium',
      enabled: true,
      description: 'Detects broad chmod/chown modifications or hidden staging files under /tmp.',
      matchEventTypes: ['PERMISSION_CHANGE', 'FILE_MODIFICATION'],
      threshold: 1,
      triggerCount: 0,
    },
    {
      id: 'rule-cleartext',
      name: 'Cleartext Protocol / Wireless Weakness',
      category: 'wireless',
      severity: 'medium',
      enabled: true,
      description: 'Alerts on anonymous FTP, Telnet, WEP/Open wireless discovery, or unencrypted MQTT traffic.',
      matchEventTypes: ['CLEARTEXT_ACCESS', 'WIRELESS_AUDIT'],
      threshold: 1,
      triggerCount: 0,
    },
    {
      id: 'rule-tamper',
      name: 'Evidence Preservation & Tampering Check',
      category: 'forensics',
      severity: 'critical',
      enabled: true,
      description: 'Tracks deletion attempts against logs or forensic evidence integrity checks.',
      matchEventTypes: ['EVIDENCE_TAMPERING', 'LOG_DELETION'],
      threshold: 1,
      triggerCount: 0,
    },
  ];
}

export function emitSocEvent(
  state: SimulationState,
  input: Omit<SocEvent, 'id' | 'timestamp' | 'matchedRuleId'>
): SocEvent {
  const event: SocEvent = {
    ...input,
    id: makeId('evt'),
    timestamp: isoNow(),
  };

  // Match detection rule
  if (input.suspicious) {
    const matched = state.detectionRules.find(
      (r) => r.enabled && r.matchEventTypes.includes(input.eventType)
    );
    if (matched) {
      event.matchedRuleId = matched.id;
      matched.triggerCount += 1;

      const existingAlert = state.socAlerts.find(
        (a) =>
          a.envId === input.envId &&
          a.ruleId === matched.id &&
          a.targetHostId === input.hostId &&
          a.status === 'new'
      );

      if (existingAlert) {
        existingAlert.count += 1;
        existingAlert.eventIds.push(event.id);
        existingAlert.updatedAt = event.timestamp;
      } else {
        const guidance = alertGuidance(input.eventType);
        state.socAlerts.unshift({
          id: makeId('alt'),
          envId: input.envId,
          ruleId: matched.id,
          ruleName: matched.name,
          severity: input.severity,
          status: 'new',
          title: `${matched.name} (${input.destIp})`,
          whySuspicious: guidance.why,
          recommendedAction: guidance.action,
          sourceIp: input.sourceIp,
          targetHostId: input.hostId,
          createdAt: event.timestamp,
          updatedAt: event.timestamp,
          eventIds: [event.id],
          count: 1,
        });
        if (state.socAlerts.length > 80) state.socAlerts.length = 80;
      }
    }
  }

  state.socEvents.unshift(event);
  if (state.socEvents.length > 200) state.socEvents.length = 200;
  return event;
}

export function pushAttackStage(
  state: SimulationState,
  envId: EnvironmentId,
  stage: AttackStageEvent['stage'],
  label: string,
  commandOrAction: string,
  targetHost: string,
  whyItWorked: string,
  evidenceCreated: string,
  howToPrevent: string,
  severity: Severity,
  blocked = false
): void {
  state.attackChain.push({
    id: makeId('atk'),
    envId,
    timestamp: isoNow(),
    stage,
    label,
    commandOrAction,
    targetHost,
    whyItWorked,
    evidenceCreated,
    howToPrevent,
    severity,
    blocked,
  });
  if (state.attackChain.length > 60) {
    state.attackChain = state.attackChain.slice(-60);
  }
}

function alertGuidance(eventType: string): { why: string; action: string } {
  switch (eventType) {
    case 'PORT_SCAN':
    case 'HOST_SWEEP':
      return {
        why: 'Multiple ports or hosts were probed sequentially from a single source IP, matching reconnaissance signatures.',
        action: 'Verify whether the source IP is an authorized scanner; apply segmentation and rate limiting if unauthorized.',
      };
    case 'SQL_INJECTION_ATTEMPT':
    case 'SQL_INJECTION_SUCCESS':
      return {
        why: 'Input contained SQL syntax operators (quotes, OR tautologies, or UNION SELECT) indicating query manipulation.',
        action: 'Switch immediately to parameterized queries, revoke excessive DB privileges, and audit affected synthetic records.',
      };
    case 'AUTH_FAILURE':
    case 'SSH_BRUTE_FORCE':
      return {
        why: 'Repeated invalid authentication attempts suggest password guessing or automated credential testing.',
        action: 'Enable account lockout/rate limiting, enforce MFA, and disable password-based SSH logins.',
      };
    case 'DIR_ENUMERATION':
    case 'VULN_SCAN':
      return {
        why: 'High frequency of requests to uncommon paths (/admin, /backup, .env) matches automated web scanners.',
        action: 'Remove exposed backup/debug files from web root and monitor WAF/rate-limit thresholds.',
      };
    case 'IDOR_ACCESS':
      return {
        why: 'Sequential account/user IDs were accessed without matching session ownership verification.',
        action: 'Implement strict server-side object authorization checks for every API endpoint.',
      };
    case 'XSS_ATTEMPT':
      return {
        why: 'HTML/script tokens were submitted inside user input fields capable of triggering client-side script execution.',
        action: 'Apply contextual HTML encoding, set HttpOnly cookies, and enforce a Content-Security-Policy.',
      };
    case 'DEV_ENDPOINT_ACCESS':
      return {
        why: 'Diagnostic or backup endpoint returned internal environment metadata that should never be exposed.',
        action: 'Disable debug routes in production and gate internal endpoints behind authenticated ACLs.',
      };
    case 'DB_PORT_PROBE':
      return {
        why: 'A non-application workstation opened a connection probe directly to a database service port (3306/5432).',
        action: 'Restrict database firewall rules so only authorized application servers can reach DB ports.',
      };
    case 'PERMISSION_CHANGE':
    case 'FILE_MODIFICATION':
      return {
        why: 'World-writable/executable permission shifts or hidden temp files often appear during misconfiguration or staging.',
        action: 'Review file integrity logs, restore least-privilege permissions, and inspect process trees.',
      };
    default:
      return {
        why: 'Observed event deviated from normal baseline security posture.',
        action: 'Investigate raw log entries, correlate source IP activity, and document findings.',
      };
  }
}

export function createInitialSocTelemetry(): { events: SocEvent[]; alerts: SimulationState['socAlerts'] } {
  const ts = isoNow();
  const events: SocEvent[] = [
    {
      id: 'evt-seed-1',
      envId: 'corporate',
      timestamp: ts,
      sourceIp: '10.42.0.30',
      destIp: '10.42.0.15',
      destPort: 22,
      protocol: 'SSH',
      hostId: 'corp-web',
      category: 'auth',
      eventType: 'SSH_BRUTE_FORCE',
      severity: 'high',
      summary: '4 failed SSH login attempts from ws-alice (10.42.0.30) to web01',
      rawLog: 'sshd[1821]: Failed password for invalid user admin from 10.42.0.30 port 49112 ssh2 (repeated 4x)',
      suspicious: true,
      matchedRuleId: 'rule-auth-fail',
    },
    {
      id: 'evt-seed-2',
      envId: 'corporate',
      timestamp: ts,
      sourceIp: '10.42.0.30',
      destIp: '10.42.0.20',
      destPort: 21,
      protocol: 'FTP',
      hostId: 'corp-files',
      category: 'network',
      eventType: 'CLEARTEXT_ACCESS',
      severity: 'medium',
      summary: 'Anonymous FTP session opened to files01.meridian.sim',
      rawLog: 'vsftpd[904]: OK LOGIN: Client "10.42.0.30" anon password "guest@"',
      suspicious: true,
      matchedRuleId: 'rule-cleartext',
    },
    {
      id: 'evt-seed-3',
      envId: 'nexbank',
      timestamp: ts,
      sourceIp: '10.88.0.10',
      destIp: '10.88.0.30',
      destPort: 3306,
      protocol: 'MYSQL',
      hostId: 'nb-db-cust',
      category: 'database',
      eventType: 'SYSTEM_AUDIT',
      severity: 'info',
      summary: 'Scheduled synthetic ledger integrity check completed',
      rawLog: 'nexbank-audit: ledger_checksum=OK records=6 mode=training',
      suspicious: false,
    },
  ];

  const alerts: SimulationState['socAlerts'] = [
    {
      id: 'alt-seed-1',
      envId: 'corporate',
      ruleId: 'rule-auth-fail',
      ruleName: 'Repeated Authentication Failures',
      severity: 'high',
      status: 'new',
      title: 'Repeated Authentication Failures (10.42.0.15)',
      whySuspicious: 'Multiple failed SSH login attempts originated from workstation ws-alice targeting web01.',
      recommendedAction: 'Inspect /var/log/auth.log, investigate ws-alice in Digital Forensics, and disable password SSH auth.',
      sourceIp: '10.42.0.30',
      targetHostId: 'corp-web',
      createdAt: ts,
      updatedAt: ts,
      eventIds: ['evt-seed-1'],
      count: 4,
    },
    {
      id: 'alt-seed-2',
      envId: 'corporate',
      ruleId: 'rule-cleartext',
      ruleName: 'Cleartext Protocol / Wireless Weakness',
      severity: 'medium',
      status: 'new',
      title: 'Anonymous FTP Session (10.42.0.20)',
      whySuspicious: 'Cleartext FTP access allows unencrypted file staging and anonymous browsing.',
      recommendedAction: 'Disable anonymous FTP and migrate file transfers to SFTP.',
      sourceIp: '10.42.0.30',
      targetHostId: 'corp-files',
      createdAt: ts,
      updatedAt: ts,
      eventIds: ['evt-seed-2'],
      count: 1,
    },
  ];
  return { events, alerts };
}

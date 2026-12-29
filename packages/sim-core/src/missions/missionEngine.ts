import { MissionDefinition, MissionProgress, MissionReport, SimulationState } from '../types.js';
import { MISSION_CATALOG } from './catalog.js';
import { isoNow } from '../utils/common.js';
import { awardXp } from '../progression/progression.js';

export function getMission(id: string): MissionDefinition | undefined {
  return MISSION_CATALOG.find((m) => m.id === id);
}

export function startMission(state: SimulationState, missionId: string): MissionProgress | null {
  const def = getMission(missionId);
  if (!def) return null;
  if (!state.progression.missionProgress[missionId]) {
    state.progression.missionProgress[missionId] = {
      missionId,
      status: 'in_progress',
      completedObjectiveIds: [],
      hintsRevealed: 0,
      startedAt: isoNow(),
    };
  } else if (state.progression.missionProgress[missionId].status === 'not_started') {
    state.progression.missionProgress[missionId].status = 'in_progress';
    state.progression.missionProgress[missionId].startedAt = isoNow();
  }
  state.activeEnvId = def.envId;
  evaluateAllMissions(state);
  return state.progression.missionProgress[missionId];
}

export function revealNextHint(state: SimulationState, missionId: string): string | null {
  const def = getMission(missionId);
  if (!def) return null;
  const prog = ensureProgress(state, missionId);
  if (prog.hintsRevealed < def.hints.length) {
    prog.hintsRevealed += 1;
  }
  return def.hints[prog.hintsRevealed - 1] ?? null;
}

function ensureProgress(state: SimulationState, missionId: string): MissionProgress {
  if (!state.progression.missionProgress[missionId]) {
    state.progression.missionProgress[missionId] = {
      missionId,
      status: 'in_progress',
      completedObjectiveIds: [],
      hintsRevealed: 0,
      startedAt: isoNow(),
    };
  }
  return state.progression.missionProgress[missionId];
}

export function evaluateAllMissions(state: SimulationState): void {
  const cmds = state.commandsHistoryGlobal.map((c) => c.toLowerCase());
  const hasCmd = (re: RegExp) => cmds.some((c) => re.test(c));
  const vulnDiscovered = (id: string) =>
    state.vulnerabilities.some((v) => v.id === id && v.status !== 'open');
  const envRemediatedCount = (envId: string) =>
    state.vulnerabilities.filter((v) => v.envId === envId && v.status === 'remediated').length;

  const evaluators: Record<string, boolean> = {
    // Mission 1
    'm1-o1': hasCmd(/^(ip\s|ifconfig)/),
    'm1-o2': state.discoveredHostsByEnv.corporate.length >= 5,
    'm1-o3': hasCmd(/nmap.*-sv.*10\.42\.0\.(20|25)/) || hasCmd(/nmap.*10\.42\.0\.(20|25)/),
    'm1-o4': vulnDiscovered('corp-v-ftp') || vulnDiscovered('corp-v-db'),
    'm1-o5': hasCmd(/^ufw\s+status/),
    'm1-o6': Boolean(state.progression.missionProgress['m1-network-assessment']?.userRecommendations),

    // Mission 2
    'm2-o1': hasCmd(/curl.*-i.*vulnshop/) || hasCmd(/nikto.*vulnshop/),
    'm2-o2': hasCmd(/gobuster.*vulnshop/) || vulnDiscovered('vs-v-backup'),
    'm2-o3': hasCmd(/burpsuite/) || state.capturedTraffic.some((t) => t.envId === 'vulnshop'),
    'm2-o4': vulnDiscovered('vs-v-sqli') || vulnDiscovered('vs-v-xss') || vulnDiscovered('vs-v-idor'),
    'm2-o5': envRemediatedCount('vulnshop') >= 1,
    'm2-o6': Boolean(state.progression.missionProgress['m2-vuln-web']?.userRecommendations),

    // Mission 3
    'm3-o1': state.discoveredHostsByEnv.nexbank.length >= 5,
    'm3-o2': vulnDiscovered('nb-v-dev') || hasCmd(/api\/dev\/debug/),
    'm3-o3': vulnDiscovered('nb-v-idor') || hasCmd(/api\/v1\/accounts\//),
    'm3-o4': vulnDiscovered('nb-v-sqli') || hasCmd(/sqlmap.*nexbank/),
    'm3-o5': (hasCmd(/john.*nexbank/) || hasCmd(/hashcat.*nexbank/)) && envRemediatedCount('nexbank') >= 1,
    'm3-o6': Boolean(state.progression.missionProgress['m3-nexbank-assessment']?.userRecommendations),

    // Mission 4
    'm4-o1': hasCmd(/cat.*corp_hashes/),
    'm4-o2': hasCmd(/^john\b/),
    'm4-o3': hasCmd(/^hashcat\b/),
    'm4-o4':
      state.vulnerabilities.some((v) => v.remediationActionId === 'harden_passwords' && v.status === 'remediated'),
    'm4-o5': Boolean(state.progression.missionProgress['m4-password-audit']?.userRecommendations),

    // Mission 5
    'm5-o1': hasCmd(/^(airodump-ng|iwlist)/),
    'm5-o2': state.discoveredHostsByEnv.homenet.length >= 4,
    'm5-o3': vulnDiscovered('hn-v-telnet') || hasCmd(/nmap.*192\.168\.100\.20/),
    'm5-o4':
      state.vulnerabilities.some((v) => v.envId === 'homenet' && v.remediationActionId === 'harden_wifi' && v.status === 'remediated'),
    'm5-o5': Boolean(state.progression.missionProgress['m5-wireless-lab']?.userRecommendations),

    // Mission 6
    'm6-o1': hasCmd(/grep.*auth\.log/) || hasCmd(/cat.*auth\.log/),
    'm6-o2': hasCmd(/^ps\b/),
    'm6-o3': hasCmd(/sha256sum.*cache_export/) || hasCmd(/sha256sum\b/),
    'm6-o4': (state.forensicCases['case-ws-alice']?.collectedEvidenceIds.length ?? 0) >= 3,
    'm6-o5': Boolean(state.forensicCases['case-ws-alice']?.report),
    'm6-o6': Boolean(state.progression.missionProgress['m6-digital-forensics']?.userRecommendations),

    // Mission 7
    'm7-o1': hasCmd(/wireshark.*packet_sample/) || hasCmd(/cat.*packet_sample/),
    'm7-o2': state.inspectedAlertsCount >= 2,
    'm7-o3': (state.forensicCases['case-meridian-breach']?.collectedEvidenceIds.length ?? 0) >= 3,
    'm7-o4': Boolean(state.forensicCases['case-meridian-breach']?.report),
    'm7-o5': envRemediatedCount('corporate') >= 2,
    'm7-o6': Boolean(state.progression.missionProgress['m7-advanced-incident']?.userRecommendations),
  };

  for (const def of MISSION_CATALOG) {
    const prog = state.progression.missionProgress[def.id];
    if (!prog) continue;
    for (const obj of def.objectives) {
      if (!prog.completedObjectiveIds.includes(obj.id) && evaluators[obj.id]) {
        prog.completedObjectiveIds.push(obj.id);
        awardXp(state, obj.xp, 'mission', `Objective Complete: ${obj.title}`, `Mission ${def.number}: ${def.title}`, missionSkill(def.id));
      }
    }
    if (prog.completedObjectiveIds.length === def.objectives.length && prog.status !== 'completed') {
      prog.status = 'completed';
      prog.completedAt = isoNow();
      prog.report = buildMissionReport(state, def, prog);
      awardXp(state, def.xpReward, 'mission', `Mission Completed: ${def.title}`, `Awarded professional completion report (${prog.report.score}/100).`, missionSkill(def.id));
    }
  }
}

export function submitMissionRecommendations(
  state: SimulationState,
  missionId: string,
  recommendations: string
): MissionReport | null {
  const def = getMission(missionId);
  if (!def) return null;
  const prog = ensureProgress(state, missionId);
  prog.userRecommendations = recommendations.trim();
  evaluateAllMissions(state);
  const report = buildMissionReport(state, def, prog);
  prog.report = report;
  if (prog.completedObjectiveIds.length === def.objectives.length && prog.status !== 'completed') {
    prog.status = 'completed';
    prog.completedAt = isoNow();
    awardXp(state, def.xpReward, 'mission', `Mission Completed: ${def.title}`, `Final assessment score: ${report.score}/100`, missionSkill(def.id));
  }
  return report;
}

function buildMissionReport(state: SimulationState, def: MissionDefinition, prog: MissionProgress): MissionReport {
  const text = (prog.userRecommendations ?? '').toLowerCase();
  const matched = def.keyRecommendationTerms.filter((t) => text.includes(t));
  const objRatio = prog.completedObjectiveIds.length / Math.max(1, def.objectives.length);
  const termScore = Math.min(25, Math.round((matched.length / Math.max(1, def.keyRecommendationTerms.length)) * 25));
  const hintPenalty = Math.min(10, prog.hintsRevealed * 2);
  const score = Math.max(0, Math.min(100, Math.round(objRatio * 75 + termScore - hintPenalty)));

  const envVulns = state.vulnerabilities
    .filter((v) => v.envId === def.envId && v.status !== 'open')
    .map((v) => `[${v.status.toUpperCase()}] ${v.title} (${v.cwe}, CVSS ${v.cvss})`);

  return {
    missionId: def.id,
    missionTitle: def.title,
    completedAt: isoNow(),
    score,
    objectivesCompleted: prog.completedObjectiveIds.length,
    totalObjectives: def.objectives.length,
    hintsUsed: prog.hintsRevealed,
    findingsSummary: envVulns.length > 0 ? envVulns : ['Baseline architecture reviewed inside isolated sandbox.'],
    userRecommendations: prog.userRecommendations ?? '',
    recommendedBestPractices: [
      'Apply least-privilege access across network ACLs, APIs, and database roles.',
      'Replace legacy cleartext protocols and unsalted hashes with TLS, Argon2id/bcrypt, and MFA.',
      'Verify remediation directly by re-running the original validation test.',
      'Maintain centralized append-only SIEM logs for detection and forensic reconstruction.',
    ],
    xpEarned: def.xpReward,
  };
}

function missionSkill(id: string) {
  switch (id) {
    case 'm1-network-assessment': return 'recon' as const;
    case 'm2-vuln-web': return 'web' as const;
    case 'm3-nexbank-assessment': return 'database' as const;
    case 'm4-password-audit': return 'authentication' as const;
    case 'm5-wireless-lab': return 'defense' as const;
    case 'm6-digital-forensics': return 'forensics' as const;
    default: return 'incident_response' as const;
  }
}

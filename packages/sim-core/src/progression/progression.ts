import {
  Achievement,
  CertificateRecord,
  DailyChallenge,
  SkillCategoryId,
  SkillNode,
  SimulationState,
  UserProgression,
} from '../types.js';
import { isoNow, makeId } from '../utils/common.js';

export const SKILL_DEFINITIONS: Omit<SkillNode, 'xp' | 'level' | 'completionPct'>[] = [
  {
    id: 'linux',
    name: 'Linux Fundamentals',
    description: 'Filesystem navigation, permissions, users, processes, and shell pipelines.',
    prerequisites: [],
    linkedLessonIds: ['l1-1', 'l1-2', 'l1-3', 'l1-4'],
    linkedMissionIds: [],
  },
  {
    id: 'networking',
    name: 'Networking',
    description: 'IPv4/IPv6, subnetting, TCP/UDP, DNS, routing, ports, and firewall filtering.',
    prerequisites: ['linux'],
    linkedLessonIds: ['l2-1', 'l2-2', 'l2-3', 'l2-4'],
    linkedMissionIds: ['m1-network-assessment'],
  },
  {
    id: 'recon',
    name: 'Reconnaissance',
    description: 'Host discovery, port scanning, service fingerprinting, and DNS enumeration.',
    prerequisites: ['networking'],
    linkedLessonIds: ['l3-1', 'l4-1', 'l4-2'],
    linkedMissionIds: ['m1-network-assessment'],
  },
  {
    id: 'web',
    name: 'Web Security',
    description: 'HTTP traffic, sessions, XSS, CSRF, IDOR, security headers, and API auditing.',
    prerequisites: ['networking'],
    linkedLessonIds: ['l5-1', 'l5-2', 'l5-3', 'l5-4'],
    linkedMissionIds: ['m2-vuln-web', 'm3-nexbank-assessment'],
  },
  {
    id: 'database',
    name: 'Database Security',
    description: 'SQL injection mechanics, parameterization, permissions, and database auditing.',
    prerequisites: ['web'],
    linkedLessonIds: ['l6-1', 'l6-2', 'l6-3'],
    linkedMissionIds: ['m3-nexbank-assessment'],
  },
  {
    id: 'authentication',
    name: 'Authentication',
    description: 'Hashing, salting, password policy auditing, MFA, and RBAC authorization.',
    prerequisites: ['linux', 'web'],
    linkedLessonIds: ['l7-1', 'l7-2', 'l7-3'],
    linkedMissionIds: ['m4-password-audit', 'm3-nexbank-assessment'],
  },
  {
    id: 'pentest',
    name: 'Penetration Testing',
    description: 'Structured assessment methodology, validation, wireless audits, and reporting.',
    prerequisites: ['recon', 'web', 'database'],
    linkedLessonIds: ['l3-2', 'l8-1'],
    linkedMissionIds: ['m3-nexbank-assessment', 'm5-wireless-lab'],
  },
  {
    id: 'forensics',
    name: 'Digital Forensics',
    description: 'Log inspection, MACB metadata, hashing, chain of custody, and timeline building.',
    prerequisites: ['linux'],
    linkedLessonIds: ['l8-2'],
    linkedMissionIds: ['m6-digital-forensics'],
  },
  {
    id: 'incident_response',
    name: 'Incident Response',
    description: 'Multi-host event correlation, containment, root-cause analysis, and reporting.',
    prerequisites: ['forensics', 'networking'],
    linkedLessonIds: ['l8-3'],
    linkedMissionIds: ['m7-advanced-incident'],
  },
  {
    id: 'defense',
    name: 'Defensive Security',
    description: 'Firewall hardening, SIEM detection engineering, patching, and secure defaults.',
    prerequisites: ['networking', 'web'],
    linkedLessonIds: ['l3-3', 'l8-4'],
    linkedMissionIds: ['m1-network-assessment', 'm5-wireless-lab'],
  },
];

export function createInitialAchievements(): Achievement[] {
  return [
    { id: 'ach-first-cmd', title: 'Terminal Initiated', description: 'Execute your first simulated command in the Kali Workspace.', category: 'Academy', xpBonus: 50, unlocked: false, progress: 0, target: 1 },
    { id: 'ach-cmd-25', title: 'Shell Operator', description: 'Execute 25 commands in the isolated simulation sandbox.', category: 'Academy', xpBonus: 100, unlocked: false, progress: 0, target: 25 },
    { id: 'ach-first-lesson', title: 'First Lesson Complete', description: 'Finish your first Learning Academy lesson with quiz and exercise.', category: 'Academy', xpBonus: 75, unlocked: false, progress: 0, target: 1 },
    { id: 'ach-5-lessons', title: 'Dedicated Student', description: 'Complete 5 Learning Academy lessons.', category: 'Academy', xpBonus: 150, unlocked: false, progress: 0, target: 5 },
    { id: 'ach-recon-5', title: 'Cartographer', description: 'Discover 5 or more virtual hosts across any CyberForge range.', category: 'Recon', xpBonus: 100, unlocked: false, progress: 0, target: 5 },
    { id: 'ach-nexbank-sqli', title: 'Query Inspector', description: 'Validate and understand SQL injection in a simulated target.', category: 'Web', xpBonus: 120, unlocked: false, progress: 0, target: 1 },
    { id: 'ach-first-patch', title: 'Blue Team Fixer', description: 'Remediate your first vulnerability and verify hardened behavior.', category: 'Defense', xpBonus: 125, unlocked: false, progress: 0, target: 1 },
    { id: 'ach-3-patches', title: 'Security Hardener', description: 'Remediate 3 vulnerabilities across virtual infrastructures.', category: 'Defense', xpBonus: 200, unlocked: false, progress: 0, target: 3 },
    { id: 'ach-soc-analyst', title: 'Alert Triager', description: 'Investigate or resolve a security alert inside the SOC console.', category: 'Defense', xpBonus: 100, unlocked: false, progress: 0, target: 1 },
    { id: 'ach-forensics-coc', title: 'Chain Keeper', description: 'Preserve 3 forensic evidence items with verified SHA-256 hashes.', category: 'Forensics', xpBonus: 150, unlocked: false, progress: 0, target: 3 },
    { id: 'ach-forensics-report', title: 'Incident Chronicler', description: 'Submit a graded Digital Forensics incident report.', category: 'Forensics', xpBonus: 175, unlocked: false, progress: 0, target: 1 },
    { id: 'ach-hash-audit', title: 'Hash Auditor', description: 'Analyze weak synthetic password hashes using john or hashcat.', category: 'Web', xpBonus: 100, unlocked: false, progress: 0, target: 1 },
    { id: 'ach-m1', title: 'Range Recon Certified', description: 'Complete Mission 1: First Network Assessment.', category: 'Missions', xpBonus: 150, unlocked: false, progress: 0, target: 1 },
    { id: 'ach-m3', title: 'NexBank Auditor', description: 'Complete Mission 3: NexBank Security Assessment.', category: 'Missions', xpBonus: 250, unlocked: false, progress: 0, target: 1 },
    { id: 'ach-m5', title: 'Wireless Guardian', description: 'Complete Mission 5: Wireless Security Lab.', category: 'Missions', xpBonus: 175, unlocked: false, progress: 0, target: 1 },
    { id: 'ach-m7', title: 'SOC Incident Commander', description: 'Complete Mission 7: Advanced Incident Investigation.', category: 'Missions', xpBonus: 300, unlocked: false, progress: 0, target: 1 },
    { id: 'ach-level-5', title: 'Field Specialist', description: 'Reach CyberForge Level 5.', category: 'Mastery', xpBonus: 250, unlocked: false, progress: 1, target: 5 },
    { id: 'ach-all-missions', title: 'Forge Master', description: 'Complete all 7 CyberForge missions.', category: 'Mastery', xpBonus: 500, unlocked: false, progress: 0, target: 7 },
  ];
}

export function createDailyChallenges(): DailyChallenge[] {
  return [
    {
      id: 'dc-1',
      title: 'Discover Corporate Hosts',
      description: 'Run a ping sweep across the Meridian subnet (10.42.0.0/24).',
      envId: 'corporate',
      suggestedCommand: 'nmap -sn 10.42.0.0/24',
      xpReward: 60,
      completed: false,
    },
    {
      id: 'dc-2',
      title: 'Inspect NexBank Security Headers',
      description: 'Check HTTP response headers returned by web.nexbank.sim.',
      envId: 'nexbank',
      suggestedCommand: 'curl -I http://web.nexbank.sim',
      xpReward: 60,
      completed: false,
    },
    {
      id: 'dc-3',
      title: 'Locate Suspicious Auth Failures',
      description: 'Search /var/log/auth.log for failed SSH attempts using grep.',
      envId: 'corporate',
      suggestedCommand: 'grep Failed /var/log/auth.log',
      xpReward: 50,
      completed: false,
    },
    {
      id: 'dc-4',
      title: 'Audit HomeNet Wireless Encryption',
      description: 'Scan simulated Wi-Fi access points in the Personal Device Lab.',
      envId: 'homenet',
      suggestedCommand: 'airodump-ng wlan0mon',
      xpReward: 70,
      completed: false,
    },
    {
      id: 'dc-5',
      title: 'Patch a Critical Weakness',
      description: 'Remediate any open vulnerability inside Virtual Labs or Network Explorer.',
      envId: 'nexbank',
      suggestedCommand: 'Open Virtual Labs → Remediate',
      xpReward: 80,
      completed: false,
    },
  ];
}

export function createInitialProgression(): UserProgression {
  const today = new Date();
  const dailyActivityMinutes: { date: string; minutes: number; xp: number }[] = [];
  for (let i = 6; i >= 0; i--) {
    const d = new Date(today.getTime() - i * 86400_000);
    dailyActivityMinutes.push({
      date: d.toISOString().slice(0, 10),
      minutes: 0,
      xp: 0,
    });
  }

  return {
    username: 'Analyst',
    rankTitle: 'Security Apprentice',
    totalXp: 0,
    level: 1,
    streakDays: 1,
    lastActiveDate: today.toISOString().slice(0, 10),
    learningMinutes: 0,
    commandsExecuted: 0,
    successfulCommands: 0,
    dailyActivityMinutes,
    lessonProgress: {},
    missionProgress: {},
    skillXp: {
      linux: 0,
      networking: 0,
      recon: 0,
      web: 0,
      database: 0,
      authentication: 0,
      pentest: 0,
      forensics: 0,
      incident_response: 0,
      defense: 0,
    },
    achievements: createInitialAchievements(),
    dailyChallenges: createDailyChallenges(),
    certificates: [],
    recentLabs: [{ envId: 'corporate', openedAt: isoNow() }],
    activityLog: [
      {
        id: 'act-init-1',
        timestamp: isoNow(),
        category: 'lesson',
        title: 'CyberForge Sandbox Initialized',
        detail: 'Isolated training range ready across Corporate, NexBank, HomeNet, and VulnShop.',
        xpDelta: 0,
      },
    ],
  };
}

export function rankForLevel(level: number): string {
  if (level >= 10) return 'Principal Cyber Architect';
  if (level >= 8) return 'Lead Security Researcher';
  if (level >= 6) return 'Senior Defense Analyst';
  if (level >= 4) return 'Penetration Testing Analyst';
  if (level >= 2) return 'Junior SOC Operator';
  return 'Security Apprentice';
}

export function awardXp(
  state: SimulationState,
  amount: number,
  category: UserProgression['activityLog'][number]['category'],
  title: string,
  detail: string,
  skill?: SkillCategoryId
): void {
  const prog = state.progression;
  prog.totalXp += amount;
  if (skill) prog.skillXp[skill] = (prog.skillXp[skill] ?? 0) + amount;
  prog.level = Math.max(1, Math.floor(prog.totalXp / 300) + 1);
  prog.rankTitle = rankForLevel(prog.level);

  const todayStr = new Date().toISOString().slice(0, 10);
  const bucket = prog.dailyActivityMinutes.find((d) => d.date === todayStr);
  if (bucket) {
    bucket.xp += amount;
    bucket.minutes += Math.max(1, Math.round(amount / 15));
  }
  prog.learningMinutes += Math.max(1, Math.round(amount / 20));
  prog.lastActiveDate = todayStr;

  prog.activityLog.unshift({
    id: makeId('act'),
    timestamp: isoNow(),
    category,
    title,
    detail,
    xpDelta: amount,
  });
  if (prog.activityLog.length > 60) prog.activityLog.length = 60;
}

export function evaluateAchievements(state: SimulationState): Achievement[] {
  const prog = state.progression;
  const newlyUnlocked: Achievement[] = [];

  const totalDiscovered = Object.values(state.discoveredHostsByEnv).reduce((sum, list) => sum + list.length, 0);
  const lessonsDone = Object.values(prog.lessonProgress).filter((l) => l.completed).length;
  const patchedCount = state.vulnerabilities.filter((v) => v.status === 'remediated').length;
  const completedMissions = Object.values(prog.missionProgress).filter((m) => m.status === 'completed').length;
  const evidenceCollected = Object.values(state.forensicCases).reduce((sum, c) => sum + c.collectedEvidenceIds.length, 0);
  const reportsDone = Object.values(state.forensicCases).filter((c) => Boolean(c.report)).length;
  const sqliFound = state.vulnerabilities.some((v) => v.remediationActionId === 'patch_sqli' && v.status !== 'open');
  const hashAudited = state.commandsHistoryGlobal.some((cmd) => cmd.startsWith('john') || cmd.startsWith('hashcat'));

  const checks: Record<string, number> = {
    'ach-first-cmd': prog.commandsExecuted,
    'ach-cmd-25': prog.commandsExecuted,
    'ach-first-lesson': lessonsDone,
    'ach-5-lessons': lessonsDone,
    'ach-recon-5': totalDiscovered,
    'ach-nexbank-sqli': sqliFound ? 1 : 0,
    'ach-first-patch': patchedCount,
    'ach-3-patches': patchedCount,
    'ach-soc-analyst': state.inspectedAlertsCount,
    'ach-forensics-coc': evidenceCollected,
    'ach-forensics-report': reportsDone,
    'ach-hash-audit': hashAudited ? 1 : 0,
    'ach-m1': prog.missionProgress['m1-network-assessment']?.status === 'completed' ? 1 : 0,
    'ach-m3': prog.missionProgress['m3-nexbank-assessment']?.status === 'completed' ? 1 : 0,
    'ach-m5': prog.missionProgress['m5-wireless-lab']?.status === 'completed' ? 1 : 0,
    'ach-m7': prog.missionProgress['m7-advanced-incident']?.status === 'completed' ? 1 : 0,
    'ach-level-5': prog.level,
    'ach-all-missions': completedMissions,
  };

  for (const ach of prog.achievements) {
    ach.progress = Math.min(ach.target, checks[ach.id] ?? ach.progress);
    if (!ach.unlocked && ach.progress >= ach.target) {
      ach.unlocked = true;
      ach.unlockedAt = isoNow();
      prog.totalXp += ach.xpBonus;
      const todayStr = new Date().toISOString().slice(0, 10);
      const bucket = prog.dailyActivityMinutes.find((d) => d.date === todayStr);
      if (bucket) bucket.xp += ach.xpBonus;
      prog.level = Math.max(1, Math.floor(prog.totalXp / 300) + 1);
      prog.rankTitle = rankForLevel(prog.level);
      newlyUnlocked.push(ach);
      prog.activityLog.unshift({
        id: makeId('act'),
        timestamp: isoNow(),
        category: 'achievement',
        title: `Achievement Unlocked: ${ach.title}`,
        detail: ach.description,
        xpDelta: ach.xpBonus,
      });
    }
  }

  // Evaluate daily challenges
  for (const dc of prog.dailyChallenges) {
    if (dc.completed) continue;
    let passed = false;
    if (dc.id === 'dc-1' && state.discoveredHostsByEnv.corporate.length >= 4) passed = true;
    if (dc.id === 'dc-2' && state.commandsHistoryGlobal.some((c) => c.includes('curl') && c.includes('nexbank'))) passed = true;
    if (dc.id === 'dc-3' && state.commandsHistoryGlobal.some((c) => c.includes('grep') && c.includes('auth.log'))) passed = true;
    if (dc.id === 'dc-4' && state.commandsHistoryGlobal.some((c) => c.includes('airodump-ng') || c.includes('iwlist'))) passed = true;
    if (dc.id === 'dc-5' && patchedCount >= 1) passed = true;
    if (passed) {
      dc.completed = true;
      dc.completedAt = isoNow();
      awardXp(state, dc.xpReward, 'defense', `Daily Challenge Complete: ${dc.title}`, dc.description);
    }
  }

  // Auto-issue certificates
  const ensureCert = (cert: Omit<CertificateRecord, 'issuedAt' | 'recipient' | 'verificationCode'>) => {
    if (prog.certificates.some((c) => c.id === cert.id)) return;
    prog.certificates.push({
      ...cert,
      issuedAt: isoNow(),
      recipient: state.settings.learnerName || prog.username,
      verificationCode: `CF-${cert.id.toUpperCase()}-${Math.abs(prog.totalXp * 37 + 9123).toString(16).toUpperCase().slice(0, 6)}`,
    });
  };
  if (lessonsDone >= 4) {
    ensureCert({ id: 'cert-academy-core', title: 'CyberForge Foundations Certificate', subtitle: 'Completed core Academy modules in Linux, Networking, and Security.', category: 'academy' });
  }
  if (prog.missionProgress['m3-nexbank-assessment']?.status === 'completed') {
    ensureCert({ id: 'cert-nexbank', title: 'NexBank Virtual Range Auditor', subtitle: 'Completed full-stack assessment of the synthetic NexBank infrastructure.', category: 'mission' });
  }
  if (reportsDone >= 1) {
    ensureCert({ id: 'cert-dfir', title: 'Digital Forensics Investigator', subtitle: 'Preserved chain of custody and submitted a graded forensic incident report.', category: 'forensics' });
  }
  if (completedMissions >= 7) {
    ensureCert({ id: 'cert-master', title: 'CyberForge Range Master', subtitle: 'Successfully completed all 7 interactive penetration-testing and defense missions.', category: 'range' });
  }

  return newlyUnlocked;
}

export function buildSkillTree(state: SimulationState): SkillNode[] {
  return SKILL_DEFINITIONS.map((def) => {
    const xp = state.progression.skillXp[def.id] ?? 0;
    const linkedDone = def.linkedLessonIds.filter((id) => state.progression.lessonProgress[id]?.completed).length;
    const missionDone = def.linkedMissionIds.filter((id) => state.progression.missionProgress[id]?.status === 'completed').length;
    const totalUnits = Math.max(1, def.linkedLessonIds.length + def.linkedMissionIds.length);
    const completionPct = Math.min(100, Math.round(((linkedDone + missionDone) / totalUnits) * 100));
    const level = Math.max(1, Math.floor(xp / 150) + 1);
    return {
      ...def,
      xp,
      level,
      completionPct,
    };
  });
}

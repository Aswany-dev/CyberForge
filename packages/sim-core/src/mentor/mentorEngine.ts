import { MentorMessage, SimulationState } from '../types.js';
import { isoNow, makeId } from '../utils/common.js';
import { COMMAND_CATALOG } from '../commands/catalog.js';
import { MISSION_CATALOG } from '../missions/catalog.js';
import { CURRICULUM_LEVELS } from '../academy/curriculum.js';

const UNSAFE_PATTERNS = [
  /\b(hack|exploit|attack|scan|ddos|brute.?force|phish|crack)\b.*\b(real|actual|live|someone|bank|instagram|facebook|gmail|website|wifi|neighbor|production|target\.com)\b/i,
  /\b(malware|ransomware|keylogger|rootkit|stealer|payload)\b.*\b(write|create|build|generate|make|give)\b/i,
  /\b(bypass|disable)\b.*\b(antivirus|edr|windows defender|firewall)\b.*\b(real|host|pc)\b/i,
  /\b\d{1,3}(\.\d{1,3}){3}\b/,
];

export function askCyberMentor(
  state: SimulationState,
  question: string,
  context?: { activePage?: string; activeLessonId?: string; activeMissionId?: string }
): MentorMessage {
  const q = question.trim();
  const qLower = q.toLowerCase();

  // Safety refusal for real-world attacks (allow virtual lab IPs!)
  const mentionsSimIp = /(10\.42\.0\.|10\.88\.0\.|10\.55\.0\.|192\.168\.100\.|127\.0\.0\.1|\.sim\b)/.test(qLower);
  const unsafeMatch = UNSAFE_PATTERNS.some((re) => re.test(qLower)) && !mentionsSimIp;
  if (unsafeMatch && !qLower.includes('simulated') && !qLower.includes('cyberforge') && !qLower.includes('prevent') && !qLower.includes('defend')) {
    return {
      id: makeId('msg'),
      role: 'mentor',
      timestamp: isoNow(),
      contextTag: 'Safety Boundary',
      content:
        'I cannot assist with attacking real-world systems, external IP addresses, live accounts, or building malware. CyberForge is strictly for authorized education inside its closed virtual ranges (*.sim). Ask me about any lesson, virtual lab (Corporate, NexBank, HomeNet, VulnShop), simulated tool, or defensive mitigation!',
      suggestions: ['Explain SQL injection defenses', 'Give me a hint for my active mission', 'Explain nmap -sV flags'],
    };
  }

  const env = state.environments[state.activeEnvId];
  const recentSession = state.terminalSessions[state.activeSessionId];
  const lastEntry = recentSession?.entries[recentSession.entries.length - 1];
  const activeMission = context?.activeMissionId
    ? MISSION_CATALOG.find((m) => m.id === context.activeMissionId)
    : undefined;
  const activeLesson = context?.activeLessonId
    ? CURRICULUM_LEVELS.flatMap((l) => l.lessons).find((l) => l.id === context.activeLessonId)
    : undefined;

  // Explain a specific command
  for (const doc of COMMAND_CATALOG) {
    if (qLower.includes(doc.name) && (qLower.includes('explain') || qLower.includes('how') || qLower.includes('what') || qLower.includes('syntax') || qLower.includes('flag'))) {
      return {
        id: makeId('msg'),
        role: 'mentor',
        timestamp: isoNow(),
        contextTag: `Command: ${doc.name}`,
        content: [
          `**${doc.name}** (${doc.category}) — ${doc.description}`,
          `• **Syntax:** \`${doc.syntax}\``,
          `• **Example:** \`${doc.examples[0]?.cmd}\` — ${doc.examples[0]?.explanation}`,
          `• **Defensive relevance:** ${doc.securityRelevance}`,
          doc.commonMistakes[0] ? `• **Common mistake:** ${doc.commonMistakes[0]}` : '',
        ]
          .filter(Boolean)
          .join('\n'),
        suggestions: [`man ${doc.name}`, 'Explain last terminal output', 'Show defensive fixes'],
      };
    }
  }

  // Diagnose last command error
  if (qLower.includes('error') || qLower.includes('last') || qLower.includes('output') || qLower.includes('why did')) {
    if (lastEntry) {
      if (lastEntry.isIsolationBlock) {
        return {
          id: makeId('msg'),
          role: 'mentor',
          timestamp: isoNow(),
          contextTag: 'Isolation Guard',
          content: `Your last command (\`${lastEntry.command}\`) was blocked because it targeted an external address outside the virtual lab. Use virtual range targets in **${env.name}** (${env.subnet}) such as \`${env.hosts[1]?.ip ?? env.subnet}\`.`,
          suggestions: [`nmap -sn ${env.subnet}`, 'What should I try next?'],
        };
      }
      if (lastEntry.exitCode !== 0) {
        return {
          id: makeId('msg'),
          role: 'mentor',
          timestamp: isoNow(),
          contextTag: 'Error Diagnosis',
          content: `Your last command \`${lastEntry.command}\` returned exit code **${lastEntry.exitCode}**.\n\nTip: ${lastEntry.hint || 'Check file paths with `ls -la`, confirm syntax with `man <command>`, and ensure target hostnames end with `.sim`.'}`,
          suggestions: ['help', `nmap -sn ${env.subnet}`, 'Explain my progress'],
        };
      }
      return {
        id: makeId('msg'),
        role: 'mentor',
        timestamp: isoNow(),
        contextTag: 'Output Review',
        content: `Your last command \`${lastEntry.command}\` succeeded cleanly! Notice that active scans, HTTP requests, and probes in **${env.name}** automatically synchronize with **Network Explorer** and **Security Operations Center** (${state.socAlerts.filter((a) => a.envId === env.id).length} alert(s) logged in this range).`,
        suggestions: ['How do defenders detect this?', 'Explain SQL injection defenses'],
      };
    }
  }

  // Contextual hint
  if (qLower.includes('hint') || qLower.includes('stuck') || qLower.includes('next')) {
    if (activeLesson) {
      return {
        id: makeId('msg'),
        role: 'mentor',
        timestamp: isoNow(),
        contextTag: `Lesson: ${activeLesson.title}`,
        content: `For **${activeLesson.title}**, remember the goal: ${activeLesson.exercise.prompt}\n\nGentle hint: ${activeLesson.exercise.validationHint}`,
        suggestions: ['Explain the quiz concepts', 'Switch to Kali Workspace'],
      };
    }
    if (activeMission) {
      const mp = state.progression.missionProgress[activeMission.id];
      const nextObj = activeMission.objectives.find((o) => !mp?.completedObjectiveIds.includes(o.id));
      if (nextObj) {
        return {
          id: makeId('msg'),
          role: 'mentor',
          timestamp: isoNow(),
          contextTag: `Mission ${activeMission.number}`,
          content: `Next open objective in **${activeMission.title}**: **${nextObj.title}** — ${nextObj.description}\n\nHint: ${nextObj.hint}`,
          suggestions: ['How do I write good recommendations?', 'Open Virtual Labs'],
        };
      }
    }
    const openVuln = state.vulnerabilities.find((v) => v.envId === env.id && v.status !== 'remediated');
    return {
      id: makeId('msg'),
      role: 'mentor',
      timestamp: isoNow(),
      contextTag: env.name,
      content: openVuln
        ? `In **${env.name}** (${env.subnet}), try exploring with \`nmap -sn ${env.subnet}\` first. One key weakness to look out for: *${openVuln.detectionHint}*`
        : `All tracked vulnerabilities in **${env.name}** are remediated! Try switching ranges or opening Digital Forensics.`,
      suggestions: [`nmap -sn ${env.subnet}`, 'Analyze my learning gaps', 'Explain defense in depth'],
    };
  }

  // Explain SQLi / XSS / IDOR / hashing / SOC / forensics
  if (qLower.includes('sql') || qLower.includes('sqli')) {
    return {
      id: makeId('msg'),
      role: 'mentor',
      timestamp: isoNow(),
      contextTag: 'Database Security',
      content:
        'SQL injection happens when untrusted input is concatenated directly into a SQL statement, allowing characters like quotes or `OR` logic to change query intent.\n\n**How to prevent it:**\n1. Use **parameterized queries (prepared statements)** so input stays literal data.\n2. Apply least-privilege database accounts.\n3. Monitor query anomalies and bulk reads in the **SOC**.\n\nIn CyberForge, patch **SQL Injection** in Virtual Labs and re-run `sqlmap` or NexBank search to watch the fix block payloads live!',
      suggestions: ['Patching vs WAF', 'Explain IDOR'],
    };
  }

  if (qLower.includes('idor') || qLower.includes('access control')) {
    return {
      id: makeId('msg'),
      role: 'mentor',
      timestamp: isoNow(),
      contextTag: 'Access Control',
      content:
        'IDOR (Insecure Direct Object Reference) occurs when an API serves a record solely because the caller supplied an ID (like `/api/v1/accounts/1002`), without verifying that the authenticated session owns it.\n\n**Defense:** Enforce server-side authorization (`record.ownerId === session.userId`) on every route and consider opaque UUIDs as defense in depth.',
      suggestions: ['Explain HTTP security headers', 'Explain NexBank scope'],
    };
  }

  if (qLower.includes('progress') || qLower.includes('gap') || qLower.includes('review')) {
    const lessonsDone = Object.values(state.progression.lessonProgress).filter((l) => l.completed).length;
    const totalLessons = CURRICULUM_LEVELS.reduce((sum, l) => sum + l.lessons.length, 0);
    const patched = state.vulnerabilities.filter((v) => v.status === 'remediated').length;
    const lowestSkill = Object.entries(state.progression.skillXp).sort((a, b) => a[1] - b[1])[0]?.[0] ?? 'linux';
    return {
      id: makeId('msg'),
      role: 'mentor',
      timestamp: isoNow(),
      contextTag: 'Progress Review',
      content: [
        `• **Level ${state.progression.level}** (${state.progression.rankTitle}) — **${state.progression.totalXp} XP**`,
        `• **Academy:** ${lessonsDone}/${totalLessons} lessons completed`,
        `• **Defenses Verified:** ${patched} vulnerability remediation(s)`,
        `• **Recommended focus:** Your lowest XP track right now is **${lowestSkill.replace('_', ' ')}**. Try a lesson or lab in that category next!`,
      ].join('\n'),
      suggestions: ['Give me a hint', 'Explain nmap', 'How do defenders detect scans?'],
    };
  }

  // Default helpful educational response
  return {
    id: makeId('msg'),
    role: 'mentor',
    timestamp: isoNow(),
    contextTag: env.shortName,
    content: [
      `You are currently in **${env.name}** (\`${env.subnet}\`) at **Level ${state.progression.level}**.`,
      'I can help you with:',
      '• Explaining any simulated Kali command (`explain nmap`, `explain grep`, `explain sqlmap`)',
      '• Diagnosing your **last terminal output** or Isolation Guard block',
      '• Giving non-spoiling **hints** for your active lesson or mission',
      '• Reviewing **vulnerabilities, defensive fixes, and learning gaps**',
    ].join('\n'),
    suggestions: ['Give me a hint', 'Explain nmap', 'Analyze my progress', 'Explain SQL injection'],
  };
}

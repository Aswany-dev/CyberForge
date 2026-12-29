import {
  CommandResult,
  DifficultyLevel,
  EnvironmentId,
  FirewallRule,
  ForensicReport,
  MentorMessage,
  MissionReport,
  SavedWorkspaceLayout,
  SimulationState,
  TerminalSessionState,
  UserSettings,
  AlertStatus,
} from './types.js';
import { clone, isoNow, makeId } from './utils/common.js';
import { createSeedProcesses, createSeedVfs } from './filesystem/seeds.js';
import { applyEnvironmentDifficulty, createEnvironments, createSeedHashes, createSeedVulnerabilities } from './network/environments.js';
import { createSeedDatabases, queryNexBankTransactions, searchVulnShopProducts } from './database/sqlSim.js';
import { simulateNexBankLogin, simulateVulnShopLogin } from './auth/authSim.js';
import { createDefaultDetectionRules, createInitialSocTelemetry, emitSocEvent, pushAttackStage } from './events/eventEngine.js';
import { createSeedForensicCases, collectEvidenceItem, hashEvidenceItem, submitForensicReport, toggleTimelineFlag } from './forensics/cases.js';
import { awardXp, createInitialProgression, evaluateAchievements } from './progression/progression.js';
import { dispatchCommand, getAutocompleteSuggestions, validateCommandSyntax } from './commands/registry.js';
import { remediateVulnerability } from './vulnerabilities/vulnEngine.js';
import { evaluateAllMissions, revealNextHint, startMission, submitMissionRecommendations } from './missions/missionEngine.js';
import { CYBERFORGE_VERSION } from './version.js';
import { CURRICULUM_LEVELS } from './academy/curriculum.js';
import { askCyberMentor } from './mentor/mentorEngine.js';
import { simulateHttpRequest } from './services/http.js';

export function createInitialSettings(): UserSettings {
  return {
    theme: 'dark',
    highContrast: false,
    reducedMotion: false,
    terminalFont: 'JetBrains Mono',
    terminalFontSize: 13,
    assistanceMode: 'guided',
    soundEnabled: false,
    showLineNumbers: false,
    defaultLayout: 'kali-nexbank',
    learnerName: 'Analyst',
  };
}

export function createTerminalSession(id: string, title: string, envId: EnvironmentId, host = 'kali'): TerminalSessionState {
  return {
    id,
    title,
    cwd: '/home/kali',
    user: 'kali',
    host,
    envId,
    history: [],
    entries: [
      {
        id: makeId('term'),
        timestamp: isoNow(),
        cwd: '/home/kali',
        command: '',
        output: [
          `CyberForge Kali Simulator v${CYBERFORGE_VERSION} — Isolated Offline Training Environment`,
          'Synthetic ranges ready: corporate | nexbank | homenet | vulnshop',
          'Type "help" for supported tools or "cat README.txt" to begin.',
        ].join('\n'),
        exitCode: 0,
      },
    ],
    msf: { active: false, module: null, rhosts: '', rport: '', target: '' },
    createdAt: isoNow(),
  };
}

export function createInitialSimulationState(): SimulationState {
  const { events, alerts } = createInitialSocTelemetry();
  const initialSession = createTerminalSession('term-1', 'Kali-1', 'corporate');
  return {
    version: 1,
    activeEnvId: 'corporate',
    activeSessionId: initialSession.id,
    environments: createEnvironments(),
    vfs: createSeedVfs(),
    processes: createSeedProcesses(),
    vulnerabilities: createSeedVulnerabilities(),
    capturedTraffic: [],
    socEvents: events,
    socAlerts: alerts,
    detectionRules: createDefaultDetectionRules(),
    attackChain: [
      {
        id: 'atk-seed-1',
        envId: 'corporate',
        timestamp: isoNow(),
        stage: 'attacker',
        label: 'Assessment Station Ready',
        commandOrAction: 'Workspace initialized',
        targetHost: 'kali.meridian.sim',
        whyItWorked: 'Authorized training workstation booted on isolated VLAN.',
        evidenceCreated: 'Initial session record logged',
        howToPrevent: 'Maintain strict segmentation between test and production environments.',
        severity: 'info',
      },
    ],
    databases: createSeedDatabases(),
    hashes: createSeedHashes(),
    terminalSessions: { [initialSession.id]: initialSession },
    forensicCases: createSeedForensicCases(),
    progression: createInitialProgression(),
    settings: createInitialSettings(),
    savedWorkspaces: [
      {
        id: 'ws-default-1',
        name: 'NexBank Assessment Layout',
        preset: 'kali-nexbank',
        envId: 'nexbank',
        splitRatio: 50,
        showAttackChain: true,
        createdAt: isoNow(),
      },
    ],
    mentorHistory: [
      {
        id: 'msg-welcome',
        role: 'mentor',
        content:
          'Welcome to **CyberForge**! I am your context-aware Cybersecurity Mentor. I track your active range, lesson, mission, and recent commands so I can give tailored hints, diagnose errors, and explain defensive controls—strictly inside our synthetic sandbox.',
        timestamp: isoNow(),
        contextTag: 'Mentor Ready',
        suggestions: ['Give me a hint', 'Explain nmap', 'Analyze my progress'],
      },
    ],
    discoveredHostsByEnv: {
      corporate: ['corp-kali', 'corp-rtr'],
      nexbank: ['nb-kali', 'nb-fw'],
      homenet: ['hn-kali', 'hn-router'],
      vulnshop: ['vs-kali', 'vs-gw'],
    },
    inspectedAlertsCount: 0,
    commandsHistoryGlobal: [],
    webAppState: {
      nexbankUser: null,
      vulnshopUser: null,
      lastSqlQuery: '',
      lastXssWarning: null,
      lastCsrfNote: null,
    },
  };
}

export class CyberForgeEngine {
  public state: SimulationState;

  constructor(initialState?: SimulationState) {
    this.state = initialState ? clone(initialState) : createInitialSimulationState();
  }

  public getState(): SimulationState {
    return this.state;
  }

  public switchEnvironment(envId: EnvironmentId): void {
    if (!this.state.environments[envId]) return;
    this.state.activeEnvId = envId;
    const recent = this.state.progression.recentLabs.filter((r) => r.envId !== envId);
    recent.unshift({ envId, openedAt: isoNow() });
    this.state.progression.recentLabs = recent.slice(0, 6);
    const active = this.state.terminalSessions[this.state.activeSessionId];
    if (active) active.envId = envId;
  }

  public setDifficulty(envId: EnvironmentId, difficulty: DifficultyLevel): void {
    const env = this.state.environments[envId];
    if (!env) return;
    applyEnvironmentDifficulty(env, difficulty);
    emitSocEvent(this.state, {
      envId,
      sourceIp: env.attackerIp,
      destIp: env.subnet,
      protocol: 'SYSTEM',
      hostId: env.hosts[0]?.id ?? envId,
      category: 'system',
      eventType: 'CONFIG_CHANGE',
      severity: 'info',
      summary: `Range difficulty changed to ${difficulty.toUpperCase()} for ${env.name}`,
      rawLog: `env_config env=${envId} difficulty=${difficulty}`,
      suspicious: false,
    });
  }

  public createSession(title?: string): TerminalSessionState {
    const num = Object.keys(this.state.terminalSessions).length + 1;
    const id = makeId('term-s');
    const sess = createTerminalSession(id, title || `Kali-${num}`, this.state.activeEnvId);
    this.state.terminalSessions[id] = sess;
    this.state.activeSessionId = id;
    return sess;
  }

  public deleteSession(sessionId: string): boolean {
    const keys = Object.keys(this.state.terminalSessions);
    if (keys.length <= 1 || !this.state.terminalSessions[sessionId]) return false;
    delete this.state.terminalSessions[sessionId];
    if (this.state.activeSessionId === sessionId) {
      this.state.activeSessionId = Object.keys(this.state.terminalSessions)[0];
    }
    return true;
  }

  public execCommand(sessionId: string, rawCommand: string): CommandResult {
    let session = this.state.terminalSessions[sessionId];
    if (!session) {
      session = Object.values(this.state.terminalSessions)[0] ?? this.createSession();
    }
    this.state.activeSessionId = session.id;
    const cmd = rawCommand.trim();
    if (!cmd) return { output: '', exitCode: 0 };

    const cwdBefore = session.cwd;
    const result = dispatchCommand(this.state, session, cmd);

    if (result.clearScreen) {
      session.entries = [];
    } else {
      session.entries.push({
        id: makeId('ent'),
        timestamp: isoNow(),
        cwd: cwdBefore,
        command: cmd,
        output: result.output,
        exitCode: result.exitCode,
        isError: result.exitCode !== 0 && !result.isIsolationBlock,
        isIsolationBlock: result.isIsolationBlock,
        hint: result.hint,
      });
      if (session.entries.length > 200) session.entries = session.entries.slice(-200);
    }

    session.history.push(cmd);
    if (session.history.length > 100) session.history.shift();
    this.state.commandsHistoryGlobal.push(cmd);
    this.state.progression.commandsExecuted += 1;
    if (result.exitCode === 0) {
      this.state.progression.successfulCommands += 1;
      if (this.state.progression.commandsExecuted <= 5) {
        awardXp(this.state, 10, 'terminal', `Executed: ${cmd}`, `Ran simulated command in ${this.state.environments[this.state.activeEnvId].shortName}`);
      }
    }

    // Automatically check active lesson exercises matching this command
    for (const level of CURRICULUM_LEVELS) {
      for (const lesson of level.lessons) {
        const re = new RegExp(lesson.exercise.matchRegex, 'i');
        if (re.test(cmd)) {
          const lp = this.ensureLessonProgress(lesson.id);
          if (!lp.exercisePassed) {
            lp.exercisePassed = true;
            awardXp(this.state, 20, 'lesson', `Exercise Passed: ${lesson.title}`, `Matched with command: ${cmd}`, lesson.skillCategory);
          }
          this.checkLessonCompletion(lesson.id);
        }
      }
    }

    evaluateAllMissions(this.state);
    evaluateAchievements(this.state);
    return result;
  }

  public autocomplete(sessionId: string, input: string): { suggestions: string[]; validation: ReturnType<typeof validateCommandSyntax> } {
    const session = this.state.terminalSessions[sessionId] ?? Object.values(this.state.terminalSessions)[0];
    return {
      suggestions: getAutocompleteSuggestions(this.state, session, input),
      validation: validateCommandSyntax(input),
    };
  }

  public addFirewallRule(envId: EnvironmentId, rule: Omit<FirewallRule, 'id' | 'envId' | 'order'>): FirewallRule {
    const env = this.state.environments[envId];
    const newRule: FirewallRule = {
      ...rule,
      id: makeId('fw'),
      envId,
      order: 0,
    };
    env.firewallRules.unshift(newRule);
    env.firewallRules.forEach((r, idx) => (r.order = idx + 1));
    emitSocEvent(this.state, {
      envId,
      sourceIp: env.attackerIp,
      destIp: rule.dst,
      protocol: rule.protocol.toUpperCase(),
      hostId: env.hosts[0]?.id ?? envId,
      category: 'defense',
      eventType: 'FIREWALL_RULE_ADDED',
      severity: 'info',
      summary: `Firewall rule added: ${rule.action.toUpperCase()} ${rule.src} → ${rule.dst}:${rule.port}`,
      rawLog: `fw_update action=${rule.action} dst=${rule.dst} port=${rule.port} comment="${rule.comment}"`,
      suspicious: false,
    });
    return newRule;
  }

  public toggleFirewallRule(envId: EnvironmentId, ruleId: string): boolean {
    const rule = this.state.environments[envId]?.firewallRules.find((r) => r.id === ruleId);
    if (!rule) return false;
    rule.enabled = !rule.enabled;
    return true;
  }

  public deleteFirewallRule(envId: EnvironmentId, ruleId: string): boolean {
    const env = this.state.environments[envId];
    if (!env) return false;
    const before = env.firewallRules.length;
    env.firewallRules = env.firewallRules.filter((r) => r.id !== ruleId);
    return env.firewallRules.length < before;
  }

  public applyRemediation(vulnId: string) {
    const res = remediateVulnerability(this.state, vulnId);
    if (res.ok && res.vuln) {
      awardXp(this.state, 60, 'defense', `Vulnerability Remediated`, res.vuln.title, 'defense');
      evaluateAllMissions(this.state);
      evaluateAchievements(this.state);
    }
    return res;
  }

  public nexbankAction(action: string, payload: Record<string, string>) {
    this.switchEnvironment('nexbank');
    if (action === 'login') {
      const res = simulateNexBankLogin(this.state, payload.email ?? '', payload.password ?? '');
      simulateHttpRequest(this.state, { method: 'POST', url: 'http://auth.nexbank.sim/api/login', requestBody: `email=${payload.email ?? ''}` });
      evaluateAllMissions(this.state);
      evaluateAchievements(this.state);
      return res;
    }
    if (action === 'logout') {
      this.state.webAppState.nexbankUser = null;
      return { ok: true, message: 'Signed out of NexBank synthetic session.' };
    }
    if (action === 'search_transactions') {
      const acct = this.state.webAppState.nexbankUser?.accountNumber ?? 'SYN-NB-1001';
      simulateHttpRequest(this.state, { method: 'GET', url: `http://web.nexbank.sim/api/transactions?q=${encodeURIComponent(payload.query ?? '')}` });
      const res = queryNexBankTransactions(this.state, payload.query ?? '', acct);
      evaluateAllMissions(this.state);
      evaluateAchievements(this.state);
      return res;
    }
    if (action === 'lookup_account') {
      const httpRes = simulateHttpRequest(this.state, { method: 'GET', url: `http://api.nexbank.sim/api/v1/accounts/${payload.id ?? '1001'}` });
      evaluateAllMissions(this.state);
      evaluateAchievements(this.state);
      return { status: httpRes.status, headers: httpRes.headers, body: httpRes.body, flags: httpRes.flags };
    }
    if (action === 'debug_endpoint') {
      const httpRes = simulateHttpRequest(this.state, { method: 'GET', url: 'http://api.nexbank.sim/api/dev/debug' });
      evaluateAllMissions(this.state);
      evaluateAchievements(this.state);
      return { status: httpRes.status, headers: httpRes.headers, body: httpRes.body, flags: httpRes.flags };
    }
    if (action === 'portal_view') {
      const env = this.state.environments.nexbank;
      const roleHeader = payload.role ?? 'customer';
      const httpRes = simulateHttpRequest(this.state, {
        method: 'GET',
        url: 'http://portal.nexbank.sim/admin',
        requestHeaders: { 'X-Simulated-Role': roleHeader },
      });
      if (!env.mfaEnabled && roleHeader === 'admin') {
        const v = this.state.vulnerabilities.find((x) => x.id === 'nb-v-rbac');
        if (v && v.status === 'open') v.status = 'discovered';
        emitSocEvent(this.state, {
          envId: 'nexbank',
          sourceIp: '10.88.0.5',
          destIp: '10.88.0.15',
          destPort: 8080,
          protocol: 'HTTP',
          hostId: 'nb-portal',
          category: 'auth',
          eventType: 'ACCESS_CONTROL_VIOLATION',
          severity: 'high',
          summary: 'Client-supplied role header accessed employee portal overview',
          rawLog: 'portal_rbac role_header=admin server_enforced=false',
          suspicious: true,
        });
        return {
          allowed: true,
          warning: 'Broken Access Control! The simulated portal trusted the client-side X-Simulated-Role header because MFA/RBAC enforcement is off.',
          employees: this.state.databases.nexbank.customers.map((c) => ({ name: c.name, role: c.role, hashAlgo: c.hashAlgo, mfaEnabled: c.mfaEnabled })),
          headers: httpRes.headers,
        };
      }
      return {
        allowed: env.mfaEnabled && this.state.webAppState.nexbankUser?.role === 'admin',
        warning: env.mfaEnabled ? 'Access denied: server-side RBAC + MFA blocked client role spoofing.' : 'Viewing customer-level portal.',
        employees: [],
        headers: httpRes.headers,
      };
    }
    return { error: 'Unknown NexBank action.' };
  }

  public vulnshopAction(action: string, payload: Record<string, string>) {
    this.switchEnvironment('vulnshop');
    if (action === 'login') {
      const res = simulateVulnShopLogin(this.state, payload.username ?? '', payload.password ?? '');
      simulateHttpRequest(this.state, { method: 'POST', url: 'http://app.vulnshop.sim/login', requestBody: `username=${payload.username ?? ''}` });
      evaluateAllMissions(this.state);
      evaluateAchievements(this.state);
      return res;
    }
    if (action === 'logout') {
      this.state.webAppState.vulnshopUser = null;
      return { ok: true };
    }
    if (action === 'search') {
      const q = payload.query ?? '';
      simulateHttpRequest(this.state, { method: 'GET', url: `http://app.vulnshop.sim/search?q=${encodeURIComponent(q)}` });
      const res = searchVulnShopProducts(this.state, q);
      evaluateAllMissions(this.state);
      evaluateAchievements(this.state);
      return res;
    }
    if (action === 'add_review') {
      const comment = payload.comment ?? '';
      const isXss = /<script|onerror=|onload=|javascript:/i.test(comment);
      const env = this.state.environments.vulnshop;
      if (isXss) {
        const v = this.state.vulnerabilities.find((x) => x.id === 'vs-v-xss');
        if (v && v.status === 'open') v.status = 'discovered';
        emitSocEvent(this.state, {
          envId: 'vulnshop',
          sourceIp: '10.55.0.5',
          destIp: '10.55.0.10',
          destPort: 80,
          protocol: 'HTTP',
          hostId: 'vs-app',
          category: 'web',
          eventType: 'XSS_ATTEMPT',
          severity: env.xssPatched ? 'low' : 'high',
          summary: env.xssPatched ? 'Stored XSS escaped safely' : 'Stored XSS payload submitted in product review',
          rawLog: `review_post encoded=${env.xssPatched} payload="${comment.slice(0, 80)}"`,
          suspicious: true,
        });
      }
      this.state.databases.vulnshop.reviews.unshift({
        id: Date.now(),
        productId: Number(payload.productId) || 1,
        author: this.state.webAppState.vulnshopUser?.username ?? 'guest_buyer',
        rating: 5,
        comment: env.xssPatched ? comment.replace(/</g, '&lt;').replace(/>/g, '&gt;') : comment,
        createdAt: isoNow(),
        containsXss: isXss && !env.xssPatched,
      });
      evaluateAllMissions(this.state);
      evaluateAchievements(this.state);
      return {
        ok: true,
        sandboxAlert: isXss && !env.xssPatched ? 'Stored XSS triggered (safely sandboxed — raw HTML is never executed).' : null,
      };
    }
    if (action === 'update_email') {
      const env = this.state.environments.vulnshop;
      const csrfToken = payload.csrfToken ?? '';
      if (!env.csrfPatched) {
        const v = this.state.vulnerabilities.find((x) => x.id === 'vs-v-csrf');
        if (v && v.status === 'open') v.status = 'discovered';
        this.state.webAppState.lastCsrfNote = 'Warning: Email updated WITHOUT an anti-CSRF token or SameSite=Strict cookie.';
        simulateHttpRequest(this.state, { method: 'POST', url: 'http://app.vulnshop.sim/account/email', requestBody: `email=${payload.email ?? ''}` });
        return { ok: true, csrfProtected: false, message: this.state.webAppState.lastCsrfNote };
      }
      if (!csrfToken) {
        return { ok: false, csrfProtected: true, message: '403 Forbidden: Missing anti-CSRF token (CSRF protection active).' };
      }
      return { ok: true, csrfProtected: true, message: 'Email updated safely with verified anti-CSRF token.' };
    }
    if (action === 'lookup_user') {
      const res = simulateHttpRequest(this.state, { method: 'GET', url: `http://app.vulnshop.sim/api/users/${payload.id ?? '1'}` });
      evaluateAllMissions(this.state);
      return { status: res.status, headers: res.headers, body: res.body, flags: res.flags };
    }
    return { error: 'Unknown VulnShop action.' };
  }

  private ensureLessonProgress(lessonId: string) {
    if (!this.state.progression.lessonProgress[lessonId]) {
      this.state.progression.lessonProgress[lessonId] = {
        lessonId,
        exercisePassed: false,
        quizAnswers: {},
        quizPassed: false,
        completed: false,
      };
    }
    return this.state.progression.lessonProgress[lessonId];
  }

  public submitLessonQuiz(lessonId: string, answers: Record<string, number>) {
    const lesson = CURRICULUM_LEVELS.flatMap((l) => l.lessons).find((l) => l.id === lessonId);
    if (!lesson) return null;
    const lp = this.ensureLessonProgress(lessonId);
    lp.quizAnswers = answers;
    const correctCount = lesson.quiz.filter((q) => answers[q.id] === q.correctIndex).length;
    const passed = correctCount === lesson.quiz.length;
    if (passed && !lp.quizPassed) {
      lp.quizPassed = true;
      awardXp(this.state, 25, 'lesson', `Quiz Passed: ${lesson.title}`, `Scored ${correctCount}/${lesson.quiz.length}`, lesson.skillCategory);
    }
    this.checkLessonCompletion(lessonId);
    evaluateAchievements(this.state);
    return { passed, correctCount, total: lesson.quiz.length, completed: lp.completed };
  }

  public completeLesson(lessonId: string) {
    const lesson = CURRICULUM_LEVELS.flatMap((l) => l.lessons).find((l) => l.id === lessonId);
    if (!lesson) return false;
    const lp = this.ensureLessonProgress(lessonId);
    if (!lp.completed) {
      lp.completed = true;
      lp.exercisePassed = true;
      lp.quizPassed = true;
      lp.completedAt = isoNow();
      awardXp(this.state, lesson.xpReward, 'lesson', `Lesson Completed: ${lesson.title}`, `Level ${lesson.levelNumber}`, lesson.skillCategory);
      evaluateAchievements(this.state);
    }
    return true;
  }

  private checkLessonCompletion(lessonId: string) {
    const lesson = CURRICULUM_LEVELS.flatMap((l) => l.lessons).find((l) => l.id === lessonId);
    if (!lesson) return;
    const lp = this.ensureLessonProgress(lessonId);
    if (lp.exercisePassed && lp.quizPassed && !lp.completed) {
      lp.completed = true;
      lp.completedAt = isoNow();
      awardXp(this.state, lesson.xpReward, 'lesson', `Lesson Completed: ${lesson.title}`, `Level ${lesson.levelNumber}`, lesson.skillCategory);
    }
  }

  public beginMission(missionId: string) {
    const mp = startMission(this.state, missionId);
    evaluateAchievements(this.state);
    return mp;
  }

  public getMissionHint(missionId: string) {
    return revealNextHint(this.state, missionId);
  }

  public submitMission(missionId: string, recommendations: string): MissionReport | null {
    const report = submitMissionRecommendations(this.state, missionId, recommendations);
    evaluateAchievements(this.state);
    return report;
  }

  public updateAlertStatus(alertId: string, status: AlertStatus, note?: string): boolean {
    const alert = this.state.socAlerts.find((a) => a.id === alertId);
    if (!alert) return false;
    if (alert.status === 'new' && status !== 'new') {
      this.state.inspectedAlertsCount += 1;
      awardXp(this.state, 20, 'soc', `SOC Alert Triaged`, `${alert.title} marked ${status}`, 'incident_response');
    }
    alert.status = status;
    alert.updatedAt = isoNow();
    if (note !== undefined) alert.analystNote = note;
    evaluateAllMissions(this.state);
    evaluateAchievements(this.state);
    return true;
  }

  public toggleRule(ruleId: string): boolean {
    const r = this.state.detectionRules.find((x) => x.id === ruleId);
    if (!r) return false;
    r.enabled = !r.enabled;
    return true;
  }

  public forensicCollect(caseId: string, evidenceId: string, note?: string) {
    const res = collectEvidenceItem(this.state, caseId, evidenceId, note);
    if (res.ok) {
      awardXp(this.state, 20, 'forensics', 'Evidence Preserved', `Collected ${evidenceId} into Chain of Custody`, 'forensics');
      evaluateAllMissions(this.state);
      evaluateAchievements(this.state);
    }
    return res;
  }

  public forensicHash(caseId: string, evidenceId: string) {
    return hashEvidenceItem(this.state, caseId, evidenceId);
  }

  public forensicToggleTimeline(caseId: string, entryId: string) {
    return toggleTimelineFlag(this.state, caseId, entryId);
  }

  public forensicSaveNotes(caseId: string, notes: string) {
    const c = this.state.forensicCases[caseId];
    if (!c) return false;
    c.notes = notes;
    return true;
  }

  public forensicSubmitReport(
    caseId: string,
    payload: {
      executiveSummary: string;
      rootCause: string;
      impactAssessment: string;
      containmentActions: string;
      preventionRecommendations: string;
    }
  ): ForensicReport | null {
    const report = submitForensicReport(this.state, caseId, payload);
    if (report) {
      const c = this.state.forensicCases[caseId];
      awardXp(this.state, c?.xpReward ?? 150, 'forensics', `Forensic Report Submitted`, `${report.caseTitle} (${report.score}/100)`, 'forensics');
      evaluateAllMissions(this.state);
      evaluateAchievements(this.state);
    }
    return report;
  }

  public mentorAsk(question: string, context?: { activePage?: string; activeLessonId?: string; activeMissionId?: string }): MentorMessage {
    const userMsg: MentorMessage = {
      id: makeId('msg-u'),
      role: 'user',
      content: question,
      timestamp: isoNow(),
    };
    const reply = askCyberMentor(this.state, question, context);
    this.state.mentorHistory.push(userMsg, reply);
    if (this.state.mentorHistory.length > 60) {
      this.state.mentorHistory = this.state.mentorHistory.slice(-60);
    }
    return reply;
  }

  public saveWorkspace(layout: Omit<SavedWorkspaceLayout, 'id' | 'createdAt'>): SavedWorkspaceLayout {
    const saved: SavedWorkspaceLayout = { ...layout, id: makeId('ws'), createdAt: isoNow() };
    this.state.savedWorkspaces.unshift(saved);
    return saved;
  }

  public deleteWorkspace(id: string): boolean {
    const before = this.state.savedWorkspaces.length;
    this.state.savedWorkspaces = this.state.savedWorkspaces.filter((w) => w.id !== id);
    return this.state.savedWorkspaces.length < before;
  }

  public updateSettings(patch: Partial<UserSettings>): UserSettings {
    this.state.settings = { ...this.state.settings, ...patch };
    if (patch.learnerName) {
      this.state.progression.username = patch.learnerName;
    }
    return this.state.settings;
  }

  public resetEnvironment(envId: EnvironmentId): void {
    const freshEnvs = createEnvironments();
    this.state.environments[envId] = freshEnvs[envId];
    const freshVulns = createSeedVulnerabilities().filter((v) => v.envId === envId);
    this.state.vulnerabilities = [
      ...this.state.vulnerabilities.filter((v) => v.envId !== envId),
      ...freshVulns,
    ];
    this.state.discoveredHostsByEnv[envId] = freshEnvs[envId].hosts.filter((h) => h.discovered).map((h) => h.id);
    if (envId === 'nexbank') this.state.webAppState.nexbankUser = null;
    if (envId === 'vulnshop') this.state.webAppState.vulnshopUser = null;
    pushAttackStage(this.state, envId, 'attacker', 'Environment Reset', `reset ${envId}`, freshEnvs[envId].subnet, 'Clean baseline restored.', 'Reset logged.', 'Maintain repeatable labs.', 'info');
  }

  public resetAllProgress(): void {
    const currentSettings = this.state.settings;
    this.state = createInitialSimulationState();
    this.state.settings = currentSettings;
    this.state.progression.username = currentSettings.learnerName;
  }
}

import { Router } from 'express';
import {
  COMMAND_CATALOG,
  CURRICULUM_LEVELS,
  CYBERFORGE_VERSION,
  KALI_TOOL_DOCS,
  MISSION_CATALOG,
  type AlertStatus,
  type DifficultyLevel,
  type EnvironmentId,
} from '@cyberforge/sim-core';
import type { StateManager } from '../stateManager.js';

export function createApiRouter(manager: StateManager): Router {
  const router = Router();
  const engine = manager.engine;

  router.get('/health', (_req, res) => {
    res.json({
      status: 'ok',
      service: 'CyberForge Simulation Server',
      version: CYBERFORGE_VERSION,
      isolation: 'strict-offline-sandbox',
      timestamp: new Date().toISOString(),
    });
  });

  router.get('/state', (_req, res) => {
    res.json(manager.getFullClientPayload());
  });

  router.get('/events', (req, res) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders();
    res.write(`event: connected\ndata: ${JSON.stringify({ ok: true })}\n\n`);
    manager.registerSse(res);
    const keepAlive = setInterval(() => {
      try {
        res.write(': heartbeat\n\n');
      } catch {
        clearInterval(keepAlive);
      }
    }, 25000);
    req.on('close', () => clearInterval(keepAlive));
  });

  // Command Reference & Academy Metadata
  router.get('/commands', (_req, res) => {
    res.json({ commands: COMMAND_CATALOG });
  });

  router.get('/academy', (_req, res) => {
    res.json({ levels: CURRICULUM_LEVELS, tools: KALI_TOOL_DOCS });
  });

  router.get('/missions', (_req, res) => {
    res.json({ missions: MISSION_CATALOG });
  });

  // Terminal
  router.post('/terminal/session', (req, res) => {
    const title = typeof req.body?.title === 'string' ? req.body.title : undefined;
    const session = engine.createSession(title);
    manager.persist('state_update');
    res.json({ session, state: manager.getMutationPayload().state });
  });

  router.delete('/terminal/session/:id', (req, res) => {
    const ok = engine.deleteSession(req.params.id);
    if (!ok) return res.status(400).json({ error: 'Cannot close the last remaining session.' });
    manager.persist('state_update');
    return res.json({ ok: true, state: manager.getMutationPayload().state });
  });

  router.post('/terminal/exec', (req, res) => {
    const { sessionId, command } = req.body ?? {};
    if (typeof command !== 'string') {
      return res.status(400).json({ error: 'command must be a string' });
    }
    const result = engine.execCommand(sessionId || engine.getState().activeSessionId, command);
    manager.persist('soc_event', { command, exitCode: result.exitCode });
    return res.json({
      result,
      ...manager.getMutationPayload(),
    });
  });

  router.post('/terminal/complete', (req, res) => {
    const { sessionId, input } = req.body ?? {};
    const out = engine.autocomplete(
      sessionId || engine.getState().activeSessionId,
      typeof input === 'string' ? input : ''
    );
    res.json(out);
  });

  // Environments & Firewall
  router.post('/environments/switch', (req, res) => {
    const envId = req.body?.envId as EnvironmentId;
    if (!['corporate', 'nexbank', 'homenet', 'vulnshop'].includes(envId)) {
      return res.status(400).json({ error: 'Invalid environment id' });
    }
    engine.switchEnvironment(envId);
    manager.persist('state_update');
    return res.json(manager.getMutationPayload());
  });

  router.post('/environments/difficulty', (req, res) => {
    const envId = req.body?.envId as EnvironmentId;
    const difficulty = req.body?.difficulty as DifficultyLevel;
    if (!['beginner', 'standard', 'hardened'].includes(difficulty)) {
      return res.status(400).json({ error: 'Invalid difficulty level' });
    }
    engine.setDifficulty(envId || engine.getState().activeEnvId, difficulty);
    manager.persist('state_update');
    return res.json(manager.getMutationPayload());
  });

  router.post('/environments/reset', (req, res) => {
    const envId = (req.body?.envId as EnvironmentId) || engine.getState().activeEnvId;
    engine.resetEnvironment(envId);
    manager.persist('state_update');
    res.json(manager.getMutationPayload());
  });

  router.post('/network/firewall', (req, res) => {
    const { action, envId, ruleId, rule } = req.body ?? {};
    const targetEnv = (envId as EnvironmentId) || engine.getState().activeEnvId;
    if (action === 'add' && rule) {
      engine.addFirewallRule(targetEnv, {
        enabled: true,
        action: rule.action === 'deny' ? 'deny' : 'allow',
        direction: rule.direction === 'outbound' ? 'outbound' : 'inbound',
        src: String(rule.src || 'any'),
        dst: String(rule.dst || 'any'),
        port: String(rule.port || 'any'),
        protocol: ['tcp', 'udp', 'icmp', 'any'].includes(rule.protocol) ? rule.protocol : 'tcp',
        comment: String(rule.comment || 'Custom virtual ACL rule'),
      });
    } else if (action === 'toggle' && ruleId) {
      engine.toggleFirewallRule(targetEnv, String(ruleId));
    } else if (action === 'delete' && ruleId) {
      engine.deleteFirewallRule(targetEnv, String(ruleId));
    } else {
      return res.status(400).json({ error: 'Invalid firewall action' });
    }
    manager.persist('state_update');
    return res.json(manager.getMutationPayload());
  });

  // Vulnerabilities
  router.post('/vulnerabilities/:id/remediate', (req, res) => {
    const result = engine.applyRemediation(req.params.id);
    if (!result.ok) return res.status(404).json(result);
    manager.persist('state_update', { remediated: req.params.id });
    return res.json({ result, ...manager.getMutationPayload() });
  });

  // Interactive Target Web Apps
  router.post('/webapp/nexbank/action', (req, res) => {
    const { action, payload } = req.body ?? {};
    const result = engine.nexbankAction(String(action || ''), payload ?? {});
    manager.persist('soc_event', { app: 'nexbank', action });
    res.json({ result, ...manager.getMutationPayload() });
  });

  router.post('/webapp/vulnshop/action', (req, res) => {
    const { action, payload } = req.body ?? {};
    const result = engine.vulnshopAction(String(action || ''), payload ?? {});
    manager.persist('soc_event', { app: 'vulnshop', action });
    res.json({ result, ...manager.getMutationPayload() });
  });

  // Academy
  router.post('/academy/lesson/:id/quiz', (req, res) => {
    const result = engine.submitLessonQuiz(req.params.id, req.body?.answers ?? {});
    if (!result) return res.status(404).json({ error: 'Lesson not found' });
    manager.persist('state_update');
    return res.json({ result, ...manager.getMutationPayload() });
  });

  router.post('/academy/lesson/:id/complete', (req, res) => {
    const ok = engine.completeLesson(req.params.id);
    if (!ok) return res.status(404).json({ error: 'Lesson not found' });
    manager.persist('state_update');
    return res.json(manager.getMutationPayload());
  });

  // Missions
  router.post('/missions/:id/start', (req, res) => {
    const mp = engine.beginMission(req.params.id);
    if (!mp) return res.status(404).json({ error: 'Mission not found' });
    manager.persist('mission_update', { missionId: req.params.id });
    return res.json({ missionProgress: mp, ...manager.getMutationPayload() });
  });

  router.post('/missions/:id/hint', (req, res) => {
    const hint = engine.getMissionHint(req.params.id);
    if (hint === null) return res.status(404).json({ error: 'Mission not found' });
    manager.persist('state_update');
    return res.json({ hint, ...manager.getMutationPayload() });
  });

  router.post('/missions/:id/submit', (req, res) => {
    const report = engine.submitMission(req.params.id, String(req.body?.recommendations || ''));
    if (!report) return res.status(404).json({ error: 'Mission not found' });
    manager.db.saveMissionReport(req.params.id, report as unknown as Record<string, unknown>, report.completedAt);
    manager.persist('mission_update', { missionId: req.params.id, completed: true });
    return res.json({ report, ...manager.getMutationPayload() });
  });

  // SOC
  router.post('/soc/alerts/:id/status', (req, res) => {
    const status = req.body?.status as AlertStatus;
    if (!['new', 'investigating', 'resolved', 'false_positive'].includes(status)) {
      return res.status(400).json({ error: 'Invalid alert status' });
    }
    const ok = engine.updateAlertStatus(req.params.id, status, req.body?.note);
    if (!ok) return res.status(404).json({ error: 'Alert not found' });
    manager.persist('soc_event');
    return res.json(manager.getMutationPayload());
  });

  router.post('/soc/rules/:id/toggle', (req, res) => {
    const ok = engine.toggleRule(req.params.id);
    if (!ok) return res.status(404).json({ error: 'Rule not found' });
    manager.persist('state_update');
    return res.json(manager.getMutationPayload());
  });

  // Digital Forensics
  router.post('/forensics/:caseId/collect', (req, res) => {
    const out = engine.forensicCollect(req.params.caseId, String(req.body?.evidenceId || ''), req.body?.note);
    if (!out.ok) return res.status(404).json(out);
    manager.persist('state_update');
    return res.json(manager.getMutationPayload());
  });

  router.post('/forensics/:caseId/hash', (req, res) => {
    const hashes = engine.forensicHash(req.params.caseId, String(req.body?.evidenceId || ''));
    if (!hashes) return res.status(404).json({ error: 'Evidence not found' });
    manager.persist('state_update');
    return res.json({ hashes, ...manager.getMutationPayload() });
  });

  router.post('/forensics/:caseId/timeline', (req, res) => {
    const ok = engine.forensicToggleTimeline(req.params.caseId, String(req.body?.entryId || ''));
    if (!ok) return res.status(404).json({ error: 'Timeline entry not found' });
    manager.persist('state_update');
    return res.json(manager.getMutationPayload());
  });

  router.post('/forensics/:caseId/notes', (req, res) => {
    const ok = engine.forensicSaveNotes(req.params.caseId, String(req.body?.notes || ''));
    if (!ok) return res.status(404).json({ error: 'Case not found' });
    manager.persist('state_update');
    return res.json(manager.getMutationPayload());
  });

  router.post('/forensics/:caseId/report', (req, res) => {
    const b = req.body ?? {};
    const report = engine.forensicSubmitReport(req.params.caseId, {
      executiveSummary: String(b.executiveSummary || ''),
      rootCause: String(b.rootCause || ''),
      impactAssessment: String(b.impactAssessment || ''),
      containmentActions: String(b.containmentActions || ''),
      preventionRecommendations: String(b.preventionRecommendations || ''),
    });
    if (!report) return res.status(404).json({ error: 'Case not found' });
    manager.db.saveForensicReport(req.params.caseId, report as unknown as Record<string, unknown>, report.score, report.submittedAt);
    manager.persist('state_update');
    return res.json({ report, ...manager.getMutationPayload() });
  });

  // AI Cybersecurity Mentor
  router.post('/mentor/ask', (req, res) => {
    const question = String(req.body?.question || '').trim();
    if (!question) return res.status(400).json({ error: 'Question cannot be empty' });
    const reply = engine.mentorAsk(question, req.body?.context);
    manager.persist('state_update');
    return res.json({ reply, ...manager.getMutationPayload() });
  });

  // Workspaces
  router.post('/workspaces/save', (req, res) => {
    const b = req.body ?? {};
    const saved = engine.saveWorkspace({
      name: String(b.name || 'Saved Layout'),
      preset: b.preset || 'kali-nexbank',
      envId: b.envId || engine.getState().activeEnvId,
      splitRatio: Number(b.splitRatio) || 50,
      showAttackChain: Boolean(b.showAttackChain),
    });
    manager.persist('state_update');
    res.json({ saved, ...manager.getMutationPayload() });
  });

  router.delete('/workspaces/:id', (req, res) => {
    engine.deleteWorkspace(req.params.id);
    manager.db.deleteWorkspace(req.params.id);
    manager.persist('state_update');
    res.json(manager.getMutationPayload());
  });

  // Settings & Progress
  router.post('/settings', (req, res) => {
    const settings = engine.updateSettings(req.body ?? {});
    manager.persist('state_update');
    res.json({ settings, ...manager.getMutationPayload() });
  });

  router.get('/progress/export', (_req, res) => {
    res.setHeader('Content-Disposition', 'attachment; filename="cyberforge-progress.json"');
    res.json({
      exportedAt: new Date().toISOString(),
      product: `CyberForge v${CYBERFORGE_VERSION}`,
      progression: engine.getState().progression,
      settings: engine.getState().settings,
    });
  });

  router.post('/progress/reset', (_req, res) => {
    manager.db.resetAuxiliaryTables();
    engine.resetAllProgress();
    manager.persist('state_update');
    res.json(manager.getMutationPayload());
  });

  return router;
}

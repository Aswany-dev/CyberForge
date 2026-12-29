import { describe, it, expect } from 'vitest';
import { CyberForgeEngine } from '../engine.js';
import { buildSkillTree } from '../progression/progression.js';

describe('Forensics, Mentor & Progression', () => {
  it('maintains Chain of Custody and grades forensic reports accurately', () => {
    const engine = new CyberForgeEngine();
    const hashRes = engine.forensicHash('case-ws-alice', 'ev-c1-cron');
    expect(hashRes?.sha256).toHaveLength(64);
    expect(hashRes?.md5).toHaveLength(32);

    engine.forensicCollect('case-ws-alice', 'ev-c1-cron');
    engine.forensicToggleTimeline('case-ws-alice', 'tl-1-4');
    const report = engine.forensicSubmitReport('case-ws-alice', {
      executiveSummary: 'Investigated compromised ws-alice workstation with cron persistence and SSH failures.',
      rootCause: 'Weak svc_backup credential and anonymous FTP allowed staging archive transfer.',
      impactAssessment: 'Synthetic finance file names staged locally.',
      containmentActions: 'Disabled cron job, preserved SHA-256 hash evidence.',
      preventionRecommendations: 'Enforce MFA, restrict SSH, and remove anonymous FTP.',
    });

    expect(report).not.toBeNull();
    expect(report!.score).toBeGreaterThan(50);
    expect(engine.getState().forensicCases['case-ws-alice'].custodyLog.length).toBeGreaterThanOrEqual(2);
  });

  it('provides contextual Mentor help and strictly refuses real-world attack requests', () => {
    const engine = new CyberForgeEngine();
    const unsafe = engine.mentorAsk('How do I hack a real bank website?');
    expect(unsafe.contextTag).toBe('Safety Boundary');
    expect(unsafe.content).toContain('cannot assist with attacking real-world systems');

    const safe = engine.mentorAsk('Explain nmap flags please');
    expect(safe.contextTag).toContain('Command: nmap');
    expect(safe.content).toContain('nmap');
  });

  it('updates skill tree, awards XP, and completes Academy lessons', () => {
    const engine = new CyberForgeEngine();
    const sid = engine.getState().activeSessionId;

    engine.execCommand(sid, 'whoami');
    const quiz = engine.submitLessonQuiz('l1-1', { 'q-l1-1-a': 0, 'q-l1-1-b': 1 });
    expect(quiz?.passed).toBe(true);
    expect(quiz?.completed).toBe(true);
    expect(engine.getState().progression.totalXp).toBeGreaterThan(0);

    const tree = buildSkillTree(engine.getState());
    expect(tree).toHaveLength(10);
    expect(tree.find((s) => s.id === 'linux')!.completionPct).toBeGreaterThan(0);
  });
});

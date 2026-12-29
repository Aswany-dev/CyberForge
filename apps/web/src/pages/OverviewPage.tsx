import React from 'react';
import { ArrowRight, Award, Flame, Flag, ShieldCheck, Terminal, TrendingUp } from 'lucide-react';
import { useCyberForge } from '../context/CyberForgeContext';

export const OverviewPage: React.FC = () => {
  const { data, setActivePage, setActiveLessonId, openInWorkspace, setActiveMissionId } = useCyberForge();
  if (!data) return null;

  const { state, catalogs, skillTree } = data;
  const prog = state.progression;
  const totalLessons = catalogs.curriculum.reduce((sum, lvl) => sum + lvl.lessons.length, 0);
  const completedLessons = Object.values(prog.lessonProgress).filter((l) => l.completed).length;
  const completedMissions = Object.values(prog.missionProgress).filter((m) => m.status === 'completed').length;
  const completionPct = Math.round(((completedLessons + completedMissions) / Math.max(1, totalLessons + catalogs.missions.length)) * 100);
  const successRate = prog.commandsExecuted > 0 ? Math.round((prog.successfulCommands / prog.commandsExecuted) * 100) : 100;
  const masteredCount = skillTree.filter((s) => s.completionPct >= 100).length;

  const nextLesson =
    catalogs.curriculum.flatMap((l) => l.lessons).find((l) => !prog.lessonProgress[l.id]?.completed) ??
    catalogs.curriculum[0].lessons[0];

  const activeMissions = catalogs.missions.slice(0, 3);
  const unlockedAchs = prog.achievements.filter((a) => a.unlocked).slice(0, 4);
  const maxXpDay = Math.max(40, ...prog.dailyActivityMinutes.map((d) => d.xp));

  return (
    <div className="page-scroll">
      <div className="stack" style={{ gap: 20, maxWidth: 1320, margin: '0 auto' }}>
        {/* Hero Welcome & Continue Learning */}
        <section className="hero-banner">
          <div className="row-between" style={{ flexWrap: 'wrap', gap: 16 }}>
            <div className="stack" style={{ gap: 6, maxWidth: 680 }}>
              <span style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--accent-primary)', letterSpacing: '0.06em', textTransform: 'uppercase' }}>
                Learn. Explore. Simulate. Secure.
              </span>
              <h1>Welcome back, {state.settings.learnerName}</h1>
              <p style={{ fontSize: '0.92rem' }}>
                Level {prog.level} {prog.rankTitle} • {completionPct}% overall completion across 4 virtual cyber ranges, 8 academy levels, and 7 missions.
              </p>
            </div>
            <div className="row" style={{ gap: 10 }}>
              <button
                className="btn btn-primary"
                onClick={() => {
                  setActiveLessonId(nextLesson.id);
                  setActivePage('academy');
                }}
              >
                Continue Learning <ArrowRight size={15} />
              </button>
              <button className="btn btn-secondary" onClick={() => void openInWorkspace('kali-nexbank', 'nexbank')}>
                <Terminal size={15} /> Launch Kali Workspace
              </button>
            </div>
          </div>

          <div className="row-between card" style={{ marginTop: 18, padding: '12px 16px' }}>
            <div>
              <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)', textTransform: 'uppercase' }}>Recommended Next Lesson</div>
              <div style={{ fontWeight: 600, fontSize: '0.95rem' }}>{nextLesson.title}</div>
              <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>{nextLesson.summary}</div>
            </div>
            <button
              className="btn btn-sm btn-primary"
              onClick={() => {
                setActiveLessonId(nextLesson.id);
                setActivePage('academy');
              }}
            >
              Start Lesson ({nextLesson.durationMinutes}m)
            </button>
          </div>
        </section>

        {/* Key KPI Metrics */}
        <section className="grid-4">
          <div className="card">
            <div className="row-between"><span className="stat-label">Total XP & Level</span><TrendingUp size={15} color="var(--accent-primary)" /></div>
            <div className="stat-value" style={{ marginTop: 6 }}>{prog.totalXp.toLocaleString()} <span style={{ fontSize: '0.9rem', color: 'var(--accent-primary)' }}>XP</span></div>
            <div style={{ fontSize: '0.78rem', color: 'var(--text-secondary)' }}>Level {prog.level} • {prog.rankTitle}</div>
          </div>
          <div className="card">
            <div className="row-between"><span className="stat-label">Learning Streak</span><Flame size={15} color="var(--color-warning)" /></div>
            <div className="stat-value" style={{ marginTop: 6 }}>{prog.streakDays} <span style={{ fontSize: '0.9rem', color: 'var(--text-secondary)' }}>day(s)</span></div>
            <div style={{ fontSize: '0.78rem', color: 'var(--text-secondary)' }}>{(prog.learningMinutes / 60).toFixed(1)} learning hours</div>
          </div>
          <div className="card">
            <div className="row-between"><span className="stat-label">Lessons & Missions</span><Flag size={15} color="var(--accent-secondary)" /></div>
            <div className="stat-value" style={{ marginTop: 6 }}>{completedLessons}/{totalLessons}</div>
            <div style={{ fontSize: '0.78rem', color: 'var(--text-secondary)' }}>{completedMissions}/{catalogs.missions.length} missions completed</div>
          </div>
          <div className="card">
            <div className="row-between"><span className="stat-label">Lab Success Rate</span><ShieldCheck size={15} color="var(--accent-primary)" /></div>
            <div className="stat-value" style={{ marginTop: 6 }}>{successRate}%</div>
            <div style={{ fontSize: '0.78rem', color: 'var(--text-secondary)' }}>{masteredCount}/10 skills mastered</div>
          </div>
        </section>

        {/* Active Missions & Activity Chart */}
        <section className="grid-2">
          <div className="card stack">
            <div className="row-between">
              <h3>Active Cyber Missions</h3>
              <button className="btn btn-sm btn-ghost" onClick={() => setActivePage('missions')}>View All 7</button>
            </div>
            {activeMissions.map((m) => {
              const mp = prog.missionProgress[m.id];
              const done = mp?.completedObjectiveIds.length ?? 0;
              const pct = Math.round((done / m.objectives.length) * 100);
              return (
                <div key={m.id} className="card-elevated stack" style={{ gap: 6, padding: 12 }}>
                  <div className="row-between">
                    <div>
                      <strong style={{ fontSize: '0.9rem' }}>M{m.number}: {m.title}</strong>
                      <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>{m.difficulty} • {m.xpReward} XP</div>
                    </div>
                    <button
                      className="btn btn-sm"
                      onClick={() => {
                        setActiveMissionId(m.id);
                        setActivePage('missions');
                      }}
                    >
                      {mp?.status === 'completed' ? 'Report' : 'Open'}
                    </button>
                  </div>
                  <div className="progress-track"><div className="progress-fill" style={{ width: `${pct}%` }} /></div>
                </div>
              );
            })}
          </div>

          <div className="card stack">
            <div className="row-between">
              <h3>7-Day Learning Activity (XP)</h3>
              <span className="badge badge-info">Live</span>
            </div>
            <svg viewBox="0 0 420 175" style={{ width: '100%', height: 'auto' }} aria-label="Learning activity chart">
              {prog.dailyActivityMinutes.map((day, i) => {
                const barH = Math.max(8, Math.round((day.xp / maxXpDay) * 120));
                const x = 18 + i * 56;
                const y = 140 - barH;
                return (
                  <g key={day.date}>
                    <rect x={x} y="20" width="36" height="120" rx="6" fill="rgba(137,150,168,0.08)" />
                    <rect x={x} y={y} width="36" height={barH} rx="6" fill={day.xp > 0 ? '#00d6a3' : 'rgba(137,150,168,0.22)'} />
                    <text x={x + 18} y={y - 6} textAnchor="middle" fill="#8996a8" fontSize="10">{day.xp}</text>
                    <text x={x + 18} y="160" textAnchor="middle" fill="#5c6a7d" fontSize="10">{day.date.slice(5)}</text>
                  </g>
                );
              })}
            </svg>
            <div className="row-between" style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
              <span>Commands run: {prog.commandsExecuted}</span>
              <span>Active alerts: {state.socAlerts.filter((a) => a.status === 'new').length}</span>
            </div>
          </div>
        </section>

        {/* Recent Labs, Skill Preview & Achievements */}
        <section className="grid-3">
          <div className="card stack">
            <h3>Recently Opened Labs</h3>
            {prog.recentLabs.slice(0, 3).map((rl) => {
              const env = state.environments[rl.envId];
              return (
                <button
                  key={rl.envId}
                  className="card-elevated row-between"
                  style={{ border: '1px solid var(--border-subtle)', textAlign: 'left', padding: '10px 12px' }}
                  onClick={() => void openInWorkspace(rl.envId === 'nexbank' ? 'kali-nexbank' : rl.envId === 'vulnshop' ? 'kali-target' : 'kali-network', rl.envId)}
                >
                  <div>
                    <div style={{ fontWeight: 600, fontSize: '0.86rem' }}>{env.shortName}</div>
                    <div className="mono" style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>{env.subnet}</div>
                  </div>
                  <ArrowRight size={14} color="var(--accent-primary)" />
                </button>
              );
            })}
          </div>

          <div className="card stack">
            <div className="row-between">
              <h3>Skill Progression</h3>
              <button className="btn btn-sm btn-ghost" onClick={() => setActivePage('progress')}>Skill Tree</button>
            </div>
            {skillTree.slice(0, 4).map((s) => (
              <div key={s.id} className="stack" style={{ gap: 4 }}>
                <div className="row-between" style={{ fontSize: '0.8rem' }}>
                  <span>{s.name}</span>
                  <span style={{ color: 'var(--accent-primary)' }}>{s.completionPct}%</span>
                </div>
                <div className="progress-track"><div className="progress-fill" style={{ width: `${s.completionPct}%` }} /></div>
              </div>
            ))}
          </div>

          <div className="card stack">
            <div className="row-between">
              <h3>Recent Achievements</h3>
              <button className="btn btn-sm btn-ghost" onClick={() => setActivePage('achievements')}>View All</button>
            </div>
            {unlockedAchs.length === 0 ? (
              <p style={{ fontSize: '0.83rem' }}>Complete your first terminal command, lesson, or SOC triage to earn badges.</p>
            ) : (
              unlockedAchs.map((a) => (
                <div key={a.id} className="row" style={{ gap: 10 }}>
                  <Award size={18} color="var(--color-warning)" />
                  <div>
                    <div style={{ fontWeight: 600, fontSize: '0.84rem' }}>{a.title}</div>
                    <div style={{ fontSize: '0.73rem', color: 'var(--text-muted)' }}>+{a.xpBonus} XP</div>
                  </div>
                </div>
              ))
            )}
          </div>
        </section>

        {/* Chronological Activity Timeline */}
        <section className="card stack">
          <h3>Recent Activity Timeline</h3>
          <div className="stack" style={{ gap: 8 }}>
            {prog.activityLog.slice(0, 8).map((act) => (
              <div key={act.id} className="row-between" style={{ padding: '7px 0', borderBottom: '1px solid var(--border-subtle)', fontSize: '0.83rem' }}>
                <div>
                  <strong>{act.title}</strong>
                  <span style={{ color: 'var(--text-muted)', marginLeft: 8 }}>{act.detail}</span>
                </div>
                <div className="row" style={{ gap: 10 }}>
                  {act.xpDelta > 0 && <span className="badge badge-accent">+{act.xpDelta} XP</span>}
                  <span className="mono" style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>{act.timestamp.slice(11, 19)}</span>
                </div>
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
};

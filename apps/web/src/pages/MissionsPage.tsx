import React, { useState } from 'react';
import { CheckCircle2, Lightbulb, Play, Terminal } from 'lucide-react';
import { useCyberForge } from '../context/CyberForgeContext';
import { api } from '../api';

export const MissionsPage: React.FC = () => {
  const { data, activeMissionId, setActiveMissionId, applyPayload, notify, openInWorkspace, setActiveForensicCaseId, setActivePage } = useCyberForge();
  const [recs, setRecs] = useState('');
  const [hintMsg, setHintMsg] = useState('');

  if (!data) return null;
  const missions = data.catalogs.missions;
  const current = missions.find((m) => m.id === activeMissionId) ?? missions[0];
  const prog = data.state.progression.missionProgress[current.id];

  return (
    <div className="page-scroll">
      <div className="stack" style={{ gap: 18, maxWidth: 1320, margin: '0 auto' }}>
        <div>
          <h1>Cyber Missions</h1>
          <p>Hands-on penetration-testing, wireless security, digital forensics, and multi-host incident response engagements.</p>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: '320px minmax(0, 1fr)', gap: 16, alignItems: 'start' }}>
          <div className="stack" style={{ gap: 8 }}>
            {missions.map((m) => {
              const mp = data.state.progression.missionProgress[m.id];
              const doneCount = mp?.completedObjectiveIds.length ?? 0;
              const isActive = m.id === current.id;
              return (
                <button
                  key={m.id}
                  className="card"
                  style={{ textAlign: 'left', padding: 12, borderColor: isActive ? 'var(--accent-primary)' : undefined }}
                  onClick={() => {
                    setActiveMissionId(m.id);
                    setHintMsg('');
                    setRecs(mp?.userRecommendations ?? '');
                  }}
                >
                  <div className="row-between" style={{ marginBottom: 4 }}>
                    <span className="badge badge-info">Mission {m.number}</span>
                    {mp?.status === 'completed' ? (
                      <span className="badge badge-accent">Completed</span>
                    ) : (
                      <span style={{ fontSize: '0.73rem', color: 'var(--text-muted)' }}>{doneCount}/{m.objectives.length}</span>
                    )}
                  </div>
                  <div style={{ fontWeight: 600, fontSize: '0.9rem' }}>{m.title}</div>
                  <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>{m.difficulty} • {m.estimatedMinutes}m • +{m.xpReward} XP</div>
                </button>
              );
            })}
          </div>

          <div className="stack" style={{ gap: 16 }}>
            <div className="card stack" style={{ gap: 12 }}>
              <div className="row-between" style={{ flexWrap: 'wrap', gap: 10 }}>
                <div>
                  <span className="badge badge-info">Mission {current.number} • {current.difficulty}</span>
                  <h2 style={{ marginTop: 6 }}>{current.title}</h2>
                </div>
                <div className="row">
                  <button
                    className="btn btn-sm"
                    onClick={async () => {
                      const res = await api.startMission(current.id);
                      applyPayload(res);
                      notify(`Mission ${current.number} active!`);
                    }}
                  >
                    <Play size={13} /> {prog ? 'Focus Mission' : 'Start Mission'}
                  </button>
                  <button
                    className="btn btn-sm btn-primary"
                    onClick={async () => {
                      const res = await api.startMission(current.id);
                      applyPayload(res);
                      await openInWorkspace(current.recommendedLayout, current.envId);
                    }}
                  >
                    <Terminal size={13} /> Open Workspace
                  </button>
                  {current.forensicCaseId && (
                    <button
                      className="btn btn-sm btn-secondary"
                      onClick={() => {
                        setActiveForensicCaseId(current.forensicCaseId!);
                        setActivePage('forensics');
                      }}
                    >
                      Open DFIR Case
                    </button>
                  )}
                </div>
              </div>

              <div className="card-elevated" style={{ fontSize: '0.87rem', lineHeight: 1.6 }}>
                <strong style={{ display: 'block', marginBottom: 4 }}>Scenario Story</strong>
                {current.story}
              </div>

              <p style={{ fontSize: '0.86rem' }}><strong>Briefing:</strong> {current.briefing}</p>

              <div className="row" style={{ flexWrap: 'wrap', gap: 6 }}>
                <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>Tools:</span>
                {current.availableTools.map((t) => <span key={t} className="badge badge-muted mono">{t}</span>)}
              </div>
            </div>

            {/* Objectives */}
            <div className="card stack" style={{ gap: 10 }}>
              <div className="row-between">
                <h3>Objectives ({prog?.completedObjectiveIds.length ?? 0}/{current.objectives.length})</h3>
                <button
                  className="btn btn-sm"
                  onClick={async () => {
                    const res = await api.missionHint(current.id);
                    applyPayload(res);
                    setHintMsg(res.hint);
                  }}
                >
                  <Lightbulb size={13} /> Reveal Next Hint
                </button>
              </div>
              {hintMsg && (
                <div className="card-elevated" style={{ borderColor: 'rgba(255,181,71,0.45)', fontSize: '0.82rem' }}>
                  <strong>Hint:</strong> {hintMsg}
                </div>
              )}
              {current.objectives.map((o) => {
                const done = prog?.completedObjectiveIds.includes(o.id);
                return (
                  <div key={o.id} className="card-elevated row-between" style={{ padding: '10px 12px', borderColor: done ? 'rgba(0,214,163,0.4)' : undefined }}>
                    <div className="row" style={{ gap: 10 }}>
                      <CheckCircle2 size={17} color={done ? 'var(--accent-primary)' : 'var(--text-muted)'} />
                      <div>
                        <div style={{ fontWeight: 600, fontSize: '0.87rem', color: done ? 'var(--accent-primary)' : 'var(--text-primary)' }}>{o.title}</div>
                        <div style={{ fontSize: '0.78rem', color: 'var(--text-secondary)' }}>{o.description}</div>
                      </div>
                    </div>
                    <span className="badge badge-muted">+{o.xp} XP</span>
                  </div>
                );
              })}
            </div>

            {/* Recommendations & Report */}
            <div className="card stack" style={{ gap: 10 }}>
              <h3>Security Assessment Recommendations</h3>
              <p style={{ fontSize: '0.83rem' }}>{current.recommendationPrompt}</p>
              <textarea
                className="textarea"
                value={recs}
                onChange={(e) => setRecs(e.target.value)}
                placeholder="Write concrete defensive recommendations, controls, and verification steps..."
              />
              <div>
                <button
                  className="btn btn-primary"
                  onClick={async () => {
                    const res = await api.submitMission(current.id, recs);
                    applyPayload(res);
                    notify(`Mission report generated! Score: ${String(res.report.score)}/100`);
                  }}
                >
                  Submit Recommendations & Generate Report
                </button>
              </div>
              {prog?.report && (
                <div className="card-elevated stack" style={{ gap: 8, borderColor: 'rgba(0,214,163,0.35)' }}>
                  <div className="row-between">
                    <h4>Completion Report — {prog.report.missionTitle}</h4>
                    <span className="badge badge-accent">Score: {prog.report.score}/100</span>
                  </div>
                  <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                    Objectives: {prog.report.objectivesCompleted}/{prog.report.totalObjectives} • Hints used: {prog.report.hintsUsed}
                  </div>
                  <div style={{ fontSize: '0.8rem' }}>
                    <strong>Findings:</strong>
                    {prog.report.findingsSummary.map((f) => <div key={f} className="mono" style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>• {f}</div>)}
                  </div>
                  <div style={{ fontSize: '0.8rem' }}>
                    <strong>Best Practices:</strong>
                    {prog.report.recommendedBestPractices.map((b) => <div key={b} style={{ color: 'var(--text-secondary)' }}>• {b}</div>)}
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

import React from 'react';
import type { AttackStageEvent } from '@cyberforge/sim-core';

const STAGES: { key: AttackStageEvent['stage']; label: string }[] = [
  { key: 'attacker', label: 'Attacker' },
  { key: 'network', label: 'Network' },
  { key: 'service', label: 'Service' },
  { key: 'vulnerability', label: 'Vulnerability' },
  { key: 'auth_db', label: 'Auth / DB' },
  { key: 'soc_detection', label: 'SOC Detection' },
];

export const AttackChainViz: React.FC<{ events: AttackStageEvent[] }> = ({ events }) => {
  const latest = events[events.length - 1];
  const reached = new Set(events.map((e) => e.stage));

  return (
    <div className="card" style={{ padding: '12px 16px' }}>
      <div className="row-between" style={{ marginBottom: 10 }}>
        <div className="row" style={{ gap: 8 }}>
          <span style={{ fontWeight: 600, fontSize: '0.86rem' }}>Simulated Attack Progression</span>
          <span className="badge badge-muted">{events.length} stage event(s)</span>
        </div>
        {latest && (
          <span className={`badge ${latest.blocked ? 'badge-accent' : latest.severity === 'critical' ? 'badge-critical' : 'badge-info'}`}>
            {latest.blocked ? 'NEUTRALIZED' : latest.label}
          </span>
        )}
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(6, minmax(0, 1fr))', gap: 8 }}>
        {STAGES.map((st, idx) => {
          const active = latest?.stage === st.key;
          const seen = reached.has(st.key);
          return (
            <div
              key={st.key}
              style={{
                padding: '7px 10px',
                borderRadius: 'var(--radius-sm)',
                border: `1px solid ${active ? 'var(--accent-primary)' : seen ? 'rgba(67,136,255,0.4)' : 'var(--border-subtle)'}`,
                background: active ? 'var(--accent-primary-dim)' : seen ? 'var(--accent-secondary-dim)' : 'var(--bg-canvas)',
                fontSize: '0.75rem',
              }}
            >
              <div style={{ color: 'var(--text-muted)', fontSize: '0.67rem' }}>STAGE {idx + 1}</div>
              <div style={{ fontWeight: 600, color: active ? 'var(--accent-primary)' : 'var(--text-primary)' }}>{st.label}</div>
            </div>
          );
        })}
      </div>

      {latest && (
        <div className="grid-3" style={{ marginTop: 10, fontSize: '0.77rem' }}>
          <div>
            <span style={{ color: 'var(--text-muted)' }}>Why it worked: </span>
            <span style={{ color: 'var(--text-secondary)' }}>{latest.whyItWorked}</span>
          </div>
          <div>
            <span style={{ color: 'var(--text-muted)' }}>Evidence created: </span>
            <span style={{ color: 'var(--text-secondary)' }}>{latest.evidenceCreated}</span>
          </div>
          <div>
            <span style={{ color: 'var(--text-muted)' }}>How to prevent: </span>
            <span style={{ color: 'var(--accent-primary)' }}>{latest.howToPrevent}</span>
          </div>
        </div>
      )}
    </div>
  );
};

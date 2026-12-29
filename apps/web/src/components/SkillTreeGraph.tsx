import React, { useState } from 'react';
import type { SkillNode } from '@cyberforge/sim-core';
import { useCyberForge } from '../context/CyberForgeContext';

export const SkillTreeGraph: React.FC<{ skills: SkillNode[] }> = ({ skills }) => {
  const { setActivePage, setActiveLessonId } = useCyberForge();
  const [selected, setSelected] = useState<SkillNode | null>(skills[0] ?? null);

  return (
    <div className="stack">
      <div className="grid-2" style={{ gap: 12 }}>
        {skills.map((skill) => {
          const isSel = selected?.id === skill.id;
          return (
            <button
              key={skill.id}
              type="button"
              onClick={() => setSelected(skill)}
              className="card"
              style={{
                textAlign: 'left',
                borderColor: isSel ? 'var(--accent-primary)' : undefined,
                padding: 14,
              }}
            >
              <div className="row-between" style={{ marginBottom: 6 }}>
                <strong style={{ fontSize: '0.92rem' }}>{skill.name}</strong>
                <span className="badge badge-accent">LVL {skill.level}</span>
              </div>
              <div className="progress-track" style={{ marginBottom: 6 }}>
                <div className="progress-fill" style={{ width: `${skill.completionPct}%` }} />
              </div>
              <div className="row-between" style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                <span>{skill.completionPct}% mastered</span>
                <span>{skill.xp} XP</span>
              </div>
            </button>
          );
        })}
      </div>

      {selected && (
        <div className="card-elevated stack" style={{ gap: 8 }}>
          <div className="row-between">
            <div>
              <h3>{selected.name}</h3>
              <p style={{ fontSize: '0.83rem' }}>{selected.description}</p>
            </div>
            <button
              className="btn btn-sm btn-primary"
              onClick={() => {
                if (selected.linkedLessonIds[0]) setActiveLessonId(selected.linkedLessonIds[0]);
                setActivePage('academy');
              }}
            >
              Open Lessons
            </button>
          </div>
          <div className="row" style={{ gap: 8, flexWrap: 'wrap', fontSize: '0.78rem' }}>
            <span style={{ color: 'var(--text-muted)' }}>Prerequisites:</span>
            {selected.prerequisites.length === 0 ? (
              <span className="badge badge-muted">None (Entry Track)</span>
            ) : (
              selected.prerequisites.map((p) => (
                <span key={p} className="badge badge-info">{p.replace('_', ' ')}</span>
              ))
            )}
          </div>
        </div>
      )}
    </div>
  );
};

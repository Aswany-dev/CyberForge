import React, { useState } from 'react';
import { Award, Lock } from 'lucide-react';
import { useCyberForge } from '../context/CyberForgeContext';

const CATEGORIES = ['All', 'Academy', 'Recon', 'Web', 'Defense', 'Forensics', 'Missions', 'Mastery'];

export const AchievementsPage: React.FC = () => {
  const { data } = useCyberForge();
  const [cat, setCat] = useState('All');

  if (!data) return null;
  const list = data.state.progression.achievements.filter((a) => cat === 'All' || a.category === cat);
  const unlockedCount = data.state.progression.achievements.filter((a) => a.unlocked).length;

  return (
    <div className="page-scroll">
      <div className="stack" style={{ gap: 18, maxWidth: 1320, margin: '0 auto' }}>
        <div className="row-between">
          <div>
            <h1>Achievements</h1>
            <p>{unlockedCount} of {data.state.progression.achievements.length} badges unlocked rewarding discovery, verification, defense, and forensics.</p>
          </div>
          <span className="badge badge-accent">{unlockedCount}/{data.state.progression.achievements.length} Unlocked</span>
        </div>

        <div className="row" style={{ flexWrap: 'wrap', gap: 6 }}>
          {CATEGORIES.map((c) => (
            <button key={c} className={`btn btn-sm ${cat === c ? 'btn-primary' : ''}`} onClick={() => setCat(c)}>
              {c}
            </button>
          ))}
        </div>

        <div className="grid-3">
          {list.map((a) => {
            const pct = Math.min(100, Math.round((a.progress / Math.max(1, a.target)) * 100));
            return (
              <div
                key={a.id}
                className="card stack"
                style={{
                  gap: 10,
                  borderColor: a.unlocked ? 'rgba(0,214,163,0.45)' : undefined,
                  opacity: a.unlocked ? 1 : 0.85,
                }}
              >
                <div className="row-between">
                  <div className="row" style={{ gap: 8 }}>
                    {a.unlocked ? <Award size={20} color="var(--color-warning)" /> : <Lock size={16} color="var(--text-muted)" />}
                    <span className="badge badge-muted">{a.category}</span>
                  </div>
                  <span className="badge badge-info">+{a.xpBonus} XP</span>
                </div>
                <div>
                  <strong style={{ fontSize: '0.95rem' }}>{a.title}</strong>
                  <p style={{ fontSize: '0.8rem', marginTop: 2 }}>{a.description}</p>
                </div>
                <div className="stack" style={{ gap: 4 }}>
                  <div className="progress-track"><div className="progress-fill" style={{ width: `${pct}%` }} /></div>
                  <div className="row-between" style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>
                    <span>{a.progress}/{a.target}</span>
                    <span>{a.unlocked ? 'Unlocked' : 'In Progress'}</span>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
};

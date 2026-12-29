import React, { useState } from 'react';
import { Bot, Send, X } from 'lucide-react';
import { useCyberForge } from '../context/CyberForgeContext';
import { api } from '../api';

export const MentorDrawer: React.FC = () => {
  const {
    data,
    mentorOpen,
    setMentorOpen,
    activePage,
    activeLessonId,
    activeMissionId,
    applyPayload,
  } = useCyberForge();
  const [input, setInput] = useState('');
  const [busy, setBusy] = useState(false);

  if (!mentorOpen || !data) return null;

  const send = async (text?: string) => {
    const q = (text ?? input).trim();
    if (!q || busy) return;
    setBusy(true);
    try {
      const updated = await api.askMentor(q, {
        activePage,
        activeLessonId: activeLessonId ?? undefined,
        activeMissionId: activeMissionId ?? undefined,
      });
      applyPayload(updated);
      setInput('');
    } finally {
      setBusy(false);
    }
  };

  return (
    <aside className="drawer" aria-label="AI Cybersecurity Mentor">
      <div className="row-between" style={{ padding: '14px 16px', borderBottom: '1px solid var(--border-subtle)' }}>
        <div className="row">
          <Bot size={18} color="var(--accent-primary)" />
          <div>
            <div style={{ fontWeight: 600, fontSize: '0.92rem' }}>AI Cybersecurity Mentor</div>
            <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>
              Context: {data.state.environments[data.state.activeEnvId].shortName} • {activePage}
            </div>
          </div>
        </div>
        <button className="icon-btn" onClick={() => setMentorOpen(false)} aria-label="Close mentor">
          <X size={16} />
        </button>
      </div>

      <div className="stack" style={{ flex: 1, overflowY: 'auto', padding: 14 }}>
        {data.state.mentorHistory.map((m) => (
          <div
            key={m.id}
            className={m.role === 'user' ? 'card' : 'card-elevated'}
            style={{
              padding: '10px 12px',
              alignSelf: m.role === 'user' ? 'flex-end' : 'stretch',
              maxWidth: m.role === 'user' ? '88%' : '100%',
              borderColor:
                m.contextTag === 'Safety Boundary'
                  ? 'rgba(255,83,100,0.4)'
                  : m.role === 'user'
                  ? 'rgba(67,136,255,0.35)'
                  : undefined,
            }}
          >
            <div className="row-between" style={{ marginBottom: 4 }}>
              <span style={{ fontSize: '0.7rem', fontWeight: 600, color: m.role === 'user' ? 'var(--accent-secondary)' : 'var(--accent-primary)' }}>
                {m.role === 'user' ? 'YOU' : 'MENTOR'}
              </span>
              {m.contextTag && <span className="badge badge-muted">{m.contextTag}</span>}
            </div>
            <div style={{ fontSize: '0.83rem', whiteSpace: 'pre-wrap', lineHeight: 1.5, color: 'var(--text-primary)' }}>
              {m.content}
            </div>
            {m.suggestions && m.suggestions.length > 0 && (
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginTop: 8 }}>
                {m.suggestions.map((s) => (
                  <button key={s} className="btn btn-sm" onClick={() => void send(s)} style={{ fontSize: '0.72rem', padding: '3px 8px' }}>
                    {s}
                  </button>
                ))}
              </div>
            )}
          </div>
        ))}
      </div>

      <form
        onSubmit={(e) => {
          e.preventDefault();
          void send();
        }}
        className="row"
        style={{ padding: 12, borderTop: '1px solid var(--border-subtle)' }}
      >
        <input
          className="input"
          placeholder="Ask for a hint, command syntax, or defense..."
          value={input}
          onChange={(e) => setInput(e.target.value)}
        />
        <button className="btn btn-primary" type="submit" disabled={busy} aria-label="Send message">
          <Send size={15} />
        </button>
      </form>
    </aside>
  );
};

import React, { useMemo, useState } from 'react';
import { Search, X } from 'lucide-react';
import { useCyberForge } from '../context/CyberForgeContext';

export const CommandRefModal: React.FC = () => {
  const { cmdRefOpen, setCmdRefOpen, commands } = useCyberForge();
  const [query, setQuery] = useState('');
  const [selectedName, setSelectedName] = useState<string>('nmap');

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return commands.filter(
      (c) =>
        !q ||
        c.name.toLowerCase().includes(q) ||
        c.category.toLowerCase().includes(q) ||
        c.description.toLowerCase().includes(q)
    );
  }, [commands, query]);

  if (!cmdRefOpen) return null;
  const selected = commands.find((c) => c.name === selectedName) ?? filtered[0] ?? commands[0];

  return (
    <div className="overlay" onClick={() => setCmdRefOpen(false)}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <div className="row-between" style={{ padding: '14px 18px', borderBottom: '1px solid var(--border-subtle)' }}>
          <div>
            <h2>Command Reference</h2>
            <p style={{ fontSize: '0.8rem' }}>{commands.length} simulated Linux & cybersecurity utilities</p>
          </div>
          <button className="icon-btn" onClick={() => setCmdRefOpen(false)} aria-label="Close">
            <X size={18} />
          </button>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: '240px 1fr', flex: 1, minHeight: 0, overflow: 'hidden' }}>
          <div style={{ borderRight: '1px solid var(--border-subtle)', display: 'flex', flexDirection: 'column', overflow: 'hidden' }}>
            <div style={{ padding: 10, borderBottom: '1px solid var(--border-subtle)' }}>
              <div className="row" style={{ gap: 6 }}>
                <Search size={14} color="var(--text-muted)" />
                <input
                  className="input"
                  placeholder="Search commands..."
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  style={{ padding: '5px 8px', fontSize: '0.82rem' }}
                />
              </div>
            </div>
            <div style={{ overflowY: 'auto', padding: 6 }}>
              {filtered.map((c) => (
                <button
                  key={c.name}
                  className={`nav-item ${selected?.name === c.name ? 'active' : ''}`}
                  style={{ padding: '6px 10px' }}
                  onClick={() => setSelectedName(c.name)}
                >
                  <span className="mono" style={{ fontWeight: 600 }}>{c.name}</span>
                </button>
              ))}
            </div>
          </div>

          {selected && (
            <div style={{ overflowY: 'auto', padding: 18 }} className="stack">
              <div className="row-between">
                <div>
                  <h2 className="mono" style={{ color: 'var(--accent-primary)' }}>{selected.name}</h2>
                  <p>{selected.description}</p>
                </div>
                <span className="badge badge-info">{selected.category}</span>
              </div>

              <div>
                <div className="stat-label" style={{ marginBottom: 4 }}>Syntax</div>
                <div className="code-block">{selected.syntax}</div>
              </div>

              {selected.flags.length > 0 && (
                <div>
                  <div className="stat-label" style={{ marginBottom: 6 }}>Options</div>
                  <div className="stack" style={{ gap: 6 }}>
                    {selected.flags.map((f) => (
                      <div key={f.flag} className="row" style={{ fontSize: '0.83rem' }}>
                        <code style={{ color: 'var(--accent-primary)', minWidth: 92 }}>{f.flag}</code>
                        <span style={{ color: 'var(--text-secondary)' }}>{f.description}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div>
                <div className="stat-label" style={{ marginBottom: 6 }}>Examples</div>
                <div className="stack" style={{ gap: 8 }}>
                  {selected.examples.map((ex) => (
                    <div key={ex.cmd} className="card-elevated" style={{ padding: 10 }}>
                      <code style={{ color: 'var(--accent-primary)', fontSize: '0.82rem' }}>$ {ex.cmd}</code>
                      <div style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', marginTop: 3 }}>{ex.explanation}</div>
                    </div>
                  ))}
                </div>
              </div>

              <div className="grid-2">
                <div className="card-elevated" style={{ padding: 10 }}>
                  <div className="stat-label" style={{ color: 'var(--color-warning)', marginBottom: 4 }}>Common Mistakes</div>
                  {selected.commonMistakes.map((m) => (
                    <div key={m} style={{ fontSize: '0.79rem', color: 'var(--text-secondary)' }}>• {m}</div>
                  ))}
                </div>
                <div className="card-elevated" style={{ padding: 10 }}>
                  <div className="stat-label" style={{ color: 'var(--accent-primary)', marginBottom: 4 }}>Security Relevance</div>
                  <div style={{ fontSize: '0.79rem', color: 'var(--text-secondary)' }}>{selected.securityRelevance}</div>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

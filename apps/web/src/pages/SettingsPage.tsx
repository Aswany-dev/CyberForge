import React, { useEffect, useState } from 'react';
import { Download, HardDrive, Moon, RotateCcw, Sun } from 'lucide-react';
import type { UserSettings } from '../types/sim';
import type { CyberForgeDesktopInfo } from '../desktop';
import { useCyberForge } from '../context/CyberForgeContext';
import { api } from '../api';

export const SettingsPage: React.FC = () => {
  const { data, applyPayload, notify } = useCyberForge();
  const [confirmReset, setConfirmReset] = useState(false);
  const [desktopInfo, setDesktopInfo] = useState<CyberForgeDesktopInfo | null>(null);

  useEffect(() => {
    void api.getDesktopInfo().then((info) => {
      if (info) setDesktopInfo(info);
    }).catch(() => {});
  }, []);

  if (!data) return null;
  const s = data.state.settings;

  const update = async (patch: Partial<UserSettings>) => {
    try {
      const res = await api.saveSettings(patch);
      applyPayload(res);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Unable to save settings.');
    }
  };

  const handleExport = async () => {
    try {
      const payload = await api.exportProgress();
      const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'cyberforge-progress.json';
      a.click();
      URL.revokeObjectURL(url);
      notify('Exported cyberforge-progress.json');
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Unable to export progress.');
    }
  };

  return (
    <div className="page-scroll">
      <div className="stack" style={{ gap: 18, maxWidth: 960, margin: '0 auto' }}>
        <div>
          <h1>Settings & Personalization</h1>
          <p>Customize appearance, terminal font typography, learning assistance level, accessibility, and stored progress.</p>
        </div>

        <div className="card stack" style={{ gap: 14 }}>
          <h3>Profile & Appearance</h3>
          <div className="grid-2">
            <label className="stack" style={{ gap: 4 }}>
              <span className="stat-label">Learner Display Name</span>
              <input
                className="input"
                value={s.learnerName}
                onChange={(e) => void update({ learnerName: e.target.value })}
              />
            </label>
            <div className="stack" style={{ gap: 4 }}>
              <span className="stat-label">Color Theme</span>
              <div className="row">
                <button
                  id="btn-theme-dark"
                  className={`btn ${s.theme === 'dark' ? 'btn-primary' : ''}`}
                  onClick={() => void update({ theme: 'dark' })}
                >
                  <Moon size={14} /> Dark
                </button>
                <button
                  id="btn-theme-light"
                  className={`btn ${s.theme === 'light' ? 'btn-primary' : ''}`}
                  onClick={() => void update({ theme: 'light' })}
                >
                  <Sun size={14} /> Light
                </button>
              </div>
            </div>
          </div>

          <div className="grid-3">
            <label className="row" style={{ gap: 8 }}>
              <input type="checkbox" checked={s.highContrast} onChange={(e) => void update({ highContrast: e.target.checked })} />
              High Contrast Borders
            </label>
            <label className="row" style={{ gap: 8 }}>
              <input type="checkbox" checked={s.reducedMotion} onChange={(e) => void update({ reducedMotion: e.target.checked })} />
              Reduced Motion
            </label>
            <label className="row" style={{ gap: 8 }}>
              <input type="checkbox" checked={s.soundEnabled} onChange={(e) => void update({ soundEnabled: e.target.checked })} />
              Sound Cues
            </label>
          </div>
        </div>

        <div className="card stack" style={{ gap: 14 }}>
          <h3>Kali Terminal Preferences</h3>
          <div className="grid-3">
            <label className="stack" style={{ gap: 4 }}>
              <span className="stat-label">Font Family</span>
              <select
                className="select"
                value={s.terminalFont}
                onChange={(e) => void update({ terminalFont: e.target.value as UserSettings['terminalFont'] })}
              >
                <option value="JetBrains Mono">JetBrains Mono</option>
                <option value="Fira Code">Fira Code</option>
                <option value="IBM Plex Mono">IBM Plex Mono</option>
              </select>
            </label>
            <label className="stack" style={{ gap: 4 }}>
              <span className="stat-label">Font Size ({s.terminalFontSize}px)</span>
              <input
                type="range"
                min={11}
                max={18}
                value={s.terminalFontSize}
                onChange={(e) => void update({ terminalFontSize: Number(e.target.value) })}
              />
            </label>
            <label className="row" style={{ gap: 8, alignSelf: 'end', paddingBottom: 8 }}>
              <input type="checkbox" checked={s.showLineNumbers} onChange={(e) => void update({ showLineNumbers: e.target.checked })} />
              Show Output Line Numbers
            </label>
          </div>
          <div className="code-block" style={{ fontFamily: `'${s.terminalFont}', monospace`, fontSize: `${s.terminalFontSize}px` }}>
            kali@cyberforge:~$ nmap -sV 10.88.0.10{'\n'}80/tcp  open  http   nginx 1.20.2 NexBank Web
          </div>
        </div>

        <div className="card stack" style={{ gap: 12 }}>
          <h3>Learning Assistance Mode</h3>
          <div className="grid-3">
            {([
              ['guided', 'Guided', 'Shows syntax hints, suggested examples, and step tips.'],
              ['standard', 'Standard', 'Balanced syntax feedback without pre-filled answers.'],
              ['independent', 'Independent', 'Minimal hints — realistic self-guided lab mode.'],
            ] as const).map(([val, label, desc]) => (
              <button
                key={val}
                className="card-elevated"
                style={{ textAlign: 'left', borderColor: s.assistanceMode === val ? 'var(--accent-primary)' : undefined }}
                onClick={() => void update({ assistanceMode: val })}
              >
                <strong>{label}</strong>
                <div style={{ fontSize: '0.77rem', color: 'var(--text-secondary)', marginTop: 3 }}>{desc}</div>
              </button>
            ))}
          </div>
        </div>

        <div className="card stack" style={{ gap: 10 }}>
          <h3>Keyboard Shortcuts</h3>
          <div className="grid-2" style={{ fontSize: '0.82rem' }}>
            <div className="row-between"><span>Open Command Reference</span><code className="badge badge-muted">Ctrl + K</code></div>
            <div className="row-between"><span>Toggle AI Mentor</span><code className="badge badge-muted">Ctrl + M</code></div>
            <div className="row-between"><span>Autocomplete in Terminal</span><code className="badge badge-muted">Tab</code></div>
            <div className="row-between"><span>Clear Terminal Output</span><code className="badge badge-muted">Ctrl + L</code></div>
            <div className="row-between"><span>Previous Command History</span><code className="badge badge-muted">Arrow Up / Down</code></div>
            <div className="row-between"><span>Toggle Fullscreen (Desktop)</span><code className="badge badge-muted">F11</code></div>
          </div>
        </div>

        <div className="card stack" style={{ gap: 12 }}>
          <h3>Progress Management</h3>
          <div className="row" style={{ flexWrap: 'wrap', gap: 10 }}>
            <button className="btn btn-secondary" onClick={() => void handleExport()}>
              <Download size={14} /> Export Progress JSON
            </button>
            <button className="btn btn-danger" onClick={() => setConfirmReset(true)}>
              <RotateCcw size={14} /> Reset All Progress
            </button>
          </div>
          {confirmReset && (
            <div className="card-elevated row-between" style={{ borderColor: 'rgba(255,83,100,0.5)' }}>
              <span style={{ fontSize: '0.84rem' }}>Are you sure? This resets XP, lessons, missions, labs, and forensic reports.</span>
              <div className="row">
                <button className="btn btn-sm" onClick={() => setConfirmReset(false)}>Cancel</button>
                <button
                  className="btn btn-sm btn-danger"
                  onClick={async () => {
                    const fresh = await api.resetProgress();
                    applyPayload(fresh);
                    setConfirmReset(false);
                    notify('All CyberForge simulation progress has been reset.');
                  }}
                >
                  Confirm Reset
                </button>
              </div>
            </div>
          )}
        </div>

        {desktopInfo && (
          <div className="card stack" style={{ gap: 10 }}>
            <div className="row" style={{ gap: 8 }}>
              <HardDrive size={16} color="var(--accent-primary)" />
              <h3 style={{ margin: 0 }}>Desktop Workstation</h3>
            </div>
            <div className="grid-2" style={{ fontSize: '0.82rem' }}>
              <div className="row-between"><span>Version</span><code className="badge badge-accent">v{desktopInfo.version}</code></div>
              <div className="row-between"><span>Mode</span><code className="badge badge-muted">{desktopInfo.mode === 'portable' ? 'Portable' : 'Installed'}</code></div>
              <div className="row-between"><span>Isolation Boundary</span><code className="badge badge-accent">{desktopInfo.isolation}</code></div>
              <div className="row-between"><span>Runtime</span><code className="badge badge-muted">Tauri {desktopInfo.tauriVersion} · Rust Engine v{desktopInfo.rustEngineVersion}</code></div>
            </div>
            <div className="stack" style={{ gap: 4, fontSize: '0.78rem', color: 'var(--text-secondary)' }}>
              <span>Data Directory</span>
              <code className="code-block" style={{ padding: '6px 10px', wordBreak: 'break-all' }}>{desktopInfo.dataDir}</code>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

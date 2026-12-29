import React, { useEffect, useRef, useState } from 'react';
import { Save, Trash2 } from 'lucide-react';
import type { WorkspaceLayoutPreset } from '../types/sim';
import { useCyberForge } from '../context/CyberForgeContext';
import { KaliTerminal } from '../components/KaliTerminal';
import { NexBankApp } from '../components/NexBankApp';
import { VulnShopApp } from '../components/VulnShopApp';
import { NetworkGraph } from '../components/NetworkGraph';
import { AttackChainViz } from '../components/AttackChainViz';
import { api } from '../api';

const PRESETS: { id: WorkspaceLayoutPreset; label: string; desc: string }[] = [
  { id: 'kali-target', label: 'A: Kali + Target', desc: 'Terminal + VulnShop' },
  { id: 'kali-network', label: 'B: Kali + Network', desc: 'Terminal + Topology' },
  { id: 'kali-nexbank', label: 'C: Kali + NexBank', desc: 'Terminal + Banking' },
  { id: 'red-blue', label: 'D: Red + Blue Team', desc: 'Terminal + SOC Live Feed' },
  { id: 'multi-terminal', label: 'E: Multi-Terminal', desc: 'Dual synchronized terminals' },
];

export const KaliWorkspacePage: React.FC = () => {
  const { data, workspacePreset, setWorkspacePreset, applyPayload, notify, activeMissionId } = useCyberForge();
  const [splitPct, setSplitPct] = useState(50);
  const [showAttackChain, setShowAttackChain] = useState(true);
  const [saveName, setSaveName] = useState('');
  const containerRef = useRef<HTMLDivElement>(null);
  const dragging = useRef(false);
  const spawningSession = useRef(false);

  const sessionCount = data ? Object.keys(data.state.terminalSessions).length : 0;

  useEffect(() => {
    if (workspacePreset === 'multi-terminal' && sessionCount === 1 && !spawningSession.current) {
      spawningSession.current = true;
      void api
        .createSession('Kali-2')
        .then((res) => {
          if (data) {
            applyPayload({ state: res.state, skillTree: data.skillTree });
          }
        })
        .catch(() => {})
        .finally(() => {
          spawningSession.current = false;
        });
    }
  }, [workspacePreset, sessionCount, data, applyPayload]);

  if (!data) return null;
  const { state, catalogs } = data;
  const activeEnv = state.environments[state.activeEnvId];
  const mission = catalogs.missions.find((m) => m.id === activeMissionId);
  const missionProg = activeMissionId ? state.progression.missionProgress[activeMissionId] : undefined;
  const sessions = Object.values(state.terminalSessions);

  const onMouseDown = () => {
    dragging.current = true;
    const onMove = (e: MouseEvent) => {
      if (!dragging.current || !containerRef.current) return;
      const rect = containerRef.current.getBoundingClientRect();
      const pct = Math.min(72, Math.max(28, ((e.clientX - rect.left) / rect.width) * 100));
      setSplitPct(pct);
    };
    const onUp = () => {
      dragging.current = false;
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
    };
    window.addEventListener('mousemove', onMove);
    window.addEventListener('mouseup', onUp);
  };

  const renderRightPane = () => {
    if (workspacePreset === 'kali-target') return <VulnShopApp />;
    if (workspacePreset === 'kali-network') return <NetworkGraph env={activeEnv} />;
    if (workspacePreset === 'kali-nexbank') return <NexBankApp />;
    if (workspacePreset === 'multi-terminal') {
      return <KaliTerminal initialSessionId={sessions[1]?.id ?? sessions[0]?.id} />;
    }
    // Red Team + Blue Team live SOC monitor
    return (
      <div className="card stack" style={{ height: '100%', overflowY: 'auto', padding: 14 }}>
        <div className="row-between">
          <div>
            <h3>Blue Team Live Monitoring</h3>
            <p style={{ fontSize: '0.77rem' }}>Real-time alerts & events triggered by your terminal commands</p>
          </div>
          <span className="badge badge-critical">{state.socAlerts.filter((a) => a.status === 'new').length} new</span>
        </div>
        <div className="stack" style={{ gap: 8 }}>
          {state.socAlerts.slice(0, 8).map((a) => (
            <div key={a.id} className="card-elevated stack" style={{ gap: 4, padding: 10 }}>
              <div className="row-between">
                <span className={`badge ${a.severity === 'critical' ? 'badge-critical' : a.severity === 'high' ? 'badge-warning' : 'badge-info'}`}>{a.severity}</span>
                <span className="mono" style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>×{a.count}</span>
              </div>
              <div style={{ fontWeight: 600, fontSize: '0.84rem' }}>{a.title}</div>
              <div style={{ fontSize: '0.76rem', color: 'var(--text-secondary)' }}>{a.whySuspicious}</div>
            </div>
          ))}
        </div>
        <div style={{ marginTop: 6 }}>
          <div className="stat-label" style={{ marginBottom: 6 }}>Latest Raw Events</div>
          <div className="code-block" style={{ fontSize: '0.73rem', maxHeight: 190, overflowY: 'auto' }}>
            {state.socEvents.slice(0, 10).map((e) => `[${e.timestamp.slice(11, 19)}] ${e.rawLog}`).join('\n')}
          </div>
        </div>
      </div>
    );
  };

  return (
    <div className="page-scroll flush" style={{ gap: 10 }}>
      {/* Layout Switcher Bar */}
      <div className="card row-between" style={{ padding: '8px 12px', flexWrap: 'wrap', gap: 8 }}>
        <div className="row" style={{ flexWrap: 'wrap', gap: 6 }}>
          {PRESETS.map((p) => (
            <button
              key={p.id}
              id={`layout-${p.id}`}
              className={`btn btn-sm ${workspacePreset === p.id ? 'btn-primary' : ''}`}
              onClick={() => setWorkspacePreset(p.id)}
              title={p.desc}
            >
              {p.label}
            </button>
          ))}
        </div>

        <div className="row" style={{ gap: 6, flexWrap: 'wrap' }}>
          <button
            className={`btn btn-sm ${showAttackChain ? 'btn-secondary' : ''}`}
            onClick={() => setShowAttackChain((v) => !v)}
          >
            Attack Chain
          </button>
          <input
            className="input"
            style={{ width: 150, padding: '4px 8px', fontSize: '0.78rem' }}
            placeholder="Layout name..."
            value={saveName}
            onChange={(e) => setSaveName(e.target.value)}
          />
          <button
            className="btn btn-sm"
            onClick={async () => {
              const name = saveName.trim() || `${workspacePreset} (${activeEnv.shortName})`;
              const updated = await api.saveWorkspace({
                name,
                preset: workspacePreset,
                envId: state.activeEnvId,
                splitRatio: Math.round(splitPct),
                showAttackChain,
              });
              applyPayload(updated);
              setSaveName('');
              notify(`Saved workspace "${name}".`);
            }}
          >
            <Save size={13} /> Save
          </button>
        </div>
      </div>

      {/* Saved layouts + Mission strip */}
      <div className="row-between" style={{ padding: '0 4px', flexWrap: 'wrap', gap: 8, fontSize: '0.76rem' }}>
        <div className="row" style={{ flexWrap: 'wrap', gap: 6 }}>
          {state.savedWorkspaces.map((ws) => (
            <div key={ws.id} className="row" style={{ gap: 2 }}>
              <button
                className="btn btn-sm btn-ghost"
                style={{ padding: '2px 8px', fontSize: '0.74rem' }}
                onClick={async () => {
                  const updated = await api.switchEnv(ws.envId);
                  applyPayload(updated);
                  setWorkspacePreset(ws.preset);
                  setSplitPct(ws.splitRatio);
                  setShowAttackChain(ws.showAttackChain);
                }}
              >
                Restore: {ws.name}
              </button>
              <button
                className="icon-btn"
                style={{ width: 20, height: 20 }}
                aria-label={`Delete workspace ${ws.name}`}
                title={`Delete workspace ${ws.name}`}
                onClick={async () => {
                  const updated = await api.deleteWorkspace(ws.id);
                  applyPayload(updated);
                }}
              >
                <Trash2 size={11} />
              </button>
            </div>
          ))}
        </div>
        {mission && (
          <span className="badge badge-muted">
            Active Focus: M{mission.number} {mission.title} ({missionProg?.completedObjectiveIds.length ?? 0}/{mission.objectives.length})
          </span>
        )}
      </div>

      {/* Resizable Split Panes */}
      <div className="split-container" ref={containerRef}>
        <div className="split-pane" style={{ width: `${splitPct}%` }}>
          <KaliTerminal initialSessionId={sessions[0]?.id} />
        </div>
        <div className="split-handle" onMouseDown={onMouseDown} title="Drag to resize panels" />
        <div className="split-pane" style={{ flex: 1 }}>
          {renderRightPane()}
        </div>
      </div>

      {showAttackChain && <AttackChainViz events={state.attackChain} />}
    </div>
  );
};

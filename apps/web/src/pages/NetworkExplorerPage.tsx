import React, { useState } from 'react';
import { Shield, Terminal } from 'lucide-react';
import type { VirtualHost } from '@cyberforge/sim-core';
import { useCyberForge } from '../context/CyberForgeContext';
import { NetworkGraph } from '../components/NetworkGraph';
import { api } from '../api';

export const NetworkExplorerPage: React.FC = () => {
  const { data, applyPayload, notify, openInWorkspace } = useCyberForge();
  const [selectedHostId, setSelectedHostId] = useState<string | null>(null);

  if (!data) return null;
  const env = data.state.environments[data.state.activeEnvId];
  const selectedHost: VirtualHost =
    env.hosts.find((h) => h.id === selectedHostId) ?? env.hosts.find((h) => h.discovered) ?? env.hosts[0];

  const hostVulns = data.state.vulnerabilities.filter((v) => v.envId === env.id && v.hostId === selectedHost.id);
  const hostEvents = data.state.socEvents.filter((e) => e.envId === env.id && e.hostId === selectedHost.id).slice(0, 5);
  const neighbors = env.links
    .filter((l) => l.fromHostId === selectedHost.id || l.toHostId === selectedHost.id)
    .map((l) => {
      const otherId = l.fromHostId === selectedHost.id ? l.toHostId : l.fromHostId;
      return env.hosts.find((h) => h.id === otherId);
    })
    .filter(Boolean) as VirtualHost[];

  return (
    <div className="page-scroll flush" style={{ gap: 12 }}>
      <div className="split-container" style={{ gap: 12, overflow: 'hidden' }}>
        <div style={{ flex: 1, minWidth: 0, overflow: 'hidden', minHeight: 420 }}>
          <NetworkGraph
            env={env}
            selectedHostId={selectedHost.id}
            onSelectHost={(h) => setSelectedHostId(h.id)}
          />
        </div>

        <aside className="card stack" style={{ width: 340, overflowY: 'auto', flexShrink: 0, gap: 14 }}>
          <div className="row-between">
            <div>
              <span className="badge badge-info">{selectedHost.zone.toUpperCase()}</span>
              <h2 style={{ marginTop: 4 }}>{selectedHost.discovered ? selectedHost.hostname : 'Undiscovered Host'}</h2>
              <div className="mono" style={{ fontSize: '0.8rem', color: 'var(--accent-primary)' }}>{selectedHost.fqdn} ({selectedHost.ip})</div>
            </div>
            <span className={`badge ${selectedHost.securityStatus === 'secure' ? 'badge-accent' : selectedHost.securityStatus === 'compromised' ? 'badge-critical' : 'badge-warning'}`}>
              {selectedHost.securityStatus}
            </span>
          </div>

          <p style={{ fontSize: '0.82rem' }}>{selectedHost.description}</p>

          <div className="card-elevated stack" style={{ gap: 4, fontSize: '0.8rem' }}>
            <div className="row-between"><span style={{ color: 'var(--text-muted)' }}>OS Profile</span><span>{selectedHost.os} {selectedHost.osVersion}</span></div>
            <div className="row-between"><span style={{ color: 'var(--text-muted)' }}>Interface</span><span className="mono">{selectedHost.interfaces[0]?.name} ({selectedHost.interfaces[0]?.mac})</span></div>
            {selectedHost.owner && <div className="row-between"><span style={{ color: 'var(--text-muted)' }}>Owner</span><span>{selectedHost.owner}</span></div>}
          </div>

          <button className="btn btn-sm btn-secondary" onClick={() => void openInWorkspace('kali-network', env.id)}>
            <Terminal size={13} /> Investigate from Kali Terminal
          </button>

          <div>
            <div className="stat-label" style={{ marginBottom: 6 }}>Services & Ports</div>
            {selectedHost.services.length === 0 ? (
              <p style={{ fontSize: '0.8rem' }}>No listening network services configured.</p>
            ) : (
              <div className="stack" style={{ gap: 6 }}>
                {selectedHost.services.map((s) => (
                  <div key={`${s.port}-${s.protocol}`} className="card-elevated row-between" style={{ padding: '7px 10px', fontSize: '0.79rem' }}>
                    <div>
                      <span className="mono" style={{ color: 'var(--accent-primary)', fontWeight: 600 }}>{s.port}/{s.protocol}</span>
                      <span style={{ marginLeft: 8 }}>{s.service}</span>
                      <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>{s.version}</div>
                    </div>
                    <span className={`badge ${s.state === 'open' ? 'badge-warning' : 'badge-muted'}`}>{s.state}</span>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div>
            <div className="stat-label" style={{ marginBottom: 6 }}>Security Findings ({hostVulns.length})</div>
            {hostVulns.length === 0 ? (
              <p style={{ fontSize: '0.8rem' }}>No active findings attached to this host.</p>
            ) : (
              <div className="stack" style={{ gap: 8 }}>
                {hostVulns.map((v) => (
                  <div key={v.id} className="card-elevated stack" style={{ gap: 6, padding: 10 }}>
                    <div className="row-between">
                      <span style={{ fontWeight: 600, fontSize: '0.82rem' }}>{v.title}</span>
                      <span className={`badge ${v.status === 'remediated' ? 'badge-accent' : 'badge-critical'}`}>{v.status}</span>
                    </div>
                    {v.status !== 'remediated' && (
                      <button
                        className="btn btn-sm btn-primary"
                        onClick={async () => {
                          const res = await api.remediateVuln(v.id);
                          applyPayload(res);
                          notify(res.result.summary);
                        }}
                      >
                        <Shield size={12} /> Remediate
                      </button>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>

          <div>
            <div className="stat-label" style={{ marginBottom: 6 }}>Connected Devices</div>
            <div className="row" style={{ flexWrap: 'wrap', gap: 6 }}>
              {neighbors.map((n) => (
                <button key={n.id} className="btn btn-sm" onClick={() => setSelectedHostId(n.id)}>
                  {n.discovered ? n.hostname : n.ip}
                </button>
              ))}
            </div>
          </div>

          <div>
            <div className="stat-label" style={{ marginBottom: 6 }}>Related Host Logs</div>
            {hostEvents.length === 0 ? (
              <p style={{ fontSize: '0.78rem' }}>No telemetry logged for this host yet.</p>
            ) : (
              <div className="code-block" style={{ fontSize: '0.72rem' }}>
                {hostEvents.map((e) => `[${e.timestamp.slice(11, 19)}] ${e.summary}`).join('\n')}
              </div>
            )}
          </div>
        </aside>
      </div>
    </div>
  );
};

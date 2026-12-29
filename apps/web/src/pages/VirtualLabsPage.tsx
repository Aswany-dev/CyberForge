import React, { useState } from 'react';
import { CheckCircle2, Plus, RotateCcw, Shield, Trash2 } from 'lucide-react';
import type { DifficultyLevel, EnvironmentId } from '@cyberforge/sim-core';
import { useCyberForge } from '../context/CyberForgeContext';
import { api } from '../api';

export const VirtualLabsPage: React.FC = () => {
  const { data, applyPayload, notify, openInWorkspace } = useCyberForge();
  const [fwDst, setFwDst] = useState('10.42.0.25');
  const [fwPort, setFwPort] = useState('5432');
  const [fwAction, setFwAction] = useState<'deny' | 'allow'>('deny');
  const [fwComment, setFwComment] = useState('Restrict direct database access');

  if (!data) return null;
  const { state } = data;
  const envs = Object.values(state.environments);
  const activeEnv = state.environments[state.activeEnvId];
  const envVulns = state.vulnerabilities.filter((v) => v.envId === activeEnv.id);

  const presetForEnv = (id: EnvironmentId) =>
    id === 'nexbank' ? 'kali-nexbank' : id === 'vulnshop' ? 'kali-target' : 'kali-network';

  return (
    <div className="page-scroll">
      <div className="stack" style={{ gap: 20, maxWidth: 1320, margin: '0 auto' }}>
        <div>
          <h1>Virtual Cyber Range</h1>
          <p>Isolated fictional infrastructures with shared vulnerability state, live firewall rules, and difficulty presets.</p>
        </div>

        {/* 4 Virtual Environment Cards */}
        <div className="grid-2">
          {envs.map((env) => {
            const isActive = env.id === state.activeEnvId;
            const openCount = state.vulnerabilities.filter((v) => v.envId === env.id && v.status !== 'remediated').length;
            return (
              <div key={env.id} className="card stack" style={{ borderColor: isActive ? 'var(--accent-primary)' : undefined }}>
                <div className="row-between">
                  <div>
                    <div className="row" style={{ gap: 8 }}>
                      <h3>{env.name}</h3>
                      {isActive && <span className="badge badge-accent">Active</span>}
                    </div>
                    <div className="mono" style={{ fontSize: '0.76rem', color: 'var(--accent-secondary)', marginTop: 2 }}>{env.subnet} • *.{env.domain}</div>
                  </div>
                  <span className="badge badge-muted">{env.hosts.length} hosts</span>
                </div>
                <p style={{ fontSize: '0.84rem' }}>{env.description}</p>
                <div className="row-between" style={{ fontSize: '0.78rem' }}>
                  <span style={{ color: openCount > 0 ? 'var(--color-warning)' : 'var(--accent-primary)' }}>
                    {openCount} open finding(s)
                  </span>
                  <div className="row" style={{ gap: 6 }}>
                    <button
                      className="btn btn-sm"
                      onClick={async () => {
                        const updated = await api.switchEnv(env.id);
                        applyPayload(updated);
                      }}
                    >
                      Select
                    </button>
                    <button className="btn btn-sm btn-primary" onClick={() => void openInWorkspace(presetForEnv(env.id), env.id)}>
                      Launch Workspace
                    </button>
                  </div>
                </div>
              </div>
            );
          })}
        </div>

        {/* Active Environment Management */}
        <div className="card stack" style={{ gap: 16 }}>
          <div className="row-between" style={{ flexWrap: 'wrap', gap: 10 }}>
            <div>
              <h2>Managing: {activeEnv.name}</h2>
              <p style={{ fontSize: '0.83rem' }}>Changes apply live to Kali CLI commands, Network Explorer, Web Apps, and SOC telemetry.</p>
            </div>
            <div className="row">
              <select
                className="select"
                style={{ width: 'auto', fontSize: '0.82rem' }}
                value={activeEnv.difficulty}
                onChange={async (e) => {
                  const updated = await api.setDifficulty(activeEnv.id, e.target.value as DifficultyLevel);
                  applyPayload(updated);
                  notify(`Updated difficulty to ${e.target.value}`);
                }}
              >
                <option value="beginner">Difficulty: Beginner</option>
                <option value="standard">Difficulty: Standard</option>
                <option value="hardened">Difficulty: Hardened</option>
              </select>
              <button
                className="btn btn-sm btn-danger"
                onClick={async () => {
                  const updated = await api.resetEnv(activeEnv.id);
                  applyPayload(updated);
                  notify(`${activeEnv.shortName} environment reset to baseline.`);
                }}
              >
                <RotateCcw size={13} /> Reset Range
              </button>
            </div>
          </div>

          {/* Vulnerabilities Table */}
          <div>
            <h3 style={{ marginBottom: 8 }}>Vulnerability Matrix</h3>
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr><th>Severity</th><th>Finding</th><th>Category</th><th>Status</th><th>Action</th></tr>
                </thead>
                <tbody>
                  {envVulns.map((v) => (
                    <tr key={v.id}>
                      <td>
                        <span className={`badge ${v.severity === 'critical' ? 'badge-critical' : v.severity === 'high' ? 'badge-warning' : 'badge-info'}`}>
                          {v.severity} ({v.cvss})
                        </span>
                      </td>
                      <td>
                        <div style={{ fontWeight: 600 }}>{v.title}</div>
                        <div style={{ fontSize: '0.76rem', color: 'var(--text-muted)' }}>{v.description}</div>
                      </td>
                      <td>{v.category} <span className="mono" style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>{v.cwe}</span></td>
                      <td>
                        <span className={`badge ${v.status === 'remediated' ? 'badge-accent' : v.status === 'open' ? 'badge-muted' : 'badge-warning'}`}>
                          {v.status}
                        </span>
                      </td>
                      <td>
                        {v.status === 'remediated' ? (
                          <span className="row" style={{ gap: 4, color: 'var(--accent-primary)', fontSize: '0.8rem' }}>
                            <CheckCircle2 size={14} /> Patched
                          </span>
                        ) : (
                          <button
                            className="btn btn-sm btn-primary"
                            onClick={async () => {
                              const res = await api.remediateVuln(v.id);
                              applyPayload(res);
                              notify(res.result.summary);
                            }}
                          >
                            <Shield size={13} /> Remediate
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Wireless AP Table (HomeNet) */}
          {activeEnv.wirelessAps.length > 0 && (
            <div>
              <h3 style={{ marginBottom: 8 }}>Simulated Wireless Access Points</h3>
              <div className="grid-3">
                {activeEnv.wirelessAps.map((ap) => (
                  <div key={ap.id} className="card-elevated stack" style={{ gap: 4 }}>
                    <div className="row-between">
                      <strong>{ap.ssid}</strong>
                      <span className={`badge ${ap.encryption.includes('WPA') ? 'badge-accent' : 'badge-critical'}`}>{ap.encryption}</span>
                    </div>
                    <div className="mono" style={{ fontSize: '0.74rem', color: 'var(--text-muted)' }}>
                      {ap.bssid} • CH {ap.channel} ({ap.frequency})
                    </div>
                    <div style={{ fontSize: '0.76rem', color: ap.wpsEnabled ? 'var(--color-critical)' : 'var(--text-secondary)' }}>
                      WPS: {ap.wpsEnabled ? 'ENABLED (Risk)' : 'Disabled'}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Firewall ACL Manager */}
          <div className="stack" style={{ gap: 10 }}>
            <h3>Virtual Firewall ACL Rules</h3>
            <div className="grid-4" style={{ gap: 8 }}>
              <select className="select" value={fwAction} onChange={(e) => setFwAction(e.target.value as 'allow' | 'deny')}>
                <option value="deny">DENY</option>
                <option value="allow">ALLOW</option>
              </select>
              <input className="input mono" value={fwDst} onChange={(e) => setFwDst(e.target.value)} placeholder="Destination IP" />
              <input className="input mono" value={fwPort} onChange={(e) => setFwPort(e.target.value)} placeholder="Port (e.g. 5432)" />
              <button
                className="btn btn-secondary"
                onClick={async () => {
                  const updated = await api.firewallAction({
                    action: 'add',
                    envId: activeEnv.id,
                    rule: { action: fwAction, src: activeEnv.attackerIp, dst: fwDst, port: fwPort, protocol: 'tcp', comment: fwComment },
                  });
                  applyPayload(updated);
                  notify(`Firewall rule added (${fwAction.toUpperCase()} ${fwDst}:${fwPort}). Re-run nmap to verify!`);
                }}
              >
                <Plus size={14} /> Add Rule
              </button>
            </div>
            <input className="input" value={fwComment} onChange={(e) => setFwComment(e.target.value)} placeholder="Rule description..." />

            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr><th>Enabled</th><th>Action</th><th>Source</th><th>Destination</th><th>Port</th><th>Comment</th><th></th></tr>
                </thead>
                <tbody>
                  {activeEnv.firewallRules.map((r) => (
                    <tr key={r.id}>
                      <td>
                        <input
                          type="checkbox"
                          checked={r.enabled}
                          onChange={async () => {
                            const updated = await api.firewallAction({ action: 'toggle', envId: activeEnv.id, ruleId: r.id });
                            applyPayload(updated);
                          }}
                        />
                      </td>
                      <td><span className={`badge ${r.action === 'deny' ? 'badge-critical' : 'badge-accent'}`}>{r.action}</span></td>
                      <td className="mono">{r.src}</td>
                      <td className="mono">{r.dst}</td>
                      <td className="mono">{r.port}/{r.protocol}</td>
                      <td style={{ color: 'var(--text-secondary)' }}>{r.comment}</td>
                      <td>
                        <button
                          className="icon-btn"
                          onClick={async () => {
                            const updated = await api.firewallAction({ action: 'delete', envId: activeEnv.id, ruleId: r.id });
                            applyPayload(updated);
                          }}
                        >
                          <Trash2 size={14} />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

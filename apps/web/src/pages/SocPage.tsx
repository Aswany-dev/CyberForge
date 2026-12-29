import React, { useMemo, useState } from 'react';
import { ShieldAlert } from 'lucide-react';
import type { AlertStatus } from '@cyberforge/sim-core';
import { useCyberForge } from '../context/CyberForgeContext';
import { AttackChainViz } from '../components/AttackChainViz';
import { api } from '../api';

export const SocPage: React.FC = () => {
  const { data, applyPayload, notify } = useCyberForge();
  const [tab, setTab] = useState<'alerts' | 'logs' | 'rules' | 'hosts'>('alerts');
  const [logSearch, setLogSearch] = useState('');
  const [selectedAlertId, setSelectedAlertId] = useState<string | null>(null);
  const [analystNote, setAnalystNote] = useState('');

  if (!data) return null;
  const { state } = data;
  const alerts = state.socAlerts;
  const activeAlert = alerts.find((a) => a.id === selectedAlertId) ?? alerts[0];
  const filteredLogs = useMemo(() => {
    const q = logSearch.trim().toLowerCase();
    return state.socEvents.filter(
      (e) =>
        !q ||
        e.summary.toLowerCase().includes(q) ||
        e.rawLog.toLowerCase().includes(q) ||
        e.eventType.toLowerCase().includes(q) ||
        e.sourceIp.includes(q)
    );
  }, [state.socEvents, logSearch]);

  const newAlerts = alerts.filter((a) => a.status === 'new').length;
  const critAlerts = alerts.filter((a) => a.severity === 'critical').length;
  const authFailures = state.socEvents.filter((e) => e.category === 'auth' && e.suspicious).length;

  return (
    <div className="page-scroll">
      <div className="stack" style={{ gap: 18, maxWidth: 1360, margin: '0 auto' }}>
        <div className="row-between">
          <div>
            <h1>Security Operations Center</h1>
            <p>Defensive monitoring synced live with terminal commands, web apps, firewall changes, and forensics.</p>
          </div>
          <span className="badge badge-accent"><ShieldAlert size={13} /> {state.detectionRules.filter((r) => r.enabled).length} Rules Active</span>
        </div>

        {/* KPI Cards */}
        <div className="grid-4">
          <div className="card">
            <div className="stat-label">Open Alerts</div>
            <div className="stat-value" style={{ color: newAlerts > 0 ? 'var(--color-warning)' : 'var(--accent-primary)', marginTop: 4 }}>{newAlerts}</div>
            <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>{alerts.length} total alerts</div>
          </div>
          <div className="card">
            <div className="stat-label">Critical Severity</div>
            <div className="stat-value" style={{ color: critAlerts > 0 ? 'var(--color-critical)' : 'var(--accent-primary)', marginTop: 4 }}>{critAlerts}</div>
            <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>SQLi / Tampering</div>
          </div>
          <div className="card">
            <div className="stat-label">Auth Anomalies</div>
            <div className="stat-value" style={{ marginTop: 4 }}>{authFailures}</div>
            <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>SSH & Login failures</div>
          </div>
          <div className="card">
            <div className="stat-label">Telemetry Events</div>
            <div className="stat-value" style={{ marginTop: 4 }}>{state.socEvents.length}</div>
            <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>{state.capturedTraffic.length} captured HTTP packets</div>
          </div>
        </div>

        <AttackChainViz events={state.attackChain} />

        <div className="tabs">
          <button className={`tab-btn ${tab === 'alerts' ? 'active' : ''}`} onClick={() => setTab('alerts')}>Alert & Incident Queue</button>
          <button className={`tab-btn ${tab === 'logs' ? 'active' : ''}`} onClick={() => setTab('logs')}>Log Explorer</button>
          <button className={`tab-btn ${tab === 'rules' ? 'active' : ''}`} onClick={() => setTab('rules')}>Detection Rules</button>
          <button className={`tab-btn ${tab === 'hosts' ? 'active' : ''}`} onClick={() => setTab('hosts')}>Host Monitoring</button>
        </div>

        {tab === 'alerts' && (
          <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 1fr) 390px', gap: 16, alignItems: 'start' }}>
            <div className="stack" style={{ gap: 8 }}>
              {alerts.map((a) => (
                <button
                  key={a.id}
                  className="card"
                  style={{ textAlign: 'left', padding: 13, borderColor: activeAlert?.id === a.id ? 'var(--accent-primary)' : undefined }}
                  onClick={() => {
                    setSelectedAlertId(a.id);
                    setAnalystNote(a.analystNote ?? '');
                  }}
                >
                  <div className="row-between">
                    <div className="row" style={{ gap: 6 }}>
                      <span className={`badge ${a.severity === 'critical' ? 'badge-critical' : a.severity === 'high' ? 'badge-warning' : 'badge-info'}`}>{a.severity}</span>
                      <span className="badge badge-muted">{a.status}</span>
                    </div>
                    <span className="mono" style={{ fontSize: '0.73rem', color: 'var(--text-muted)' }}>Events: {a.count}</span>
                  </div>
                  <div style={{ fontWeight: 600, marginTop: 6 }}>{a.title}</div>
                  <div style={{ fontSize: '0.77rem', color: 'var(--text-secondary)', marginTop: 2 }}>
                    Source: <span className="mono">{a.sourceIp}</span> • Range: {a.envId}
                  </div>
                </button>
              ))}
            </div>

            {activeAlert && (
              <div className="card stack" style={{ gap: 12 }}>
                <div className="row-between">
                  <h3>Threat Investigation</h3>
                  <span className="badge badge-warning">{activeAlert.ruleName}</span>
                </div>
                <div>
                  <div className="stat-label" style={{ marginBottom: 4 }}>Why This Is Suspicious</div>
                  <p style={{ fontSize: '0.84rem' }}>{activeAlert.whySuspicious}</p>
                </div>
                <div>
                  <div className="stat-label" style={{ marginBottom: 4 }}>Recommended Response</div>
                  <p style={{ fontSize: '0.84rem', color: 'var(--accent-primary)' }}>{activeAlert.recommendedAction}</p>
                </div>
                <div>
                  <div className="stat-label" style={{ marginBottom: 4 }}>Analyst Note</div>
                  <textarea className="textarea" value={analystNote} onChange={(e) => setAnalystNote(e.target.value)} placeholder="Record triage findings..." />
                </div>
                <div className="grid-2" style={{ gap: 8 }}>
                  {(['investigating', 'resolved', 'false_positive', 'new'] as AlertStatus[]).map((st) => (
                    <button
                      key={st}
                      className={`btn btn-sm ${activeAlert.status === st ? 'btn-primary' : ''}`}
                      onClick={async () => {
                        const updated = await api.updateAlert(activeAlert.id, st, analystNote);
                        applyPayload(updated);
                        notify(`Alert marked ${st.replace('_', ' ')}.`);
                      }}
                    >
                      Mark {st.replace('_', ' ')}
                    </button>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}

        {tab === 'logs' && (
          <div className="card stack" style={{ gap: 12 }}>
            <input className="input" placeholder="Filter by event type, source IP, or raw log text..." value={logSearch} onChange={(e) => setLogSearch(e.target.value)} />
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr><th>Time</th><th>Category</th><th>Severity</th><th>Source</th><th>Summary & Raw Log</th></tr>
                </thead>
                <tbody>
                  {filteredLogs.slice(0, 60).map((e) => (
                    <tr key={e.id}>
                      <td className="mono" style={{ fontSize: '0.75rem', whiteSpace: 'nowrap' }}>{e.timestamp.slice(11, 19)}</td>
                      <td><span className="badge badge-muted">{e.category}</span></td>
                      <td><span className={`badge ${e.severity === 'critical' ? 'badge-critical' : e.severity === 'high' ? 'badge-warning' : 'badge-info'}`}>{e.severity}</span></td>
                      <td className="mono" style={{ fontSize: '0.75rem' }}>{e.sourceIp}</td>
                      <td>
                        <div style={{ fontWeight: 500 }}>{e.summary}</div>
                        <div className="mono" style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>{e.rawLog}</div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {tab === 'rules' && (
          <div className="card table-wrap">
            <table className="table">
              <thead>
                <tr><th>Enabled</th><th>Detection Rule</th><th>Category</th><th>Severity</th><th>Hits</th></tr>
              </thead>
              <tbody>
                {state.detectionRules.map((r) => (
                  <tr key={r.id}>
                    <td>
                      <input
                        type="checkbox"
                        checked={r.enabled}
                        onChange={async () => {
                          const updated = await api.toggleRule(r.id);
                          applyPayload(updated);
                        }}
                      />
                    </td>
                    <td>
                      <div style={{ fontWeight: 600 }}>{r.name}</div>
                      <div style={{ fontSize: '0.76rem', color: 'var(--text-muted)' }}>{r.description}</div>
                    </td>
                    <td><span className="badge badge-muted">{r.category}</span></td>
                    <td><span className={`badge ${r.severity === 'critical' ? 'badge-critical' : r.severity === 'high' ? 'badge-warning' : 'badge-info'}`}>{r.severity}</span></td>
                    <td className="mono">{r.triggerCount}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === 'hosts' && (
          <div className="card table-wrap">
            <table className="table">
              <thead>
                <tr><th>Host</th><th>IP</th><th>OS</th><th>Zone</th><th>Status</th><th>Open Ports</th></tr>
              </thead>
              <tbody>
                {Object.values(state.environments).flatMap((env) => env.hosts).map((h) => (
                  <tr key={h.id}>
                    <td style={{ fontWeight: 600 }}>{h.fqdn}</td>
                    <td className="mono">{h.ip}</td>
                    <td>{h.os} {h.osVersion}</td>
                    <td><span className="badge badge-muted">{h.zone}</span></td>
                    <td><span className={`badge ${h.securityStatus === 'secure' ? 'badge-accent' : h.securityStatus === 'compromised' ? 'badge-critical' : 'badge-warning'}`}>{h.securityStatus}</span></td>
                    <td className="mono">{h.services.filter((s) => s.state === 'open').map((s) => s.port).join(', ') || 'none'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};

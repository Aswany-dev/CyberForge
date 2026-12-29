import React, { useState } from 'react';
import { CheckCircle2, Download, Fingerprint, Flag, ShieldCheck } from 'lucide-react';
import { useCyberForge } from '../context/CyberForgeContext';
import { api } from '../api';

export const ForensicsPage: React.FC = () => {
  const { data, activeForensicCaseId, setActiveForensicCaseId, applyPayload, notify } = useCyberForge();
  const [tab, setTab] = useState<'evidence' | 'timeline' | 'custody' | 'report'>('evidence');
  const [selectedEvId, setSelectedEvId] = useState<string>('');
  const [notesDraft, setNotesDraft] = useState<string | null>(null);
  const [computedHash, setComputedHash] = useState<{ sha256: string; md5: string } | null>(null);
  const [execSummary, setExecSummary] = useState('');
  const [rootCause, setRootCause] = useState('');
  const [impact, setImpact] = useState('');
  const [containment, setContainment] = useState('');
  const [prevention, setPrevention] = useState('');

  if (!data) return null;
  const cases = Object.values(data.state.forensicCases);
  const activeCase = data.state.forensicCases[activeForensicCaseId] ?? cases[0];
  const selectedEv = activeCase.evidenceItems.find((e) => e.id === selectedEvId) ?? activeCase.evidenceItems[0];
  const isCollected = activeCase.collectedEvidenceIds.includes(selectedEv.id);

  const exportMarkdown = () => {
    const r = activeCase.report;
    const md = [
      `# CyberForge Forensic Incident Report — ${activeCase.code}: ${activeCase.title}`,
      `Date: ${r?.submittedAt ?? new Date().toISOString()}`,
      `Score: ${r?.score ?? 'Draft'}/100`,
      '',
      `## Executive Summary\n${r?.executiveSummary || execSummary}`,
      '',
      `## Root Cause\n${r?.rootCause || rootCause}`,
      '',
      `## Impact Assessment\n${r?.impactAssessment || impact}`,
      '',
      `## Containment Actions\n${r?.containmentActions || containment}`,
      '',
      `## Prevention Recommendations\n${r?.preventionRecommendations || prevention}`,
      '',
      `## Chain of Custody (${activeCase.custodyLog.length} entries)`,
      ...activeCase.custodyLog.map((c) => `- [${c.timestamp}] ${c.action.toUpperCase()} ${c.evidenceName} (SHA-256: ${c.sha256})`),
    ].join('\n');
    const blob = new Blob([md], { type: 'text/markdown' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${activeCase.code.toLowerCase()}-report.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="page-scroll">
      <div className="stack" style={{ gap: 18, maxWidth: 1360, margin: '0 auto' }}>
        <div className="row-between" style={{ flexWrap: 'wrap', gap: 10 }}>
          <div>
            <h1>Digital Forensics Lab</h1>
            <p>Preserve evidence, calculate SHA-256/MD5 hashes, analyze MACB metadata, reconstruct timelines, and export reports.</p>
          </div>
          <div className="row">
            {cases.map((c) => (
              <button
                key={c.id}
                className={`btn btn-sm ${c.id === activeCase.id ? 'btn-primary' : ''}`}
                onClick={() => {
                  setActiveForensicCaseId(c.id);
                  setSelectedEvId('');
                  setComputedHash(null);
                  setNotesDraft(null);
                }}
              >
                {c.code}: {c.title}
              </button>
            ))}
          </div>
        </div>

        <div className="card row-between" style={{ padding: '12px 16px', flexWrap: 'wrap', gap: 10 }}>
          <div>
            <strong>{activeCase.title}</strong>
            <div style={{ fontSize: '0.82rem', color: 'var(--text-secondary)' }}>{activeCase.summary}</div>
          </div>
          <div className="row">
            <span className="badge badge-info">{activeCase.collectedEvidenceIds.length}/{activeCase.evidenceItems.length} preserved</span>
            {activeCase.report && <span className="badge badge-accent">Report: {activeCase.report.score}/100</span>}
          </div>
        </div>

        <div className="tabs">
          <button className={`tab-btn ${tab === 'evidence' ? 'active' : ''}`} onClick={() => setTab('evidence')}>Evidence Explorer & Hasher</button>
          <button className={`tab-btn ${tab === 'timeline' ? 'active' : ''}`} onClick={() => setTab('timeline')}>Timeline Analysis</button>
          <button className={`tab-btn ${tab === 'custody' ? 'active' : ''}`} onClick={() => setTab('custody')}>Chain of Custody ({activeCase.custodyLog.length})</button>
          <button className={`tab-btn ${tab === 'report' ? 'active' : ''}`} onClick={() => setTab('report')}>Incident Report</button>
        </div>

        {tab === 'evidence' && (
          <div style={{ display: 'grid', gridTemplateColumns: '300px minmax(0, 1fr)', gap: 16, alignItems: 'start' }}>
            <div className="card stack" style={{ padding: 10, gap: 6 }}>
              {activeCase.evidenceItems.map((ev) => {
                const bagged = activeCase.collectedEvidenceIds.includes(ev.id);
                return (
                  <button
                    key={ev.id}
                    className={`nav-item ${ev.id === selectedEv.id ? 'active' : ''}`}
                    style={{ padding: '9px 10px' }}
                    onClick={() => {
                      setSelectedEvId(ev.id);
                      setComputedHash(null);
                    }}
                  >
                    <div style={{ minWidth: 0, flex: 1 }}>
                      <div className="row-between">
                        <span className="mono truncate" style={{ fontWeight: 600 }}>{ev.name}</span>
                        {bagged && <CheckCircle2 size={13} color="var(--accent-primary)" />}
                      </div>
                      <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>
                        {ev.type} • {ev.suspicious ? 'Suspicious' : 'Baseline'}
                      </div>
                    </div>
                  </button>
                );
              })}
            </div>

            <div className="card stack" style={{ gap: 14 }}>
              <div className="row-between" style={{ flexWrap: 'wrap', gap: 10 }}>
                <div>
                  <h2 className="mono">{selectedEv.path}</h2>
                  <div style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
                    {selectedEv.permissions} • {selectedEv.owner} • {selectedEv.sizeBytes} bytes
                  </div>
                </div>
                <div className="row">
                  <button
                    className="btn btn-sm btn-secondary"
                    onClick={async () => {
                      try {
                        const res = await api.forensicHash(activeCase.id, selectedEv.id);
                        applyPayload(res);
                        setComputedHash(res.hashes);
                        notify('SHA-256 and MD5 checksums calculated & logged to custody.');
                      } catch (err) {
                        notify(err instanceof Error ? err.message : 'Hash calculation failed.');
                      }
                    }}
                  >
                    <Fingerprint size={14} /> Compute Hashes
                  </button>
                  <button
                    className={`btn btn-sm ${isCollected ? '' : 'btn-primary'}`}
                    disabled={isCollected}
                    onClick={async () => {
                      try {
                        const res = await api.forensicCollect(activeCase.id, selectedEv.id);
                        applyPayload(res);
                        notify(`Preserved ${selectedEv.name} into Evidence Bag.`);
                      } catch (err) {
                        notify(err instanceof Error ? err.message : 'Evidence collection failed.');
                      }
                    }}
                  >
                    <ShieldCheck size={14} /> {isCollected ? 'Preserved' : 'Collect Evidence'}
                  </button>
                </div>
              </div>

              {selectedEv.suspiciousReason && (
                <div className="card-elevated" style={{ borderColor: 'rgba(255,181,71,0.45)', fontSize: '0.83rem' }}>
                  <strong>Indicator:</strong> {selectedEv.suspiciousReason}
                </div>
              )}

              <div className="grid-2" style={{ fontSize: '0.78rem' }}>
                <div className="card-elevated stack" style={{ gap: 3 }}>
                  <div className="stat-label">MACB Timestamps</div>
                  <div className="mono">Modified: {selectedEv.macb.modified}</div>
                  <div className="mono">Accessed: {selectedEv.macb.accessed}</div>
                  <div className="mono">Changed : {selectedEv.macb.changed}</div>
                  <div className="mono">Born    : {selectedEv.macb.born}</div>
                </div>
                <div className="card-elevated stack" style={{ gap: 4 }}>
                  <div className="stat-label">Integrity Checksums</div>
                  <div className="mono" style={{ fontSize: '0.7rem', wordBreak: 'break-all' }}>
                    SHA-256: {computedHash?.sha256 ?? selectedEv.sha256}
                  </div>
                  <div className="mono" style={{ fontSize: '0.7rem', wordBreak: 'break-all', color: 'var(--text-muted)' }}>
                    MD5: {computedHash?.md5 ?? selectedEv.md5}
                  </div>
                </div>
              </div>

              <div>
                <div className="stat-label" style={{ marginBottom: 4 }}>Artifact Contents</div>
                <div className="code-block">{selectedEv.content}</div>
              </div>

              <div>
                <div className="stat-label" style={{ marginBottom: 4 }}>Investigation Notes</div>
                <textarea
                  className="textarea"
                  value={notesDraft ?? activeCase.notes}
                  onChange={(e) => setNotesDraft(e.target.value)}
                  placeholder="Record observations, timestamps, and hypotheses..."
                />
                <button
                  className="btn btn-sm"
                  style={{ marginTop: 8 }}
                  onClick={async () => {
                    const updated = await api.forensicNotes(activeCase.id, notesDraft ?? activeCase.notes);
                    applyPayload(updated);
                    notify('Investigation notes saved.');
                  }}
                >
                  Save Notes
                </button>
              </div>
            </div>
          </div>
        )}

        {tab === 'timeline' && (
          <div className="card stack">
            <p style={{ fontSize: '0.84rem' }}>Flag every event that belongs to the suspicious compromise sequence.</p>
            {activeCase.timeline.map((t) => (
              <div
                key={t.id}
                className="card-elevated row-between"
                style={{ padding: '10px 12px', borderColor: t.flaggedByUser ? 'rgba(255,83,100,0.48)' : undefined }}
              >
                <div>
                  <div className="row" style={{ gap: 8 }}>
                    <span className="mono" style={{ fontSize: '0.76rem', color: 'var(--accent-secondary)' }}>{t.timestamp.replace('T', ' ').slice(0, 19)}</span>
                    <span className="badge badge-muted">{t.source}</span>
                    <span className={`badge ${t.severity === 'critical' ? 'badge-critical' : t.severity === 'high' ? 'badge-warning' : 'badge-info'}`}>{t.severity}</span>
                  </div>
                  <div style={{ fontSize: '0.86rem', marginTop: 4 }}>{t.event}</div>
                </div>
                <button
                  className={`btn btn-sm ${t.flaggedByUser ? 'btn-danger' : ''}`}
                  onClick={async () => {
                    const updated = await api.forensicTimeline(activeCase.id, t.id);
                    applyPayload(updated);
                  }}
                >
                  <Flag size={13} /> {t.flaggedByUser ? 'Flagged' : 'Flag Event'}
                </button>
              </div>
            ))}
          </div>
        )}

        {tab === 'custody' && (
          <div className="card table-wrap">
            {activeCase.custodyLog.length === 0 ? (
              <p>No Chain of Custody entries yet. Compute hashes or collect artifacts in Evidence Explorer.</p>
            ) : (
              <table className="table">
                <thead>
                  <tr><th>Timestamp</th><th>Action</th><th>Artifact</th><th>Actor</th><th>SHA-256 Digest</th></tr>
                </thead>
                <tbody>
                  {activeCase.custodyLog.map((c) => (
                    <tr key={c.id}>
                      <td className="mono" style={{ fontSize: '0.75rem' }}>{c.timestamp.slice(0, 19).replace('T', ' ')}</td>
                      <td><span className="badge badge-accent">{c.action}</span></td>
                      <td className="mono">{c.evidenceName}</td>
                      <td>{c.actor}</td>
                      <td className="mono" style={{ fontSize: '0.7rem', wordBreak: 'break-all' }}>{c.sha256.slice(0, 32)}...</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {tab === 'report' && (
          <div className="card stack" style={{ gap: 12 }}>
            <div className="row-between">
              <h3>Formal Incident Report Generator</h3>
              <button className="btn btn-sm btn-secondary" onClick={exportMarkdown}>
                <Download size={14} /> Export .md
              </button>
            </div>
            <label className="stack" style={{ gap: 4 }}>
              <span className="stat-label">Executive Summary</span>
              <textarea className="textarea" value={execSummary} onChange={(e) => setExecSummary(e.target.value)} placeholder="High-level summary of the compromise..." />
            </label>
            <label className="stack" style={{ gap: 4 }}>
              <span className="stat-label">Root Cause Analysis</span>
              <textarea className="textarea" value={rootCause} onChange={(e) => setRootCause(e.target.value)} placeholder="Weak credentials, cron persistence, SQLi, missing segmentation..." />
            </label>
            <label className="stack" style={{ gap: 4 }}>
              <span className="stat-label">Impact Assessment</span>
              <textarea className="textarea" value={impact} onChange={(e) => setImpact(e.target.value)} placeholder="Which hosts and synthetic assets were impacted..." />
            </label>
            <label className="stack" style={{ gap: 4 }}>
              <span className="stat-label">Containment Actions</span>
              <textarea className="textarea" value={containment} onChange={(e) => setContainment(e.target.value)} placeholder="Account lockout, firewall isolation, SHA-256 preservation..." />
            </label>
            <label className="stack" style={{ gap: 4 }}>
              <span className="stat-label">Prevention Recommendations</span>
              <textarea className="textarea" value={prevention} onChange={(e) => setPrevention(e.target.value)} placeholder="MFA, SIEM append-only forwarding, SFTP, parameterized queries..." />
            </label>
            <div>
              <button
                className="btn btn-primary"
                onClick={async () => {
                  const updated = await api.forensicReport(activeCase.id, {
                    executiveSummary: execSummary,
                    rootCause,
                    impactAssessment: impact,
                    containmentActions: containment,
                    preventionRecommendations: prevention,
                  });
                  applyPayload(updated);
                  notify('Forensic report graded and saved!');
                }}
              >
                Submit & Grade Incident Report
              </button>
            </div>
            {activeCase.report && (
              <div className="card-elevated stack" style={{ borderColor: 'rgba(0,214,163,0.45)' }}>
                <div className="row-between">
                  <h4>Graded Result</h4>
                  <span className="badge badge-accent">{activeCase.report.score}/100</span>
                </div>
                {activeCase.report.feedback.map((f) => <div key={f} style={{ fontSize: '0.83rem' }}>• {f}</div>)}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};

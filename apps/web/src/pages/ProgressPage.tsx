import React from 'react';
import { Award, CheckCircle2, Flame } from 'lucide-react';
import { useCyberForge } from '../context/CyberForgeContext';
import { SkillTreeGraph } from '../components/SkillTreeGraph';

export const ProgressPage: React.FC = () => {
  const { data, openInWorkspace } = useCyberForge();
  if (!data) return null;
  const { state, skillTree } = data;
  const prog = state.progression;

  const downloadCert = (certId: string, title: string, code: string) => {
    const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="840" height="520" viewBox="0 0 840 520">
      <rect width="840" height="520" fill="#090d14"/>
      <rect x="24" y="24" width="792" height="472" rx="16" fill="#101722" stroke="#00d6a3" stroke-width="3"/>
      <text x="420" y="100" text-anchor="middle" fill="#00d6a3" font-family="sans-serif" font-size="18" font-weight="700" letter-spacing="4">CYBERFORGE ACADEMY</text>
      <text x="420" y="175" text-anchor="middle" fill="#eaf0f8" font-family="sans-serif" font-size="34" font-weight="700">${title}</text>
      <text x="420" y="245" text-anchor="middle" fill="#8996a8" font-family="sans-serif" font-size="18">Awarded to</text>
      <text x="420" y="295" text-anchor="middle" fill="#4388ff" font-family="sans-serif" font-size="30" font-weight="700">${state.settings.learnerName}</text>
      <text x="420" y="425" text-anchor="middle" fill="#8996a8" font-family="monospace" font-size="14">Verification Code: ${code}</text>
    </svg>`;
    const blob = new Blob([svg], { type: 'image/svg+xml' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${certId}.svg`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="page-scroll">
      <div className="stack" style={{ gap: 22, maxWidth: 1320, margin: '0 auto' }}>
        <div className="row-between">
          <div>
            <h1>My Progress & Skill Tree</h1>
            <p>Track mastery across all 10 cybersecurity domains, daily challenges, and earned certificates.</p>
          </div>
          <span className="badge badge-warning"><Flame size={13} /> {prog.streakDays}-day streak</span>
        </div>

        <section className="stack" style={{ gap: 10 }}>
          <h2>Interactive Skill Tree (10 Categories)</h2>
          <SkillTreeGraph skills={skillTree} />
        </section>

        <section className="card stack" style={{ gap: 10 }}>
          <h2>Daily Challenges</h2>
          <div className="grid-2">
            {prog.dailyChallenges.map((dc) => (
              <div key={dc.id} className="card-elevated row-between" style={{ padding: 12, borderColor: dc.completed ? 'rgba(0,214,163,0.4)' : undefined }}>
                <div>
                  <div className="row" style={{ gap: 6 }}>
                    {dc.completed && <CheckCircle2 size={14} color="var(--accent-primary)" />}
                    <strong style={{ fontSize: '0.88rem' }}>{dc.title}</strong>
                  </div>
                  <div style={{ fontSize: '0.77rem', color: 'var(--text-secondary)', marginTop: 2 }}>{dc.description}</div>
                  <code style={{ fontSize: '0.73rem', color: 'var(--accent-primary)' }}>{dc.suggestedCommand}</code>
                </div>
                <div className="stack" style={{ alignItems: 'flex-end', gap: 6 }}>
                  <span className="badge badge-muted">+{dc.xpReward} XP</span>
                  {!dc.completed && (
                    <button className="btn btn-sm" onClick={() => void openInWorkspace('kali-network', dc.envId)}>Try</button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </section>

        <section className="card stack" style={{ gap: 10 }}>
          <h2>Completion Certificates</h2>
          {prog.certificates.length === 0 ? (
            <p>Complete 4 Academy lessons, Mission 3 (NexBank), a Forensics Report, or all 7 missions to unlock downloadable SVG certificates.</p>
          ) : (
            <div className="grid-2">
              {prog.certificates.map((cert) => (
                <div key={cert.id} className="card-elevated row-between" style={{ borderColor: 'rgba(0,214,163,0.4)' }}>
                  <div className="row" style={{ gap: 10 }}>
                    <Award size={26} color="var(--accent-primary)" />
                    <div>
                      <strong>{cert.title}</strong>
                      <div style={{ fontSize: '0.76rem', color: 'var(--text-secondary)' }}>{cert.subtitle}</div>
                      <div className="mono" style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>Code: {cert.verificationCode}</div>
                    </div>
                  </div>
                  <button className="btn btn-sm btn-primary" onClick={() => downloadCert(cert.id, cert.title, cert.verificationCode)}>
                    Download
                  </button>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
};

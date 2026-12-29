import React from 'react';
import type { DiagramSpec } from '@cyberforge/sim-core';

export const AcademyDiagram: React.FC<{ spec: DiagramSpec }> = ({ spec }) => {
  const renderDiagram = () => {
    switch (spec.type) {
      case 'linux_fs':
        return (
          <svg viewBox="0 0 600 150" style={{ width: '100%', height: 'auto' }}>
            <rect x="260" y="10" width="80" height="32" rx="6" fill="#172130" stroke="#00d6a3" />
            <text x="300" y="30" textAnchor="middle" fill="#eaf0f8" fontSize="13" fontFamily="JetBrains Mono">/</text>
            {[['/etc', 60, 'Configs'], ['/home/kali', 180, 'Workspace'], ['/var/log', 300, 'Auth & Syslog'], ['/tmp', 420, 'Staging'], ['/opt', 540, 'Tools']].map(([label, x, sub]) => (
              <g key={String(label)}>
                <line x1="300" y1="42" x2={Number(x)} y2="74" stroke="#4388ff" strokeWidth="1.5" />
                <rect x={Number(x) - 50} y="74" width="100" height="50" rx="6" fill="#101722" stroke="rgba(137,150,168,0.35)" />
                <text x={Number(x)} y="96" textAnchor="middle" fill="#00d6a3" fontSize="11" fontFamily="JetBrains Mono">{label}</text>
                <text x={Number(x)} y="114" textAnchor="middle" fill="#8996a8" fontSize="10">{sub}</text>
              </g>
            ))}
          </svg>
        );
      case 'sqli_flow':
        return (
          <svg viewBox="0 0 600 130" style={{ width: '100%', height: 'auto' }}>
            <rect x="16" y="14" width="270" height="100" rx="8" fill="rgba(255,83,100,0.08)" stroke="rgba(255,83,100,0.45)" />
            <text x="30" y="36" fill="#ff5364" fontSize="11" fontWeight="700">VULNERABLE: String Concatenation</text>
            <text x="30" y="62" fill="#eaf0f8" fontSize="10" fontFamily="JetBrains Mono">SELECT * WHERE q = '&apos; OR 1=1--'</text>
            <text x="30" y="88" fill="#8996a8" fontSize="10">User text alters query logic → Leaks rows</text>

            <rect x="314" y="14" width="270" height="100" rx="8" fill="rgba(0,214,163,0.08)" stroke="rgba(0,214,163,0.45)" />
            <text x="328" y="36" fill="#00d6a3" fontSize="11" fontWeight="700">SAFE: Parameterized Query</text>
            <text x="328" y="62" fill="#eaf0f8" fontSize="10" fontFamily="JetBrains Mono">SELECT * WHERE q = $1</text>
            <text x="328" y="88" fill="#8996a8" fontSize="10">Input bound strictly as literal text</text>
          </svg>
        );
      case 'hash_salt':
        return (
          <svg viewBox="0 0 600 130" style={{ width: '100%', height: 'auto' }}>
            <rect x="16" y="18" width="265" height="90" rx="8" fill="rgba(255,83,100,0.08)" stroke="rgba(255,83,100,0.4)" />
            <text x="30" y="42" fill="#ff5364" fontSize="11" fontWeight="700">Unsalted MD5 (Weak)</text>
            <text x="30" y="68" fill="#eaf0f8" fontSize="10" fontFamily="JetBrains Mono">"password123" → same hash every user</text>
            <text x="30" y="90" fill="#8996a8" fontSize="10">Rapid dictionary cracking</text>

            <rect x="318" y="18" width="265" height="90" rx="8" fill="rgba(0,214,163,0.08)" stroke="rgba(0,214,163,0.4)" />
            <text x="332" y="42" fill="#00d6a3" fontSize="11" fontWeight="700">Salted Argon2id / bcrypt</text>
            <text x="332" y="68" fill="#eaf0f8" fontSize="10" fontFamily="JetBrains Mono">pw + unique random salt + slow cost</text>
            <text x="332" y="90" fill="#8996a8" fontSize="10">Unique hashes &amp; high offline cost</text>
          </svg>
        );
      default: {
        const steps =
          spec.type === 'forensics_chain'
            ? ['Identify', 'Preserve', 'Hash (SHA-256)', 'Analyze Copy', 'Report']
            : spec.type === 'soc_pipeline'
            ? ['Host Telemetry', 'SIEM Collector', 'Detection Rule', 'Alert Queue', 'Response']
            : spec.type === 'wifi_sec'
            ? ['OPEN (None)', 'WEP (Broken)', 'WPA2-CCMP', 'WPA3-SAE', '+ IoT VLAN']
            : ['Client', 'DNS', 'Firewall ACL', 'App Tier', 'TLS / Logs'];
        return (
          <svg viewBox="0 0 600 96" style={{ width: '100%', height: 'auto' }}>
            {steps.map((label, i) => {
              const x = 14 + i * 118;
              return (
                <g key={label}>
                  <rect x={x} y="24" width="100" height="46" rx="8" fill="#101722" stroke={i === steps.length - 1 ? '#00d6a3' : '#4388ff'} />
                  <text x={x + 50} y="51" textAnchor="middle" fill="#eaf0f8" fontSize="11" fontWeight="600">{label}</text>
                  {i < steps.length - 1 && (
                    <text x={x + 109} y="52" textAnchor="middle" fill="#00d6a3" fontSize="14">→</text>
                  )}
                </g>
              );
            })}
          </svg>
        );
      }
    }
  };

  return (
    <div className="card-elevated stack" style={{ gap: 8 }}>
      <div className="row-between">
        <span style={{ fontWeight: 600, fontSize: '0.86rem' }}>{spec.title}</span>
        <span className="badge badge-info">Diagram</span>
      </div>
      <div style={{ background: 'var(--bg-terminal)', borderRadius: 8, padding: 10 }}>{renderDiagram()}</div>
      <div style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>{spec.caption}</div>
    </div>
  );
};

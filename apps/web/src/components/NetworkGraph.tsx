import React, { useState } from 'react';
import { ZoomIn, ZoomOut, RotateCcw } from 'lucide-react';
import type { VirtualEnvironment, VirtualHost } from '../types/sim';

interface NetworkGraphProps {
  env: VirtualEnvironment;
  selectedHostId?: string | null;
  onSelectHost?: (host: VirtualHost) => void;
  showUndiscoveredHints?: boolean;
}

const STATUS_COLORS: Record<VirtualHost['securityStatus'], string> = {
  secure: '#00d6a3',
  warning: '#ffb547',
  vulnerable: '#ff7a45',
  compromised: '#ff5364',
};

const ROLE_LABELS: Record<VirtualHost['role'], string> = {
  attacker: 'KALI',
  router: 'RTR',
  firewall: 'FW',
  dc: 'DC',
  web: 'WEB',
  api: 'API',
  auth: 'AUTH',
  files: 'FILE',
  database: 'DB',
  workstation: 'WS',
  siem: 'SIEM',
  ap: 'AP',
  phone: 'MOB',
  iot: 'IOT',
};

export const NetworkGraph: React.FC<NetworkGraphProps> = ({
  env,
  selectedHostId,
  onSelectHost,
  showUndiscoveredHints = true,
}) => {
  const [zoom, setZoom] = useState(1);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%', background: 'var(--bg-terminal)', border: '1px solid var(--border-subtle)', borderRadius: 'var(--radius-md)', overflow: 'hidden' }}>
      <div className="row-between" style={{ padding: '8px 12px', borderBottom: '1px solid rgba(137,150,168,0.16)', background: '#0c121c' }}>
        <div className="row" style={{ gap: 8 }}>
          <span style={{ fontWeight: 600, fontSize: '0.84rem', color: '#eaf0f8' }}>{env.name}</span>
          <span className="badge badge-info mono">{env.subnet}</span>
          <span style={{ fontSize: '0.73rem', color: '#8996a8' }}>
            {env.hosts.filter((h) => h.discovered).length}/{env.hosts.length} discovered
          </span>
        </div>
        <div className="row" style={{ gap: 4 }}>
          <button className="icon-btn" style={{ width: 26, height: 26 }} onClick={() => setZoom((z) => Math.max(0.7, z - 0.15))} title="Zoom out">
            <ZoomOut size={13} />
          </button>
          <button className="icon-btn" style={{ width: 26, height: 26 }} onClick={() => setZoom(1)} title="Reset zoom">
            <RotateCcw size={13} />
          </button>
          <button className="icon-btn" style={{ width: 26, height: 26 }} onClick={() => setZoom((z) => Math.min(1.45, z + 0.15))} title="Zoom in">
            <ZoomIn size={13} />
          </button>
        </div>
      </div>

      <div style={{ flex: 1, overflow: 'auto', display: 'flex', alignItems: 'center', justifyContent: 'center', padding: 10 }}>
        <svg
          viewBox="0 0 980 510"
          style={{ width: zoom === 1 ? '100%' : `${Math.round(zoom * 100)}%`, maxWidth: zoom === 1 ? '100%' : 'none', height: 'auto', maxHeight: '100%' }}
          role="img"
          aria-label={`Network topology for ${env.name}`}
        >
          {/* Zone bands */}
          <rect x="20" y="24" width="210" height="462" rx="12" fill="rgba(67,136,255,0.04)" stroke="rgba(67,136,255,0.16)" strokeDasharray="4 4" />
          <text x="34" y="46" fill="#5c6a7d" fontSize="11" fontWeight="600">ASSESSMENT / EDGE</text>

          <rect x="260" y="24" width="350" height="462" rx="12" fill="rgba(0,214,163,0.03)" stroke="rgba(0,214,163,0.14)" strokeDasharray="4 4" />
          <text x="274" y="46" fill="#5c6a7d" fontSize="11" fontWeight="600">DMZ / APPLICATION TIER</text>

          <rect x="640" y="24" width="320" height="462" rx="12" fill="rgba(255,181,71,0.03)" stroke="rgba(255,181,71,0.14)" strokeDasharray="4 4" />
          <text x="654" y="46" fill="#5c6a7d" fontSize="11" fontWeight="600">DATA / ENDPOINTS / SOC</text>

          {/* Connections */}
          {env.links.map((link) => {
            const from = env.hosts.find((h) => h.id === link.fromHostId);
            const to = env.hosts.find((h) => h.id === link.toHostId);
            if (!from || !to) return null;
            const bothSeen = from.discovered && to.discovered;
            return (
              <g key={link.id}>
                <line
                  x1={from.x}
                  y1={from.y}
                  x2={to.x}
                  y2={to.y}
                  stroke={bothSeen ? (link.encrypted ? '#00d6a3' : '#4388ff') : 'rgba(137,150,168,0.22)'}
                  strokeWidth={bothSeen ? 2 : 1.2}
                  strokeDasharray={bothSeen ? undefined : '5 5'}
                  opacity={bothSeen ? 0.85 : 0.6}
                />
                {link.label && (() => {
                  const shortLabel = link.label === 'Assessment VLAN' ? 'VLAN' : link.label;
                  const mx = (from.x + to.x) / 2;
                  const my = (from.y + to.y) / 2;
                  const w = Math.max(34, shortLabel.length * 6.2 + 12);
                  return (
                    <g>
                      <rect
                        x={mx - w / 2}
                        y={my - 9}
                        width={w}
                        height={16}
                        rx={8}
                        fill="#0c121c"
                        fillOpacity="0.92"
                        stroke="rgba(137,150,168,0.28)"
                        strokeWidth={0.8}
                      />
                      <text
                        x={mx}
                        y={my + 2}
                        textAnchor="middle"
                        fill="#a8b6c8"
                        fontSize="9.5"
                        fontWeight="500"
                      >
                        {shortLabel}
                      </text>
                    </g>
                  );
                })()}
              </g>
            );
          })}

          {/* Host nodes */}
          {env.hosts.map((host) => {
            const isSelected = host.id === selectedHostId;
            const color = host.discovered ? STATUS_COLORS[host.securityStatus] : '#5c6a7d';
            const openPorts = host.services.filter((s) => s.state === 'open').length;

            return (
              <g
                key={host.id}
                transform={`translate(${host.x}, ${host.y})`}
                style={{ cursor: 'pointer' }}
                onClick={() => onSelectHost?.(host)}
              >
                {isSelected && (
                  <circle r="34" fill="none" stroke="#00d6a3" strokeWidth="2" strokeDasharray="4 3" />
                )}
                <rect
                  x="-36"
                  y="-24"
                  width="72"
                  height="48"
                  rx="10"
                  fill={host.discovered ? '#131d2b' : '#0e141f'}
                  stroke={color}
                  strokeWidth={isSelected ? 2.4 : host.discovered ? 1.8 : 1.2}
                  strokeDasharray={host.discovered ? undefined : '3 3'}
                />
                <text
                  y="-3"
                  textAnchor="middle"
                  fill={host.discovered ? color : '#64748b'}
                  fontSize="11"
                  fontWeight="700"
                  fontFamily="JetBrains Mono, monospace"
                >
                  {ROLE_LABELS[host.role]}
                </text>
                <text
                  y="13"
                  textAnchor="middle"
                  fill="#8996a8"
                  fontSize="9"
                  fontFamily="JetBrains Mono, monospace"
                >
                  {host.discovered ? `${openPorts} open` : showUndiscoveredHints ? 'unseen' : '???'}
                </text>

                <text
                  y="40"
                  textAnchor="middle"
                  fill={host.discovered ? '#eaf0f8' : '#64748b'}
                  fontSize="11"
                  fontWeight="600"
                >
                  {host.discovered ? host.hostname : showUndiscoveredHints ? 'Undiscovered' : 'Hidden'}
                </text>
                <text
                  y="53"
                  textAnchor="middle"
                  fill="#8996a8"
                  fontSize="10"
                  fontFamily="JetBrains Mono, monospace"
                >
                  {host.discovered ? host.ip : 'Run nmap -sn'}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      <div className="row" style={{ padding: '7px 14px', gap: 14, borderTop: '1px solid rgba(137,150,168,0.14)', fontSize: '0.73rem', color: '#8996a8', flexWrap: 'wrap' }}>
        <span className="row" style={{ gap: 5 }}><span style={{ width: 8, height: 8, borderRadius: 99, background: '#00d6a3' }} /> Secure</span>
        <span className="row" style={{ gap: 5 }}><span style={{ width: 8, height: 8, borderRadius: 99, background: '#ffb547' }} /> Warning</span>
        <span className="row" style={{ gap: 5 }}><span style={{ width: 8, height: 8, borderRadius: 99, background: '#ff7a45' }} /> Vulnerable</span>
        <span className="row" style={{ gap: 5 }}><span style={{ width: 8, height: 8, borderRadius: 99, background: '#ff5364' }} /> Compromised</span>
        <span className="row" style={{ gap: 5 }}><span style={{ width: 8, height: 8, borderRadius: 99, background: '#5c6a7d' }} /> Undiscovered</span>
      </div>
    </div>
  );
};

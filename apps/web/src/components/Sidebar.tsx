import React, { useState } from 'react';
import {
  Activity,
  Award,
  BookOpen,
  ChevronLeft,
  ChevronRight,
  Flag,
  FolderSearch,
  LayoutDashboard,
  Network,
  Server,
  Settings,
  ShieldAlert,
  Terminal,
} from 'lucide-react';
import { BrandLogo } from './BrandLogo';
import { useCyberForge, type PageId } from '../context/CyberForgeContext';

const NAV_ITEMS: { id: PageId; label: string; icon: React.ComponentType<{ size?: number }> }[] = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'academy', label: 'Learning Academy', icon: BookOpen },
  { id: 'labs', label: 'Virtual Labs', icon: Server },
  { id: 'missions', label: 'Cyber Missions', icon: Flag },
  { id: 'workspace', label: 'Kali Workspace', icon: Terminal },
  { id: 'network', label: 'Network Explorer', icon: Network },
  { id: 'soc', label: 'Security Operations Center', icon: ShieldAlert },
  { id: 'forensics', label: 'Digital Forensics', icon: FolderSearch },
  { id: 'progress', label: 'My Progress', icon: Activity },
  { id: 'achievements', label: 'Achievements', icon: Award },
  { id: 'settings', label: 'Settings', icon: Settings },
];

export const Sidebar: React.FC = () => {
  const { activePage, setActivePage, data } = useCyberForge();
  const [collapsed, setCollapsed] = useState(false);

  const openAlerts = data?.state.socAlerts.filter((a) => a.status === 'new').length ?? 0;
  const prog = data?.state.progression;
  const xpInLevel = (prog?.totalXp ?? 0) % 300;
  const pct = Math.min(100, Math.round((xpInLevel / 300) * 100));

  return (
    <aside className={`sidebar ${collapsed ? 'collapsed' : ''}`} aria-label="Primary navigation">
      <div className="sidebar-brand">
        <div className="brand-group">
          <BrandLogo size={28} />
          {!collapsed && (
            <div style={{ minWidth: 0 }}>
              <div className="brand-title">CyberForge</div>
              <div className="brand-sub">Cyber Range</div>
            </div>
          )}
        </div>
        <button
          className="icon-btn"
          onClick={() => setCollapsed((v) => !v)}
          title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          aria-label="Toggle sidebar"
        >
          {collapsed ? <ChevronRight size={16} /> : <ChevronLeft size={16} />}
        </button>
      </div>

      <nav className="sidebar-nav">
        {NAV_ITEMS.map(({ id, label, icon: Icon }) => {
          const isActive = activePage === id;
          return (
            <button
              key={id}
              id={`nav-${id}`}
              className={`nav-item ${isActive ? 'active' : ''}`}
              onClick={() => setActivePage(id)}
              title={collapsed ? label : undefined}
            >
              <Icon size={17} />
              {!collapsed && <span className="truncate">{label}</span>}
              {!collapsed && id === 'soc' && openAlerts > 0 && (
                <span className="nav-badge">{openAlerts}</span>
              )}
            </button>
          );
        })}
      </nav>

      <div className="sidebar-profile">
        {collapsed ? (
          <div style={{ textAlign: 'center', fontWeight: 700, color: 'var(--accent-primary)' }}>
            L{prog?.level ?? 1}
          </div>
        ) : (
          <>
            <div className="row-between">
              <div>
                <div style={{ fontWeight: 600, fontSize: '0.86rem' }}>
                  {data?.state.settings.learnerName ?? 'Analyst'}
                </div>
                <div style={{ fontSize: '0.73rem', color: 'var(--text-muted)' }}>
                  {prog?.rankTitle ?? 'Security Apprentice'}
                </div>
              </div>
              <span className="badge badge-accent">LVL {prog?.level ?? 1}</span>
            </div>
            <div className="progress-track">
              <div className="progress-fill" style={{ width: `${pct}%` }} />
            </div>
            <div className="row-between" style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>
              <span>{prog?.totalXp ?? 0} XP</span>
              <span>{300 - xpInLevel} to next</span>
            </div>
          </>
        )}
      </div>
    </aside>
  );
};

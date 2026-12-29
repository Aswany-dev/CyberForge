import React from 'react';
import { BookMarked, Bot, ShieldCheck, Sparkles } from 'lucide-react';
import type { EnvironmentId } from '@cyberforge/sim-core';
import { useCyberForge } from '../context/CyberForgeContext';
import { api } from '../api';

const PAGE_TITLES: Record<string, string> = {
  overview: 'Command Overview',
  academy: 'Learning Academy',
  labs: 'Virtual Labs',
  missions: 'Cyber Missions',
  workspace: 'Kali Split Workspace',
  network: 'Network Explorer',
  soc: 'Security Operations Center',
  forensics: 'Digital Forensics Lab',
  progress: 'My Progress & Skill Tree',
  achievements: 'Achievements',
  settings: 'Settings & Preferences',
};

export const TopBar: React.FC = () => {
  const {
    data,
    activePage,
    applyPayload,
    notify,
    setCmdRefOpen,
    mentorOpen,
    setMentorOpen,
    activeMissionId,
    setActivePage,
  } = useCyberForge();

  const activeEnvId = data?.state.activeEnvId ?? 'corporate';
  const envs = data ? Object.values(data.state.environments) : [];
  const missionDef = data?.catalogs.missions.find((m) => m.id === activeMissionId);
  const missionProg = activeMissionId ? data?.state.progression.missionProgress[activeMissionId] : undefined;

  const handleEnvChange = async (e: React.ChangeEvent<HTMLSelectElement>) => {
    const next = e.target.value as EnvironmentId;
    try {
      const updated = await api.switchEnv(next);
      applyPayload(updated);
      notify(`Switched active range to ${updated.state.environments[next].name}`);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Unable to switch range.');
    }
  };

  return (
    <header className="topbar">
      <div className="topbar-left">
        <div style={{ fontFamily: 'var(--font-display)', fontWeight: 700, fontSize: '1.02rem' }}>
          {PAGE_TITLES[activePage] ?? 'CyberForge'}
        </div>
        <span className="badge badge-accent" title="All targets and traffic are strictly synthetic">
          <ShieldCheck size={12} /> Isolated Sandbox
        </span>
      </div>

      <div className="topbar-right">
        <label className="row" style={{ gap: 6, fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
          <span className="hide-sm">Range:</span>
          <select
            id="range-selector"
            className="select"
            style={{ width: 'auto', padding: '5px 9px', fontSize: '0.82rem' }}
            value={activeEnvId}
            onChange={handleEnvChange}
          >
            {envs.map((ev) => (
              <option key={ev.id} value={ev.id}>
                {ev.shortName} ({ev.subnet})
              </option>
            ))}
          </select>
        </label>

        {missionDef && missionProg?.status === 'in_progress' && (
          <button className="btn btn-sm btn-secondary" onClick={() => setActivePage('missions')}>
            <Sparkles size={13} />
            M{missionDef.number}: {missionProg.completedObjectiveIds.length}/{missionDef.objectives.length}
          </button>
        )}

        <button
          id="btn-cmd-ref"
          className="btn btn-sm"
          onClick={() => setCmdRefOpen(true)}
          title="Command Reference (Ctrl+K)"
        >
          <BookMarked size={14} /> Commands
        </button>

        <button
          id="btn-mentor-toggle"
          className={`btn btn-sm ${mentorOpen ? 'btn-primary' : 'btn-secondary'}`}
          onClick={() => setMentorOpen(!mentorOpen)}
          title="AI Cybersecurity Mentor (Ctrl+M)"
        >
          <Bot size={14} /> Mentor
        </button>
      </div>
    </header>
  );
};

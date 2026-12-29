import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { listen } from '@tauri-apps/api/event';
import type {
  CommandDoc,
  EnvironmentId,
  WorkspaceLayoutPreset,
} from '../types/sim';
import { api, isTauriRuntime, type HydratedPayload, type MutationPayload } from '../api';

export type PageId =
  | 'overview'
  | 'academy'
  | 'labs'
  | 'missions'
  | 'workspace'
  | 'network'
  | 'soc'
  | 'forensics'
  | 'progress'
  | 'achievements'
  | 'settings';

interface CyberForgeContextValue {
  data: HydratedPayload | null;
  commands: CommandDoc[];
  loading: boolean;
  error: string | null;
  activePage: PageId;
  setActivePage: (page: PageId) => void;
  workspacePreset: WorkspaceLayoutPreset;
  setWorkspacePreset: (preset: WorkspaceLayoutPreset) => void;
  activeLessonId: string | null;
  setActiveLessonId: (id: string | null) => void;
  activeMissionId: string | null;
  setActiveMissionId: (id: string | null) => void;
  activeForensicCaseId: string;
  setActiveForensicCaseId: (id: string) => void;
  mentorOpen: boolean;
  setMentorOpen: (open: boolean) => void;
  cmdRefOpen: boolean;
  setCmdRefOpen: (open: boolean) => void;
  toast: string | null;
  notify: (msg: string) => void;
  applyPayload: (payload: HydratedPayload | MutationPayload) => void;
  refresh: () => Promise<void>;
  openInWorkspace: (preset: WorkspaceLayoutPreset, envId?: EnvironmentId) => Promise<void>;
}

const Ctx = createContext<CyberForgeContextValue | null>(null);

export const CyberForgeProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [data, setData] = useState<HydratedPayload | null>(null);
  const [commands, setCommands] = useState<CommandDoc[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [activePage, setActivePage] = useState<PageId>('overview');
  const [workspacePreset, setWorkspacePreset] = useState<WorkspaceLayoutPreset>('kali-nexbank');
  const [activeLessonId, setActiveLessonId] = useState<string | null>('l1-1');
  const [activeMissionId, setActiveMissionId] = useState<string | null>('m1-network-assessment');
  const [activeForensicCaseId, setActiveForensicCaseId] = useState<string>('case-ws-alice');
  const [mentorOpen, setMentorOpen] = useState(false);
  const [cmdRefOpen, setCmdRefOpen] = useState(false);
  const [toast, setToast] = useState<string | null>(null);

  const notify = useCallback((msg: string) => {
    setToast(msg);
    setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 3600);
  }, []);

  const applyPayload = useCallback((payload: HydratedPayload | MutationPayload) => {
    setData((prev) => {
      const catalogs = payload.catalogs ?? prev?.catalogs;
      if (!catalogs) return prev;
      return { state: payload.state, skillTree: payload.skillTree, catalogs };
    });
    const s = payload.state.settings;
    document.documentElement.setAttribute('data-theme', s.theme);
    document.documentElement.setAttribute('data-contrast', s.highContrast ? 'high' : 'normal');
    document.documentElement.setAttribute('data-reduced-motion', s.reducedMotion ? 'true' : 'false');
    document.documentElement.style.setProperty('--term-font', `'${s.terminalFont}', monospace`);
    document.documentElement.style.setProperty('--term-size', `${s.terminalFontSize}px`);
  }, []);

  const refresh = useCallback(async () => {
    try {
      const [payload, cmdRes] = await Promise.all([api.getState(), api.getCommands()]);
      applyPayload(payload);
      setCommands(cmdRes.commands);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reach CyberForge simulation engine');
    } finally {
      setLoading(false);
    }
  }, [applyPayload]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  // Real-time event sync: native Tauri events in desktop app, SSE fallback in browser preview
  useEffect(() => {
    if (isTauriRuntime()) {
      let unlistenSoc: (() => void) | undefined;
      let unlistenMission: (() => void) | undefined;
      let disposed = false;
      const sync = () => {
        void api.getState().then(applyPayload).catch(() => {});
      };
      void Promise.all([
        listen('cyberforge:soc_event', sync),
        listen('cyberforge:mission_update', sync),
      ]).then(([u1, u2]) => {
        if (disposed) {
          u1();
          u2();
        } else {
          unlistenSoc = u1;
          unlistenMission = u2;
        }
      });
      return () => {
        disposed = true;
        unlistenSoc?.();
        unlistenMission?.();
      };
    }

    const es = new EventSource('/api/events');
    const handler = () => {
      void api.getState().then(applyPayload).catch(() => {});
    };
    es.addEventListener('soc_event', handler);
    es.addEventListener('mission_update', handler);
    return () => {
      es.close();
    };
  }, [applyPayload]);

  // Keyboard shortcuts
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCmdRefOpen((v) => !v);
      }
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'm') {
        e.preventDefault();
        setMentorOpen((v) => !v);
      }
      if (e.key === 'F11' && isTauriRuntime()) {
        e.preventDefault();
        void api.toggleFullscreen().catch(() => {});
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const openInWorkspace = useCallback(
    async (preset: WorkspaceLayoutPreset, envId?: EnvironmentId) => {
      if (envId) {
        const updated = await api.switchEnv(envId);
        applyPayload(updated);
      }
      setWorkspacePreset(preset);
      setActivePage('workspace');
    },
    [applyPayload]
  );

  return (
    <Ctx.Provider
      value={{
        data,
        commands,
        loading,
        error,
        activePage,
        setActivePage,
        workspacePreset,
        setWorkspacePreset,
        activeLessonId,
        setActiveLessonId,
        activeMissionId,
        setActiveMissionId,
        activeForensicCaseId,
        setActiveForensicCaseId,
        mentorOpen,
        setMentorOpen,
        cmdRefOpen,
        setCmdRefOpen,
        toast,
        notify,
        applyPayload,
        refresh,
        openInWorkspace,
      }}
    >
      {children}
    </Ctx.Provider>
  );
};

export function useCyberForge() {
  const ctx = useContext(Ctx);
  if (!ctx) throw new Error('useCyberForge must be used inside CyberForgeProvider');
  return ctx;
}

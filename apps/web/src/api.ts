import { invoke } from '@tauri-apps/api/core';
import type { CyberForgeDesktopInfo } from './desktop';
import type {
  AlertStatus,
  CommandDoc,
  CurriculumLevel,
  DifficultyLevel,
  EnvironmentId,
  KaliToolDoc,
  MissionDefinition,
  SavedWorkspaceLayout,
  SimulationState,
  SkillNode,
  UserSettings,
} from './types/sim';

export interface HydratedPayload {
  state: SimulationState;
  skillTree: SkillNode[];
  catalogs: {
    commandsCount: number;
    missions: MissionDefinition[];
    curriculum: CurriculumLevel[];
    tools: KaliToolDoc[];
  };
}

export interface MutationPayload {
  state: SimulationState;
  skillTree: SkillNode[];
  catalogs?: HydratedPayload['catalogs'];
}

export function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

async function req<T>(url: string, options?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(options?.headers ?? {}) },
    ...options,
  });
  const text = await res.text();
  let data: Record<string, unknown> | null = null;
  if (text) {
    try {
      data = JSON.parse(text) as Record<string, unknown>;
    } catch {
      data = null;
    }
  }
  if (!res.ok) {
    const msg =
      (typeof data?.error === 'string' && data.error) ||
      (text ? text.replace(/\s+/g, ' ').slice(0, 140) : '') ||
      `Request failed (${res.status})`;
    throw new Error(`HTTP ${res.status}: ${msg}`);
  }
  if (data === null) {
    throw new Error(`Invalid JSON response from ${url}`);
  }
  return data as T;
}

export const api = {
  getDesktopInfo: (): Promise<CyberForgeDesktopInfo | null> =>
    isTauriRuntime() ? invoke<CyberForgeDesktopInfo>('get_desktop_info') : Promise.resolve(null),

  toggleFullscreen: (): Promise<boolean> =>
    isTauriRuntime() ? invoke<boolean>('toggle_fullscreen') : Promise.resolve(false),

  getState: (): Promise<HydratedPayload> =>
    isTauriRuntime() ? invoke<HydratedPayload>('get_state') : req<HydratedPayload>('/api/state'),

  getCommands: (): Promise<{ commands: CommandDoc[] }> =>
    isTauriRuntime()
      ? invoke<{ commands: CommandDoc[] }>('get_commands')
      : req<{ commands: CommandDoc[] }>('/api/commands'),

  execCommand: (sessionId: string, command: string) =>
    isTauriRuntime()
      ? invoke<MutationPayload & { result: { output: string; exitCode: number; isIsolationBlock?: boolean } }>(
          'exec_command',
          { sessionId, command }
        )
      : req<MutationPayload & { result: { output: string; exitCode: number; isIsolationBlock?: boolean } }>(
          '/api/terminal/exec',
          { method: 'POST', body: JSON.stringify({ sessionId, command }) }
        ),

  autocomplete: (sessionId: string, input: string) =>
    isTauriRuntime()
      ? invoke<{ suggestions: string[]; validation: { valid: boolean; commandRecognized: boolean; hint?: string } }>(
          'autocomplete',
          { sessionId, input }
        )
      : req<{ suggestions: string[]; validation: { valid: boolean; commandRecognized: boolean; hint?: string } }>(
          '/api/terminal/complete',
          { method: 'POST', body: JSON.stringify({ sessionId, input }) }
        ),

  createSession: (title?: string) =>
    isTauriRuntime()
      ? invoke<{ session: { id: string }; state: SimulationState }>('create_session', { title: title ?? null })
      : req<{ session: { id: string }; state: SimulationState }>('/api/terminal/session', {
          method: 'POST',
          body: JSON.stringify({ title }),
        }),

  deleteSession: (id: string) =>
    isTauriRuntime()
      ? invoke<{ ok: boolean; state: SimulationState }>('delete_session', { id })
      : req<{ ok: boolean; state: SimulationState }>(`/api/terminal/session/${id}`, { method: 'DELETE' }),

  switchEnv: (envId: EnvironmentId) =>
    isTauriRuntime()
      ? invoke<MutationPayload>('switch_env', { envId })
      : req<MutationPayload>('/api/environments/switch', { method: 'POST', body: JSON.stringify({ envId }) }),

  setDifficulty: (envId: EnvironmentId, difficulty: DifficultyLevel) =>
    isTauriRuntime()
      ? invoke<MutationPayload>('set_difficulty', { envId, difficulty })
      : req<MutationPayload>('/api/environments/difficulty', {
          method: 'POST',
          body: JSON.stringify({ envId, difficulty }),
        }),

  resetEnv: (envId: EnvironmentId) =>
    isTauriRuntime()
      ? invoke<MutationPayload>('reset_env', { envId })
      : req<MutationPayload>('/api/environments/reset', { method: 'POST', body: JSON.stringify({ envId }) }),

  firewallAction: (body: Record<string, unknown>) =>
    isTauriRuntime()
      ? invoke<MutationPayload>('firewall_action', { body })
      : req<MutationPayload>('/api/network/firewall', { method: 'POST', body: JSON.stringify(body) }),

  remediateVuln: (id: string) =>
    isTauriRuntime()
      ? invoke<MutationPayload & { result: { ok: boolean; summary: string } }>('remediate_vuln', { id })
      : req<MutationPayload & { result: { ok: boolean; summary: string } }>(
          `/api/vulnerabilities/${id}/remediate`,
          { method: 'POST' }
        ),

  nexbankAction: (action: string, payload: Record<string, string>) =>
    isTauriRuntime()
      ? invoke<MutationPayload & { result: Record<string, unknown> }>('nexbank_action', { action, payload })
      : req<MutationPayload & { result: Record<string, unknown> }>('/api/webapp/nexbank/action', {
          method: 'POST',
          body: JSON.stringify({ action, payload }),
        }),

  vulnshopAction: (action: string, payload: Record<string, string>) =>
    isTauriRuntime()
      ? invoke<MutationPayload & { result: Record<string, unknown> }>('vulnshop_action', { action, payload })
      : req<MutationPayload & { result: Record<string, unknown> }>('/api/webapp/vulnshop/action', {
          method: 'POST',
          body: JSON.stringify({ action, payload }),
        }),

  submitQuiz: (lessonId: string, answers: Record<string, number>) =>
    isTauriRuntime()
      ? invoke<MutationPayload & { result: { passed: boolean; correctCount: number; total: number; completed: boolean } }>(
          'submit_quiz',
          { lessonId, answers }
        )
      : req<MutationPayload & { result: { passed: boolean; correctCount: number; total: number; completed: boolean } }>(
          `/api/academy/lesson/${lessonId}/quiz`,
          { method: 'POST', body: JSON.stringify({ answers }) }
        ),

  completeLesson: (lessonId: string) =>
    isTauriRuntime()
      ? invoke<MutationPayload>('complete_lesson', { lessonId })
      : req<MutationPayload>(`/api/academy/lesson/${lessonId}/complete`, { method: 'POST' }),

  startMission: (id: string) =>
    isTauriRuntime()
      ? invoke<MutationPayload>('start_mission', { id })
      : req<MutationPayload>(`/api/missions/${id}/start`, { method: 'POST' }),

  missionHint: (id: string) =>
    isTauriRuntime()
      ? invoke<MutationPayload & { hint: string }>('mission_hint', { id })
      : req<MutationPayload & { hint: string }>(`/api/missions/${id}/hint`, { method: 'POST' }),

  submitMission: (id: string, recommendations: string) =>
    isTauriRuntime()
      ? invoke<MutationPayload & { report: Record<string, unknown> }>('submit_mission', { id, recommendations })
      : req<MutationPayload & { report: Record<string, unknown> }>(`/api/missions/${id}/submit`, {
          method: 'POST',
          body: JSON.stringify({ recommendations }),
        }),

  updateAlert: (id: string, status: AlertStatus, note?: string) =>
    isTauriRuntime()
      ? invoke<MutationPayload>('update_alert', { id, status, note: note ?? null })
      : req<MutationPayload>(`/api/soc/alerts/${id}/status`, {
          method: 'POST',
          body: JSON.stringify({ status, note }),
        }),

  toggleRule: (id: string) =>
    isTauriRuntime()
      ? invoke<MutationPayload>('toggle_rule', { id })
      : req<MutationPayload>(`/api/soc/rules/${id}/toggle`, { method: 'POST' }),

  forensicCollect: (caseId: string, evidenceId: string, note?: string) =>
    isTauriRuntime()
      ? invoke<MutationPayload>('forensic_collect', { caseId, evidenceId, note: note ?? null })
      : req<MutationPayload>(`/api/forensics/${caseId}/collect`, {
          method: 'POST',
          body: JSON.stringify({ evidenceId, note }),
        }),

  forensicHash: (caseId: string, evidenceId: string) =>
    isTauriRuntime()
      ? invoke<MutationPayload & { hashes: { sha256: string; md5: string } }>('forensic_hash', {
          caseId,
          evidenceId,
        })
      : req<MutationPayload & { hashes: { sha256: string; md5: string } }>(`/api/forensics/${caseId}/hash`, {
          method: 'POST',
          body: JSON.stringify({ evidenceId }),
        }),

  forensicTimeline: (caseId: string, entryId: string) =>
    isTauriRuntime()
      ? invoke<MutationPayload>('forensic_timeline', { caseId, entryId })
      : req<MutationPayload>(`/api/forensics/${caseId}/timeline`, {
          method: 'POST',
          body: JSON.stringify({ entryId }),
        }),

  forensicNotes: (caseId: string, notes: string) =>
    isTauriRuntime()
      ? invoke<MutationPayload>('forensic_notes', { caseId, notes })
      : req<MutationPayload>(`/api/forensics/${caseId}/notes`, {
          method: 'POST',
          body: JSON.stringify({ notes }),
        }),

  forensicReport: (caseId: string, payload: Record<string, string>) =>
    isTauriRuntime()
      ? invoke<MutationPayload>('forensic_report', { caseId, payload })
      : req<MutationPayload>(`/api/forensics/${caseId}/report`, {
          method: 'POST',
          body: JSON.stringify(payload),
        }),

  askMentor: (
    question: string,
    context?: { activePage?: string; activeLessonId?: string; activeMissionId?: string }
  ) =>
    isTauriRuntime()
      ? invoke<MutationPayload>('ask_mentor', { question, context: context ?? null })
      : req<MutationPayload>('/api/mentor/ask', {
          method: 'POST',
          body: JSON.stringify({ question, context }),
        }),

  saveWorkspace: (layout: Omit<SavedWorkspaceLayout, 'id' | 'createdAt'>) =>
    isTauriRuntime()
      ? invoke<MutationPayload>('save_workspace', {
          name: layout.name,
          preset: layout.preset,
          envId: layout.envId,
          splitRatio: layout.splitRatio,
          showAttackChain: layout.showAttackChain,
        })
      : req<MutationPayload>('/api/workspaces/save', { method: 'POST', body: JSON.stringify(layout) }),

  deleteWorkspace: (id: string) =>
    isTauriRuntime()
      ? invoke<MutationPayload>('delete_workspace', { id })
      : req<MutationPayload>(`/api/workspaces/${id}`, { method: 'DELETE' }),

  saveSettings: (patch: Partial<UserSettings>) =>
    isTauriRuntime()
      ? invoke<MutationPayload>('save_settings', { patch })
      : req<MutationPayload>('/api/settings', { method: 'POST', body: JSON.stringify(patch) }),

  exportProgress: (): Promise<Record<string, unknown>> =>
    isTauriRuntime()
      ? invoke<Record<string, unknown>>('export_progress')
      : req<Record<string, unknown>>('/api/progress/export'),

  resetProgress: () =>
    isTauriRuntime()
      ? invoke<MutationPayload>('reset_progress')
      : req<MutationPayload>('/api/progress/reset', { method: 'POST' }),
};

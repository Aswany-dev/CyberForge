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
} from '@cyberforge/sim-core';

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
  getState: () => req<HydratedPayload>('/api/state'),
  getCommands: () => req<{ commands: CommandDoc[] }>('/api/commands'),
  execCommand: (sessionId: string, command: string) =>
    req<MutationPayload & { result: { output: string; exitCode: number; isIsolationBlock?: boolean } }>('/api/terminal/exec', {
      method: 'POST',
      body: JSON.stringify({ sessionId, command }),
    }),
  autocomplete: (sessionId: string, input: string) =>
    req<{ suggestions: string[]; validation: { valid: boolean; commandRecognized: boolean; hint?: string } }>('/api/terminal/complete', {
      method: 'POST',
      body: JSON.stringify({ sessionId, input }),
    }),
  createSession: (title?: string) =>
    req<{ session: { id: string }; state: SimulationState }>('/api/terminal/session', {
      method: 'POST',
      body: JSON.stringify({ title }),
    }),
  deleteSession: (id: string) => req<{ ok: boolean; state: SimulationState }>(`/api/terminal/session/${id}`, { method: 'DELETE' }),
  switchEnv: (envId: EnvironmentId) =>
    req<MutationPayload>('/api/environments/switch', { method: 'POST', body: JSON.stringify({ envId }) }),
  setDifficulty: (envId: EnvironmentId, difficulty: DifficultyLevel) =>
    req<MutationPayload>('/api/environments/difficulty', { method: 'POST', body: JSON.stringify({ envId, difficulty }) }),
  resetEnv: (envId: EnvironmentId) =>
    req<MutationPayload>('/api/environments/reset', { method: 'POST', body: JSON.stringify({ envId }) }),
  firewallAction: (body: Record<string, unknown>) =>
    req<MutationPayload>('/api/network/firewall', { method: 'POST', body: JSON.stringify(body) }),
  remediateVuln: (id: string) =>
    req<MutationPayload & { result: { ok: boolean; summary: string } }>(`/api/vulnerabilities/${id}/remediate`, { method: 'POST' }),
  nexbankAction: (action: string, payload: Record<string, string>) =>
    req<MutationPayload & { result: Record<string, unknown> }>('/api/webapp/nexbank/action', {
      method: 'POST',
      body: JSON.stringify({ action, payload }),
    }),
  vulnshopAction: (action: string, payload: Record<string, string>) =>
    req<MutationPayload & { result: Record<string, unknown> }>('/api/webapp/vulnshop/action', {
      method: 'POST',
      body: JSON.stringify({ action, payload }),
    }),
  submitQuiz: (lessonId: string, answers: Record<string, number>) =>
    req<MutationPayload & { result: { passed: boolean; correctCount: number; total: number; completed: boolean } }>(
      `/api/academy/lesson/${lessonId}/quiz`,
      { method: 'POST', body: JSON.stringify({ answers }) }
    ),
  completeLesson: (lessonId: string) =>
    req<MutationPayload>(`/api/academy/lesson/${lessonId}/complete`, { method: 'POST' }),
  startMission: (id: string) => req<MutationPayload>(`/api/missions/${id}/start`, { method: 'POST' }),
  missionHint: (id: string) => req<MutationPayload & { hint: string }>(`/api/missions/${id}/hint`, { method: 'POST' }),
  submitMission: (id: string, recommendations: string) =>
    req<MutationPayload & { report: Record<string, unknown> }>(`/api/missions/${id}/submit`, {
      method: 'POST',
      body: JSON.stringify({ recommendations }),
    }),
  updateAlert: (id: string, status: AlertStatus, note?: string) =>
    req<MutationPayload>(`/api/soc/alerts/${id}/status`, { method: 'POST', body: JSON.stringify({ status, note }) }),
  toggleRule: (id: string) => req<MutationPayload>(`/api/soc/rules/${id}/toggle`, { method: 'POST' }),
  forensicCollect: (caseId: string, evidenceId: string, note?: string) =>
    req<MutationPayload>(`/api/forensics/${caseId}/collect`, { method: 'POST', body: JSON.stringify({ evidenceId, note }) }),
  forensicHash: (caseId: string, evidenceId: string) =>
    req<MutationPayload & { hashes: { sha256: string; md5: string } }>(`/api/forensics/${caseId}/hash`, {
      method: 'POST',
      body: JSON.stringify({ evidenceId }),
    }),
  forensicTimeline: (caseId: string, entryId: string) =>
    req<MutationPayload>(`/api/forensics/${caseId}/timeline`, { method: 'POST', body: JSON.stringify({ entryId }) }),
  forensicNotes: (caseId: string, notes: string) =>
    req<MutationPayload>(`/api/forensics/${caseId}/notes`, { method: 'POST', body: JSON.stringify({ notes }) }),
  forensicReport: (caseId: string, payload: Record<string, string>) =>
    req<MutationPayload>(`/api/forensics/${caseId}/report`, { method: 'POST', body: JSON.stringify(payload) }),
  askMentor: (question: string, context?: { activePage?: string; activeLessonId?: string; activeMissionId?: string }) =>
    req<MutationPayload>('/api/mentor/ask', { method: 'POST', body: JSON.stringify({ question, context }) }),
  saveWorkspace: (layout: Omit<SavedWorkspaceLayout, 'id' | 'createdAt'>) =>
    req<MutationPayload>('/api/workspaces/save', { method: 'POST', body: JSON.stringify(layout) }),
  deleteWorkspace: (id: string) => req<MutationPayload>(`/api/workspaces/${id}`, { method: 'DELETE' }),
  saveSettings: (patch: Partial<UserSettings>) =>
    req<MutationPayload>('/api/settings', { method: 'POST', body: JSON.stringify(patch) }),
  resetProgress: () => req<MutationPayload>('/api/progress/reset', { method: 'POST' }),
};

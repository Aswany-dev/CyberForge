import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

const invokeMock = vi.fn();

vi.mock('@tauri-apps/api/core', () => ({
  invoke: (...args: unknown[]) => invokeMock(...args),
}));

import { api, isTauriRuntime } from '../api';

describe('CyberForge Frontend API Transport', () => {
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    invokeMock.mockReset();
    delete (globalThis as { window?: unknown }).window;
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    delete (globalThis as { window?: unknown }).window;
  });

  it('routes all calls through Tauri 2 invoke() when __TAURI_INTERNALS__ is present', async () => {
    (globalThis as unknown as { window?: Record<string, unknown> }).window = {
      __TAURI_INTERNALS__: {},
    };
    expect(isTauriRuntime()).toBe(true);

    invokeMock.mockResolvedValue({ ok: true });
    await api.getState();
    expect(invokeMock).toHaveBeenLastCalledWith('get_state');

    await api.getDesktopInfo();
    expect(invokeMock).toHaveBeenLastCalledWith('get_desktop_info');

    await api.execCommand('term-1', 'nmap -sn 10.42.0.0/24');
    expect(invokeMock).toHaveBeenLastCalledWith('exec_command', {
      sessionId: 'term-1',
      command: 'nmap -sn 10.42.0.0/24',
    });

    await api.switchEnv('nexbank');
    expect(invokeMock).toHaveBeenLastCalledWith('switch_env', { envId: 'nexbank' });

    await api.nexbankAction('search_transactions', { query: "' OR '1'='1" });
    expect(invokeMock).toHaveBeenLastCalledWith('nexbank_action', {
      action: 'search_transactions',
      payload: { query: "' OR '1'='1" },
    });

    await api.remediateVuln('nb-v-sqli');
    expect(invokeMock).toHaveBeenLastCalledWith('remediate_vuln', { id: 'nb-v-sqli' });

    await api.saveWorkspace({
      name: 'Lab Layout',
      preset: 'kali-nexbank',
      envId: 'nexbank',
      splitRatio: 50,
      showAttackChain: true,
    });
    expect(invokeMock).toHaveBeenLastCalledWith('save_workspace', {
      name: 'Lab Layout',
      preset: 'kali-nexbank',
      envId: 'nexbank',
      splitRatio: 50,
      showAttackChain: true,
    });

    await api.exportProgress();
    expect(invokeMock).toHaveBeenLastCalledWith('export_progress');

    await api.resetProgress();
    expect(invokeMock).toHaveBeenLastCalledWith('reset_progress');
  });

  it('falls back to loopback /api/* fetch and throws structured HTTP errors in browser preview mode', async () => {
    expect(isTauriRuntime()).toBe(false);

    const fetchMock = vi.fn().mockResolvedValueOnce({
      ok: true,
      status: 200,
      text: async () => JSON.stringify({ commands: [] }),
    });
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const res = await api.getCommands();
    expect(res.commands).toEqual([]);
    expect(fetchMock).toHaveBeenCalledWith('/api/commands', expect.any(Object));

    const errFetch = vi.fn().mockResolvedValueOnce({
      ok: false,
      status: 404,
      text: async () => JSON.stringify({ error: 'Lesson not found' }),
    });
    globalThis.fetch = errFetch as unknown as typeof fetch;

    await expect(api.completeLesson('missing-id')).rejects.toThrow('HTTP 404: Lesson not found');
  });
});

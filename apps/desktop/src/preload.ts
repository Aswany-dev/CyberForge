import { contextBridge, ipcRenderer } from 'electron';

export interface DesktopInfo {
  version: string;
  platform: string;
  arch: string;
  mode: 'installed' | 'portable';
  dataDir: string;
  logFile: string;
  isolation: 'strict-offline-sandbox';
  electronVersion: string;
  nodeVersion: string;
}

export interface StartupStatus {
  phase: 'init' | 'database' | 'backend' | 'health' | 'ready' | 'error';
  message: string;
  progress: number;
  detail?: string;
}

contextBridge.exposeInMainWorld('cyberforgeDesktop', {
  isDesktop: true as const,
  getInfo: (): Promise<DesktopInfo> => ipcRenderer.invoke('desktop:get-info'),
  toggleFullscreen: (): Promise<boolean> => ipcRenderer.invoke('desktop:toggle-fullscreen'),
  retryStartup: (): Promise<void> => ipcRenderer.invoke('desktop:retry-startup'),
  quitApp: (): Promise<void> => ipcRenderer.invoke('desktop:quit'),
  onStartupStatus: (callback: (status: StartupStatus) => void): (() => void) => {
    const listener = (_event: Electron.IpcRendererEvent, payload: StartupStatus) => {
      if (!payload || typeof payload !== 'object') return;
      if (typeof payload.message !== 'string' || typeof payload.progress !== 'number') return;
      callback({
        phase: payload.phase,
        message: payload.message,
        progress: payload.progress,
        detail: typeof payload.detail === 'string' ? payload.detail : undefined,
      });
    };
    ipcRenderer.on('desktop:startup-status', listener);
    return () => ipcRenderer.removeListener('desktop:startup-status', listener);
  },
});

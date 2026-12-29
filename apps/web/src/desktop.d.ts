export interface CyberForgeDesktopInfo {
  version: string;
  platform: string;
  arch: string;
  mode: 'installed' | 'portable';
  dataDir: string;
  dbPath: string;
  logFile: string;
  isolation: 'strict-offline-sandbox';
  tauriVersion: string;
  rustEngineVersion: string;
}

declare global {
  interface Window {
    __TAURI_INTERNALS__?: Record<string, unknown>;
  }
}

export {};

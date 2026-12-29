export interface CyberForgeDesktopInfo {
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

export interface CyberForgeDesktopBridge {
  isDesktop: true;
  getInfo: () => Promise<CyberForgeDesktopInfo>;
  toggleFullscreen: () => Promise<boolean>;
}

declare global {
  interface Window {
    cyberforgeDesktop?: CyberForgeDesktopBridge;
  }
}

export {};

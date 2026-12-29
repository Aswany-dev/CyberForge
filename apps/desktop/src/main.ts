import { app, BrowserWindow, dialog, ipcMain, Menu, screen, session, type WebContents } from 'electron';
import fs from 'node:fs';
import path from 'node:path';
import { CYBERFORGE_VERSION } from '@cyberforge/sim-core';
import { DesktopBackend } from './backend.js';
import { createDesktopLogger } from './logger.js';
import { prepareDatabasePath, resolveDesktopPaths } from './paths.js';
import { buildDesktopCsp, isAllowedNavigationUrl, isAllowedRequestUrl } from './security.js';
import { loadWindowState, MIN_WINDOW_HEIGHT, MIN_WINDOW_WIDTH, saveWindowState } from './windowState.js';

const IS_SMOKE_TEST = process.env.CYBERFORGE_SMOKE_TEST === '1';
const VERIFY_PERSISTENCE = process.env.CYBERFORGE_SMOKE_TEST_VERIFY_PERSISTENCE === '1';

if (IS_SMOKE_TEST) {
  app.disableHardwareAcceleration();
}

app.setName('CyberForge');
if (process.platform === 'win32') {
  app.setAppUserModelId('com.aswanydev.cyberforge');
}

const desktopPaths = resolveDesktopPaths({
  appDataDir: app.getPath('appData'),
  portableDir: process.env.PORTABLE_EXECUTABLE_DIR,
  overrideDataDir: process.env.CYBERFORGE_DATA_DIR,
});

app.setPath('userData', desktopPaths.dataDir);
const logger = createDesktopLogger(desktopPaths.logFile);
const backend = new DesktopBackend();

let splashWindow: BrowserWindow | null = null;
let mainWindow: BrowserWindow | null = null;
let isShuttingDown = false;
let startupInProgress = false;
let sessionHardened = false;

function resolveStaticWebDir(): string {
  const candidates = app.isPackaged
    ? [path.join(process.resourcesPath, 'web')]
    : [
        path.resolve(__dirname, '../../stage-resources/web'),
        path.resolve(__dirname, '../../../web/dist'),
      ];
  const found = candidates.find((p) => fs.existsSync(path.join(p, 'index.html')));
  if (!found) {
    throw new Error(`Compiled frontend bundle not found. Checked: ${candidates.join(', ')}`);
  }
  return found;
}

function resolveIconPath(): string | undefined {
  const fileName = process.platform === 'win32' ? 'icon.ico' : 'icon.png';
  const candidates = app.isPackaged
    ? [path.join(process.resourcesPath, 'assets', fileName)]
    : [
        path.resolve(__dirname, '../../stage-resources/assets', fileName),
        path.resolve(__dirname, '../../resources', fileName),
      ];
  return candidates.find((p) => fs.existsSync(p));
}

function resolveSplashPath(): string {
  return path.resolve(__dirname, '../splash/splash.html');
}

function resolvePreloadPath(): string {
  return path.resolve(__dirname, 'preload.cjs');
}

function emitSplashStatus(
  phase: 'init' | 'database' | 'backend' | 'health' | 'ready' | 'error',
  message: string,
  progress: number,
  detail?: string
): void {
  if (splashWindow && !splashWindow.isDestroyed()) {
    splashWindow.webContents.send('desktop:startup-status', { phase, message, progress, detail });
  }
}

function setupApplicationMenu(): void {
  const template: Electron.MenuItemConstructorOptions[] = [
    {
      label: 'File',
      submenu: [
        {
          label: 'Toggle Fullscreen',
          accelerator: process.platform === 'darwin' ? 'Ctrl+Command+F' : 'F11',
          click: () => {
            if (mainWindow && !mainWindow.isDestroyed()) {
              mainWindow.setFullScreen(!mainWindow.isFullScreen());
            }
          },
        },
        { type: 'separator' },
        { role: 'quit', label: 'Exit CyberForge' },
      ],
    },
    {
      label: 'Edit',
      submenu: [
        { role: 'undo' },
        { role: 'redo' },
        { type: 'separator' },
        { role: 'cut' },
        { role: 'copy' },
        { role: 'paste' },
        { role: 'selectAll' },
      ],
    },
    {
      label: 'View',
      submenu: [
        { role: 'reload' },
        { type: 'separator' },
        { role: 'resetZoom' },
        { role: 'zoomIn' },
        { role: 'zoomOut' },
        { type: 'separator' },
        { role: 'togglefullscreen' },
      ],
    },
    {
      label: 'Window',
      submenu: [{ role: 'minimize' }, { role: 'close' }],
    },
    {
      label: 'Help',
      submenu: [
        {
          label: 'About CyberForge',
          click: () => {
            if (!mainWindow || mainWindow.isDestroyed()) return;
            void dialog.showMessageBox(mainWindow, {
              type: 'info',
              title: 'About CyberForge',
              message: `CyberForge v${CYBERFORGE_VERSION}`,
              detail: [
                'Learn. Explore. Simulate. Secure.',
                '',
                'Isolated offline cybersecurity academy, Kali Linux simulator, virtual cyber ranges, SOC lab, and digital forensics workspace.',
                '',
                `Mode: ${desktopPaths.isPortable ? 'Portable' : 'Installed Desktop'}`,
                `Data Directory: ${desktopPaths.dataDir}`,
                `Isolation: strict-offline-sandbox (127.0.0.1 loopback only)`,
                `Runtime: Electron ${process.versions.electron} · Node.js ${process.versions.node}`,
              ].join('\n'),
              buttons: ['OK'],
            });
          },
        },
      ],
    },
  ];
  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

function hardenSession(): void {
  if (sessionHardened) return;
  sessionHardened = true;
  const ses = session.defaultSession;
  const csp = buildDesktopCsp();

  ses.setPermissionRequestHandler((_wc, _permission, callback) => {
    callback(false);
  });
  ses.setPermissionCheckHandler(() => false);

  ses.webRequest.onBeforeRequest((details, callback) => {
    const allowed = isAllowedRequestUrl(details.url, backend.port, !app.isPackaged);
    if (!allowed && !isShuttingDown && backend.port !== null) {
      logger.warn(`Blocked external network request in desktop shell: ${details.url}`);
    }
    callback({ cancel: !allowed });
  });

  ses.webRequest.onHeadersReceived((details, callback) => {
    const isBackendHttp = details.url.startsWith('http://127.0.0.1:');
    if (!isBackendHttp) {
      callback({ responseHeaders: details.responseHeaders });
      return;
    }
    const headers = { ...(details.responseHeaders ?? {}) };
    headers['Content-Security-Policy'] = [csp];
    headers['X-Content-Type-Options'] = ['nosniff'];
    headers['X-Frame-Options'] = ['DENY'];
    headers['Referrer-Policy'] = ['no-referrer'];
    callback({ responseHeaders: headers });
  });
}

function createSplashWindow(): BrowserWindow {
  const win = new BrowserWindow({
    width: 480,
    height: 360,
    resizable: false,
    frame: false,
    transparent: false,
    backgroundColor: '#090d14',
    center: true,
    show: false,
    icon: resolveIconPath(),
    title: 'CyberForge',
    webPreferences: {
      preload: resolvePreloadPath(),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      spellcheck: false,
    },
  });

  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  win.once('ready-to-show', () => {
    if (!IS_SMOKE_TEST && !win.isDestroyed()) {
      win.show();
    }
  });
  void win.loadFile(resolveSplashPath());
  return win;
}

function attachNavigationGuards(contents: WebContents): void {
  contents.setWindowOpenHandler(() => ({ action: 'deny' }));
  contents.on('will-navigate', (event, targetUrl) => {
    if (!isAllowedNavigationUrl(targetUrl, backend.port)) {
      logger.warn(`Blocked disallowed navigation: ${targetUrl}`);
      event.preventDefault();
    }
  });
  contents.on('will-attach-webview', (event) => {
    event.preventDefault();
  });
}

function createMainWindow(url: string): BrowserWindow {
  const workAreas = screen.getAllDisplays().map((d) => d.workArea);
  const state = loadWindowState(desktopPaths.windowStateFile, workAreas);

  const win = new BrowserWindow({
    width: state.width,
    height: state.height,
    x: state.x,
    y: state.y,
    minWidth: MIN_WINDOW_WIDTH,
    minHeight: MIN_WINDOW_HEIGHT,
    backgroundColor: '#090d14',
    title: `CyberForge v${CYBERFORGE_VERSION} — Isolated Cyber Range`,
    icon: resolveIconPath(),
    show: false,
    autoHideMenuBar: false,
    webPreferences: {
      preload: resolvePreloadPath(),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      spellcheck: false,
    },
  });

  attachNavigationGuards(win.webContents);

  const persistBounds = () => {
    if (win.isDestroyed() || win.isMinimized() || win.isFullScreen()) return;
    const isMaximized = win.isMaximized();
    const bounds = isMaximized ? win.getNormalBounds() : win.getBounds();
    saveWindowState(desktopPaths.windowStateFile, {
      width: bounds.width,
      height: bounds.height,
      x: bounds.x,
      y: bounds.y,
      isMaximized,
    });
  };

  win.on('resize', persistBounds);
  win.on('move', persistBounds);
  win.on('close', persistBounds);

  win.once('ready-to-show', () => {
    if (win.isDestroyed()) return;
    if (state.isMaximized && !IS_SMOKE_TEST) {
      win.maximize();
    }
    if (!IS_SMOKE_TEST) {
      win.show();
      win.focus();
    }
    if (splashWindow && !splashWindow.isDestroyed()) {
      setTimeout(() => {
        if (splashWindow && !splashWindow.isDestroyed()) {
          splashWindow.close();
          splashWindow = null;
        }
      }, 180);
    }
  });

  win.on('closed', () => {
    mainWindow = null;
  });

  void win.loadURL(url);
  return win;
}

function registerIpcHandlers(): void {
  ipcMain.handle('desktop:get-info', (event) => {
    const sender = event.sender;
    if (!sender || sender.isDestroyed()) {
      throw new Error('Invalid IPC sender');
    }
    return {
      version: CYBERFORGE_VERSION,
      platform: process.platform,
      arch: process.arch,
      mode: desktopPaths.isPortable ? 'portable' : 'installed',
      dataDir: desktopPaths.dataDir,
      logFile: desktopPaths.logFile,
      isolation: 'strict-offline-sandbox' as const,
      electronVersion: process.versions.electron,
      nodeVersion: process.versions.node,
    };
  });

  ipcMain.handle('desktop:toggle-fullscreen', () => {
    if (!mainWindow || mainWindow.isDestroyed()) return false;
    const next = !mainWindow.isFullScreen();
    mainWindow.setFullScreen(next);
    return next;
  });

  ipcMain.handle('desktop:retry-startup', async () => {
    if (!startupInProgress) {
      await bootSequence();
    }
  });

  ipcMain.handle('desktop:quit', () => {
    app.quit();
  });
}

async function runSmokeTest(win: BrowserWindow, backendUrl: string): Promise<void> {
  logger.info('Starting automated packaged desktop smoke test...');
  const report: Record<string, unknown> = {
    version: CYBERFORGE_VERSION,
    electronVersion: process.versions.electron,
    nodeVersion: process.versions.node,
    platform: process.platform,
    arch: process.arch,
    verifyPersistenceMode: VERIFY_PERSISTENCE,
    dataDir: desktopPaths.dataDir,
    dbPath: desktopPaths.dbPath,
    backendUrl,
    checks: {} as Record<string, boolean>,
  };
  const checks = report.checks as Record<string, boolean>;

  try {
    // Wait for React app to hydrate and finish loading
    await new Promise<void>((resolve, reject) => {
      const timeout = setTimeout(() => reject(new Error('Main window failed to finish loading within 20s')), 20000);
      if (!win.webContents.isLoading()) {
        clearTimeout(timeout);
        resolve();
      } else {
        win.webContents.once('did-finish-load', () => {
          clearTimeout(timeout);
          resolve();
        });
      }
    });

    // Wait for #nav-overview to confirm real React UI mount against embedded Express backend
    let mounted = false;
    const deadline = Date.now() + 15000;
    while (Date.now() < deadline) {
      const text = await win.webContents.executeJavaScript(
        'Boolean(document.getElementById("nav-overview"))'
      );
      if (text) {
        mounted = true;
        break;
      }
      await new Promise((r) => setTimeout(r, 150));
    }
    checks.uiMounted = mounted;
    if (!mounted) throw new Error('React dashboard did not mount (#nav-overview missing).');

    // Verify preload IPC surface is minimal & safe (no node require/process exposed)
    const securityAudit = (await win.webContents.executeJavaScript(`({
      hasDesktopBridge: Boolean(window.cyberforgeDesktop && window.cyberforgeDesktop.isDesktop === true),
      noNodeRequire: typeof window.require === 'undefined',
      noNodeProcess: typeof window.process === 'undefined'
    })`)) as { hasDesktopBridge: boolean; noNodeRequire: boolean; noNodeProcess: boolean };
    checks.preloadBridge = securityAudit.hasDesktopBridge;
    checks.rendererIsolated = securityAudit.noNodeRequire && securityAudit.noNodeProcess;
    if (!checks.preloadBridge || !checks.rendererIsolated) {
      throw new Error(`Security audit failed: ${JSON.stringify(securityAudit)}`);
    }

    // Health endpoint check
    const health = (await fetch(`${backendUrl}/api/health`).then((r) => r.json())) as {
      status?: string;
      version?: string;
      isolation?: string;
    };
    checks.healthOk =
      health.status === 'ok' &&
      health.version === CYBERFORGE_VERSION &&
      health.isolation === 'strict-offline-sandbox';
    if (!checks.healthOk) throw new Error(`Health check mismatch: ${JSON.stringify(health)}`);

    // External request blocking check via loopback isolation guard
    const isoRes = (await fetch(`${backendUrl}/api/terminal/exec`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ command: 'ping 8.8.8.8' }),
    }).then((r) => r.json())) as { result?: { isIsolationBlock?: boolean; output?: string } };
    checks.isolationGuardActive = Boolean(
      isoRes.result?.isIsolationBlock && isoRes.result?.output?.includes('[ISOLATION GUARD]')
    );
    if (!checks.isolationGuardActive) throw new Error('ISOLATION GUARD did not block ping 8.8.8.8');

    if (!VERIFY_PERSISTENCE) {
      // Pass 1: Run simulated nmap scan & patch NexBank SQLi, then verify SQLite file exists
      const nmapRes = (await fetch(`${backendUrl}/api/terminal/exec`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ command: 'nmap -sn 10.42.0.0/24' }),
      }).then((r) => r.json())) as { state?: { discoveredHostsByEnv?: { corporate?: string[] } } };
      checks.nmapWorked = (nmapRes.state?.discoveredHostsByEnv?.corporate?.length ?? 0) > 4;
      if (!checks.nmapWorked) throw new Error('Simulated nmap did not discover corporate hosts');

      const sqliRes = (await fetch(`${backendUrl}/api/webapp/nexbank/action`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'search_transactions', payload: { query: "' OR '1'='1" } }),
      }).then((r) => r.json())) as { result?: { sqliTriggered?: boolean } };
      checks.nexbankSqliWorked = Boolean(sqliRes.result?.sqliTriggered);

      await fetch(`${backendUrl}/api/vulnerabilities/nb-v-sqli/remediate`, { method: 'POST' });
      const patchedRes = (await fetch(`${backendUrl}/api/webapp/nexbank/action`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'search_transactions', payload: { query: "' OR '1'='1" } }),
      }).then((r) => r.json())) as { result?: { blockedByPatch?: boolean } };
      checks.nexbankPatchWorked = Boolean(patchedRes.result?.blockedByPatch);
      if (!checks.nexbankSqliWorked || !checks.nexbankPatchWorked) {
        throw new Error('NexBank SQLi/patch verification failed');
      }

      checks.sqliteCreated = fs.existsSync(desktopPaths.dbPath);
      if (!checks.sqliteCreated) throw new Error(`SQLite database not created at ${desktopPaths.dbPath}`);
    } else {
      // Pass 2: Confirm state persisted cleanly across full app shutdown & restart
      const persisted = (await fetch(`${backendUrl}/api/state`).then((r) => r.json())) as {
        state?: {
          discoveredHostsByEnv?: { corporate?: string[] };
          environments?: { nexbank?: { sqliPatched?: boolean } };
          progression?: { commandsExecuted?: number };
        };
      };
      checks.persistedDiscovery = (persisted.state?.discoveredHostsByEnv?.corporate?.length ?? 0) > 4;
      checks.persistedPatch = Boolean(persisted.state?.environments?.nexbank?.sqliPatched);
      checks.persistedCommands = (persisted.state?.progression?.commandsExecuted ?? 0) >= 1;
      if (!checks.persistedDiscovery || !checks.persistedPatch || !checks.persistedCommands) {
        throw new Error(`Persistence verification failed: ${JSON.stringify(checks)}`);
      }
    }

    report.ok = true;
    const reportPath = path.join(desktopPaths.dataDir, VERIFY_PERSISTENCE ? 'smoke-pass2.json' : 'smoke-pass1.json');
    fs.writeFileSync(reportPath, JSON.stringify(report, null, 2), 'utf8');
    logger.info(`Smoke test PASSED (${reportPath}): ${JSON.stringify(checks)}`);
    await backend.stop();
    app.exit(0);
  } catch (err) {
    report.ok = false;
    report.error = err instanceof Error ? err.message : String(err);
    const reportPath = path.join(desktopPaths.dataDir, 'smoke-error.json');
    try {
      fs.mkdirSync(desktopPaths.dataDir, { recursive: true });
      fs.writeFileSync(reportPath, JSON.stringify(report, null, 2), 'utf8');
    } catch {
      // ignore
    }
    logger.error(`Smoke test FAILED: ${report.error}`);
    await backend.stop();
    app.exit(1);
  }
}

async function bootSequence(): Promise<void> {
  if (startupInProgress) return;
  startupInProgress = true;
  try {
    logger.info(
      `Launching CyberForge v${CYBERFORGE_VERSION} (mode=${desktopPaths.isPortable ? 'portable' : 'installed'}, dataDir=${desktopPaths.dataDir})`
    );
    emitSplashStatus('init', 'Preparing isolated desktop environment...', 18);

    const staticDir = resolveStaticWebDir();
    emitSplashStatus('database', 'Verifying local SQLite database...', 42);
    prepareDatabasePath(desktopPaths.dbPath, logger.write);

    emitSplashStatus('backend', 'Starting loopback simulation engine...', 68);
    const { port, url } = await backend.start({ dbPath: desktopPaths.dbPath, staticDir });
    logger.info(`Embedded simulation server healthy at ${url} (port=${port})`);

    emitSplashStatus('health', 'Opening CyberForge workstation...', 92);
    mainWindow = createMainWindow(url);
    emitSplashStatus('ready', 'Ready', 100);

    if (IS_SMOKE_TEST) {
      await runSmokeTest(mainWindow, url);
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    logger.error(`Startup failed: ${message}`);
    emitSplashStatus('error', 'Failed to initialize CyberForge backend.', 100, `${message}\n\nLog file: ${logger.logFile}`);
    if (IS_SMOKE_TEST) {
      await backend.stop();
      app.exit(1);
    }
  } finally {
    startupInProgress = false;
  }
}

async function gracefulShutdown(): Promise<void> {
  if (isShuttingDown) return;
  isShuttingDown = true;
  logger.info('Shutting down CyberForge backend and closing resources...');
  try {
    await backend.stop();
    logger.info('Shutdown complete.');
  } catch (err) {
    logger.error(`Error during backend shutdown: ${err instanceof Error ? err.message : String(err)}`);
  }
}

// Enforce single instance (bypassed only in isolated smoke test mode)
const hasLock = IS_SMOKE_TEST ? true : app.requestSingleInstanceLock();
if (!hasLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    const target = mainWindow && !mainWindow.isDestroyed() ? mainWindow : splashWindow;
    if (target && !target.isDestroyed()) {
      if (target.isMinimized()) target.restore();
      target.focus();
    }
  });

  app.on('web-contents-created', (_event, contents) => {
    attachNavigationGuards(contents);
  });

  app.on('window-all-closed', () => {
    if (process.platform !== 'darwin') {
      app.quit();
    }
  });

  app.on('before-quit', (event) => {
    if (!isShuttingDown) {
      event.preventDefault();
      void gracefulShutdown().finally(() => app.quit());
    }
  });

  process.on('SIGINT', () => app.quit());
  process.on('SIGTERM', () => app.quit());

  app
    .whenReady()
    .then(async () => {
      hardenSession();
      setupApplicationMenu();
      registerIpcHandlers();
      splashWindow = createSplashWindow();
      await bootSequence();
    })
    .catch((err) => {
      logger.error(`Fatal app initialization error: ${err instanceof Error ? err.message : String(err)}`);
      app.exit(1);
    });
}

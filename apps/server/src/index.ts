import express from 'express';
import cors from 'cors';
import fs from 'node:fs';
import type { Server } from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { StateManager } from './stateManager.js';
import { createApiRouter } from './routes/api.js';

export interface CreateAppOptions {
  dbPath?: string;
  staticDir?: string;
  desktopMode?: boolean;
  allowedOrigin?: string;
}

export interface StartServerOptions extends CreateAppOptions {
  host?: string;
  port?: number;
}

export interface RunningServer {
  app: express.Express;
  manager: StateManager;
  server: Server;
  port: number;
  host: string;
  url: string;
  close: () => Promise<void>;
}

export const DESKTOP_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ');

function getCurrentDir(): string {
  const currentFileUrl =
    typeof import.meta !== 'undefined' && typeof import.meta.url === 'string'
      ? import.meta.url
      : undefined;
  return currentFileUrl ? path.dirname(fileURLToPath(currentFileUrl)) : process.cwd();
}

export function createApp(optionsOrDbPath?: string | CreateAppOptions) {
  const options: CreateAppOptions =
    typeof optionsOrDbPath === 'string' ? { dbPath: optionsOrDbPath } : (optionsOrDbPath ?? {});
  const app = express();
  app.disable('x-powered-by');
  const manager = new StateManager(options.dbPath);

  if (options.desktopMode) {
    const allowedOrigin = options.allowedOrigin;
    app.use(
      cors({
        origin: (origin, callback) => {
          if (!origin) return callback(null, true);
          if (allowedOrigin && origin === allowedOrigin) return callback(null, true);
          if (/^http:\/\/127\.0\.0\.1(:\d+)?$/.test(origin)) return callback(null, true);
          return callback(null, false);
        },
        credentials: false,
      })
    );
    app.use((_req, res, next) => {
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('X-Frame-Options', 'DENY');
      res.setHeader('Referrer-Policy', 'no-referrer');
      res.setHeader('Content-Security-Policy', DESKTOP_CSP);
      next();
    });
  } else {
    app.use(cors());
  }

  app.use(express.json({ limit: '2mb' }));

  app.use('/api', createApiRouter(manager));

  // Locate compiled frontend bundle
  const currentDir = getCurrentDir();
  const candidateDistPaths = [
    ...(options.staticDir ? [options.staticDir] : []),
    path.resolve(currentDir, '../../web/dist'),
    path.resolve(process.cwd(), 'apps/web/dist'),
    path.resolve(process.cwd(), '../web/dist'),
  ];
  const staticDir = candidateDistPaths.find((p) => fs.existsSync(path.join(p, 'index.html')));

  if (staticDir) {
    app.use(express.static(staticDir));
    app.use((req, res, next) => {
      if (req.method === 'GET' && !req.path.startsWith('/api')) {
        res.sendFile(path.join(staticDir, 'index.html'));
        return;
      }
      next();
    });
  }

  return { app, manager };
}

export async function startServer(options: StartServerOptions = {}): Promise<RunningServer> {
  const host = options.host ?? '127.0.0.1';
  const requestedPort = options.port ?? 0;
  const { app, manager } = createApp(options);

  const server = await new Promise<Server>((resolve, reject) => {
    const instance = app.listen(requestedPort, host);
    const onError = (err: Error) => {
      instance.removeListener('listening', onListening);
      reject(err);
    };
    const onListening = () => {
      instance.removeListener('error', onError);
      resolve(instance);
    };
    instance.once('error', onError);
    instance.once('listening', onListening);
  });

  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : requestedPort;
  const url = `http://${host}:${port}`;

  let closed = false;
  const close = async () => {
    if (closed) return;
    closed = true;
    try {
      manager.close();
    } finally {
      await new Promise<void>((resolve) => {
        const timer = setTimeout(() => resolve(), 3000);
        timer.unref?.();
        server.close(() => {
          clearTimeout(timer);
          resolve();
        });
      });
    }
  };

  return { app, manager, server, port, host, url, close };
}

const currentFileUrl =
  typeof import.meta !== 'undefined' && typeof import.meta.url === 'string'
    ? import.meta.url
    : undefined;
const isMain = Boolean(
  currentFileUrl && process.argv[1] && fileURLToPath(currentFileUrl) === path.resolve(process.argv[1])
);
if (isMain) {
  const port = Number(process.env.PORT || 8080);
  const host = process.env.K_SERVICE ? '0.0.0.0' : '127.0.0.1';
  const { app, manager } = createApp();

  const server = app.listen(port, host, () => {
    console.log(`CyberForge Simulation Server listening at http://${host}:${port}`);
  });

  const shutdown = () => {
    manager.close();
    server.close(() => process.exit(0));
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

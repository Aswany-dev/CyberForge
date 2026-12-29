import express from 'express';
import cors from 'cors';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { StateManager } from './stateManager.js';
import { createApiRouter } from './routes/api.js';

export function createApp(dbPath?: string) {
  const app = express();
  const manager = new StateManager(dbPath);

  app.use(cors());
  app.use(express.json({ limit: '2mb' }));

  app.use('/api', createApiRouter(manager));

  // Locate compiled frontend bundle
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const candidateDistPaths = [
    path.resolve(__dirname, '../../web/dist'),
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

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1]);
if (isMain) {
  const port = Number(process.env.PORT || 8080);
  const host = process.env.K_SERVICE ? '0.0.0.0' : '127.0.0.1';
  const { app, manager } = createApp();

  const server = app.listen(port, host, () => {
    console.log(`CyberForge Simulation Server listening at http://localhost:${port}`);
  });

  const shutdown = () => {
    manager.close();
    server.close(() => process.exit(0));
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

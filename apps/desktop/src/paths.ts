import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

export interface DesktopPaths {
  dataDir: string;
  dbDir: string;
  dbPath: string;
  logsDir: string;
  logFile: string;
  windowStateFile: string;
  isPortable: boolean;
}

export interface ResolvePathsOptions {
  appDataDir: string;
  portableDir?: string;
  overrideDataDir?: string;
}

function isDirWritable(dir: string): boolean {
  try {
    fs.mkdirSync(dir, { recursive: true });
    const probe = path.join(dir, `.cf-write-probe-${process.pid}`);
    fs.writeFileSync(probe, 'ok', 'utf8');
    fs.unlinkSync(probe);
    return true;
  } catch {
    return false;
  }
}

export function resolveDesktopPaths(opts: ResolvePathsOptions): DesktopPaths {
  let dataDir: string;
  let isPortable = false;

  if (opts.overrideDataDir && opts.overrideDataDir.trim()) {
    dataDir = path.resolve(opts.overrideDataDir.trim());
    isPortable = Boolean(opts.portableDir);
  } else if (opts.portableDir && opts.portableDir.trim()) {
    const candidate = path.join(path.resolve(opts.portableDir.trim()), 'CyberForge-Data');
    if (isDirWritable(candidate)) {
      dataDir = candidate;
      isPortable = true;
    } else {
      dataDir = path.join(path.resolve(opts.appDataDir), 'CyberForge');
    }
  } else {
    dataDir = path.join(path.resolve(opts.appDataDir), 'CyberForge');
  }

  const dbDir = path.join(dataDir, 'data');
  const logsDir = path.join(dataDir, 'logs');
  return {
    dataDir,
    dbDir,
    dbPath: path.join(dbDir, 'cyberforge.db'),
    logsDir,
    logFile: path.join(logsDir, 'cyberforge.log'),
    windowStateFile: path.join(dataDir, 'window-state.json'),
    isPortable,
  };
}

export function prepareDatabasePath(
  dbPath: string,
  log?: (level: 'INFO' | 'WARN' | 'ERROR', msg: string) => void
): { backedUpCorruptFile?: string } {
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });

  if (!fs.existsSync(dbPath)) {
    return {};
  }

  let intact = false;
  let probe: DatabaseSync | null = null;
  try {
    probe = new DatabaseSync(dbPath);
    const row = probe.prepare('PRAGMA quick_check;').get() as Record<string, unknown> | undefined;
    intact = Boolean(row && Object.values(row)[0] === 'ok');
  } catch (err) {
    log?.('WARN', `SQLite integrity check threw error: ${err instanceof Error ? err.message : String(err)}`);
    intact = false;
  } finally {
    try {
      probe?.close();
    } catch {
      // ignore close error on corrupt file
    }
  }

  if (intact) {
    return {};
  }

  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const backupPath = `${dbPath}.corrupt-${stamp}.bak`;
  fs.renameSync(dbPath, backupPath);
  for (const suffix of ['-wal', '-shm']) {
    const sidecar = `${dbPath}${suffix}`;
    if (fs.existsSync(sidecar)) {
      fs.renameSync(sidecar, `${backupPath}${suffix}`);
    }
  }
  log?.('WARN', `Existing SQLite database failed integrity check and was backed up to ${backupPath}`);
  return { backedUpCorruptFile: backupPath };
}

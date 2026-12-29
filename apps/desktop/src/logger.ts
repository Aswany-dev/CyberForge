import fs from 'node:fs';
import path from 'node:path';

export type LogLevel = 'INFO' | 'WARN' | 'ERROR';

export interface DesktopLogger {
  info: (message: string) => void;
  warn: (message: string) => void;
  error: (message: string) => void;
  write: (level: LogLevel, message: string) => void;
  logFile: string;
}

const MAX_LOG_BYTES = 5 * 1024 * 1024;

export function createDesktopLogger(logFile: string): DesktopLogger {
  const dir = path.dirname(logFile);

  const rotateIfNeeded = () => {
    try {
      if (!fs.existsSync(logFile)) return;
      const stat = fs.statSync(logFile);
      if (stat.size >= MAX_LOG_BYTES) {
        const rotated = `${logFile}.1`;
        if (fs.existsSync(rotated)) fs.unlinkSync(rotated);
        fs.renameSync(logFile, rotated);
      }
    } catch {
      // Never crash app due to log rotation errors
    }
  };

  const write = (level: LogLevel, message: string) => {
    const line = `[${new Date().toISOString()}] [${level}] ${message}\n`;
    try {
      fs.mkdirSync(dir, { recursive: true });
      rotateIfNeeded();
      fs.appendFileSync(logFile, line, 'utf8');
    } catch {
      // Fall back silently if filesystem rejects log writes
    }
    if (level === 'ERROR') {
      process.stderr.write(line);
    } else if (process.env.CYBERFORGE_DEBUG === '1' || process.env.CYBERFORGE_SMOKE_TEST === '1') {
      process.stdout.write(line);
    }
  };

  return {
    logFile,
    write,
    info: (m) => write('INFO', m),
    warn: (m) => write('WARN', m),
    error: (m) => write('ERROR', m),
  };
}

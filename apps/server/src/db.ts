import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';
import type { SimulationState } from '@cyberforge/sim-core';

const SCHEMA_MIGRATIONS: { version: number; description: string; sql: string }[] = [
  {
    version: 1,
    description: 'initial_cyberforge_schema',
    sql: `
      CREATE TABLE IF NOT EXISTS simulation_snapshots (
        id TEXT PRIMARY KEY,
        version INTEGER NOT NULL,
        state_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS activity_log (
        id TEXT PRIMARY KEY,
        timestamp TEXT NOT NULL,
        category TEXT NOT NULL,
        title TEXT NOT NULL,
        detail TEXT NOT NULL,
        xp_delta INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS workspace_layouts (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        layout_preset TEXT NOT NULL,
        config_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS forensic_reports (
        id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL,
        report_json TEXT NOT NULL,
        score INTEGER NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS mission_reports (
        id TEXT PRIMARY KEY,
        mission_id TEXT NOT NULL,
        report_json TEXT NOT NULL,
        completed_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS settings (
        key TEXT PRIMARY KEY,
        value_json TEXT NOT NULL
      );
    `,
  },
];

export class CyberForgeDatabase {
  private db: DatabaseSync;
  private isMemory: boolean;
  private closed = false;

  constructor(dbPath?: string) {
    const resolved = dbPath ?? process.env.CYBERFORGE_DB_PATH ?? path.join(process.cwd(), 'data', 'cyberforge.db');
    this.isMemory = resolved === ':memory:';
    if (!this.isMemory) {
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
    }
    this.db = new DatabaseSync(resolved);
    this.configurePragmas();
    this.initSchema();
  }

  private configurePragmas(): void {
    this.db.exec('PRAGMA busy_timeout = 5000;');
    this.db.exec('PRAGMA foreign_keys = ON;');
    if (!this.isMemory) {
      this.db.exec('PRAGMA journal_mode = WAL;');
      this.db.exec('PRAGMA synchronous = NORMAL;');
    }
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY,
        applied_at TEXT NOT NULL,
        description TEXT NOT NULL
      );
    `);

    const appliedRows = this.db
      .prepare('SELECT version FROM schema_migrations')
      .all() as { version: number }[];
    const applied = new Set(appliedRows.map((r) => r.version));

    for (const migration of SCHEMA_MIGRATIONS) {
      if (applied.has(migration.version)) continue;
      this.db.exec('BEGIN IMMEDIATE;');
      try {
        this.db.exec(migration.sql);
        this.db
          .prepare('INSERT INTO schema_migrations (version, applied_at, description) VALUES (?, ?, ?)')
          .run(migration.version, new Date().toISOString(), migration.description);
        this.db.exec('COMMIT;');
      } catch (err) {
        this.db.exec('ROLLBACK;');
        throw err;
      }
    }
  }

  public verifyIntegrity(): boolean {
    try {
      const row = this.db.prepare('PRAGMA quick_check;').get() as Record<string, unknown> | undefined;
      if (!row) return false;
      const value = Object.values(row)[0];
      return value === 'ok';
    } catch {
      return false;
    }
  }

  public loadState(): SimulationState | null {
    const row = this.db
      .prepare('SELECT state_json FROM simulation_snapshots WHERE id = ?')
      .get('primary') as { state_json?: string } | undefined;
    if (!row?.state_json) return null;
    try {
      return JSON.parse(row.state_json) as SimulationState;
    } catch {
      return null;
    }
  }

  public saveState(state: SimulationState): void {
    const now = new Date().toISOString();
    this.db.exec('BEGIN IMMEDIATE;');
    try {
      this.db
        .prepare(
          `INSERT INTO simulation_snapshots (id, version, state_json, updated_at)
           VALUES (?, ?, ?, ?)
           ON CONFLICT(id) DO UPDATE SET version = excluded.version, state_json = excluded.state_json, updated_at = excluded.updated_at`
        )
        .run('primary', state.version, JSON.stringify(state), now);

      // Mirror settings cleanly
      this.db
        .prepare(
          `INSERT INTO settings (key, value_json) VALUES (?, ?)
           ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json`
        )
        .run('user_settings', JSON.stringify(state.settings));

      // Mirror latest activity log entry idempotently
      const upsertAct = this.db.prepare(
        `INSERT OR IGNORE INTO activity_log (id, timestamp, category, title, detail, xp_delta)
         VALUES (?, ?, ?, ?, ?, ?)`
      );
      for (const entry of state.progression.activityLog.slice(0, 10)) {
        upsertAct.run(entry.id, entry.timestamp, entry.category, entry.title, entry.detail, entry.xpDelta);
      }

      // Mirror workspace layouts
      const upsertWs = this.db.prepare(
        `INSERT INTO workspace_layouts (id, name, layout_preset, config_json, created_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET name = excluded.name, layout_preset = excluded.layout_preset, config_json = excluded.config_json`
      );
      for (const ws of state.savedWorkspaces) {
        upsertWs.run(ws.id, ws.name, ws.preset, JSON.stringify(ws), ws.createdAt);
      }
      this.db.exec('COMMIT;');
    } catch (err) {
      this.db.exec('ROLLBACK;');
      throw err;
    }
  }

  public saveForensicReport(caseId: string, report: Record<string, unknown>, score: number, createdAt: string): void {
    this.db
      .prepare(
        `INSERT INTO forensic_reports (id, case_id, report_json, score, created_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET report_json = excluded.report_json, score = excluded.score, created_at = excluded.created_at`
      )
      .run(`fr-${caseId}`, caseId, JSON.stringify(report), score, createdAt);
  }

  public saveMissionReport(missionId: string, report: Record<string, unknown>, completedAt: string): void {
    this.db
      .prepare(
        `INSERT INTO mission_reports (id, mission_id, report_json, completed_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET report_json = excluded.report_json, completed_at = excluded.completed_at`
      )
      .run(`mr-${missionId}`, missionId, JSON.stringify(report), completedAt);
  }

  public deleteWorkspace(id: string): void {
    this.db.prepare('DELETE FROM workspace_layouts WHERE id = ?').run(id);
  }

  public resetAuxiliaryTables(): void {
    this.db.exec(`
      DELETE FROM activity_log;
      DELETE FROM workspace_layouts;
      DELETE FROM forensic_reports;
      DELETE FROM mission_reports;
    `);
  }

  public close(): void {
    if (this.closed) return;
    this.closed = true;
    if (!this.isMemory) {
      try {
        this.db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
      } catch {
        // Ignore checkpoint failures on read-only or shutting-down handles
      }
    }
    this.db.close();
  }
}

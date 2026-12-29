use std::fs;
use std::path::Path;

use cyberforge_core::common::iso_now;
use cyberforge_core::SimulationState;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("Serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

const SCHEMA_V1_SQL: &str = r#"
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
"#;

pub struct CyberForgeDatabase {
    conn: Option<Connection>,
    is_memory: bool,
}

impl CyberForgeDatabase {
    pub fn open(db_path: &Path) -> Result<Self, StorageError> {
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(db_path)?;
        let mut db = Self {
            conn: Some(conn),
            is_memory: false,
        };
        db.configure_pragmas()?;
        db.init_schema()?;
        Ok(db)
    }

    pub fn open_in_memory() -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        let mut db = Self {
            conn: Some(conn),
            is_memory: true,
        };
        db.configure_pragmas()?;
        db.init_schema()?;
        Ok(db)
    }

    fn conn(&self) -> &Connection {
        self.conn.as_ref().expect("database handle is open")
    }

    fn conn_mut(&mut self) -> &mut Connection {
        self.conn.as_mut().expect("database handle is open")
    }

    fn configure_pragmas(&self) -> Result<(), StorageError> {
        let conn = self.conn();
        conn.execute_batch("PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON;")?;
        if !self.is_memory {
            conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;")?;
        }
        Ok(())
    }

    fn init_schema(&mut self) -> Result<(), StorageError> {
        let conn = self.conn_mut();
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL,
                description TEXT NOT NULL
            );",
        )?;

        let applied: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = 1)",
                [],
                |row| row.get(0),
            )?;
        if !applied {
            let tx = conn.transaction()?;
            tx.execute_batch(SCHEMA_V1_SQL)?;
            tx.execute(
                "INSERT INTO schema_migrations (version, applied_at, description) VALUES (?1, ?2, ?3)",
                params![1i64, iso_now(), "initial_cyberforge_schema"],
            )?;
            tx.commit()?;
        }
        Ok(())
    }

    pub fn verify_integrity(&self) -> bool {
        self.conn()
            .query_row("PRAGMA quick_check;", [], |row| row.get::<_, String>(0))
            .map(|v| v == "ok")
            .unwrap_or(false)
    }

    pub fn load_state(&self) -> Result<Option<SimulationState>, StorageError> {
        let json_opt: Option<String> = self
            .conn()
            .query_row(
                "SELECT state_json FROM simulation_snapshots WHERE id = ?1",
                params!["primary"],
                |row| row.get(0),
            )
            .optional()?;
        match json_opt {
            Some(raw) => match serde_json::from_str::<SimulationState>(&raw) {
                Ok(state) => Ok(Some(state)),
                Err(_) => Ok(None),
            },
            None => Ok(None),
        }
    }

    pub fn save_state(&mut self, state: &SimulationState) -> Result<(), StorageError> {
        let now = iso_now();
        let state_json = serde_json::to_string(state)?;
        let settings_json = serde_json::to_string(&state.settings)?;

        let tx = self.conn_mut().transaction()?;
        tx.execute(
            "INSERT INTO simulation_snapshots (id, version, state_json, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET
               version = excluded.version,
               state_json = excluded.state_json,
               updated_at = excluded.updated_at",
            params!["primary", state.version as i64, state_json, now],
        )?;

        tx.execute(
            "INSERT INTO settings (key, value_json) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
            params!["user_settings", settings_json],
        )?;

        {
            let mut stmt = tx.prepare(
                "INSERT OR IGNORE INTO activity_log (id, timestamp, category, title, detail, xp_delta)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for entry in state.progression.activity_log.iter().take(10) {
                let cat = serde_json::to_value(entry.category)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_string))
                    .unwrap_or_else(|| "lesson".into());
                stmt.execute(params![
                    entry.id,
                    entry.timestamp,
                    cat,
                    entry.title,
                    entry.detail,
                    entry.xp_delta
                ])?;
            }
        }

        {
            let mut stmt = tx.prepare(
                "INSERT INTO workspace_layouts (id, name, layout_preset, config_json, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(id) DO UPDATE SET
                   name = excluded.name,
                   layout_preset = excluded.layout_preset,
                   config_json = excluded.config_json",
            )?;
            for ws in &state.saved_workspaces {
                let preset = serde_json::to_value(ws.preset)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_string))
                    .unwrap_or_else(|| "kali-nexbank".into());
                let cfg = serde_json::to_string(ws)?;
                stmt.execute(params![ws.id, ws.name, preset, cfg, ws.created_at])?;
            }
        }

        tx.commit()?;
        Ok(())
    }

    pub fn save_forensic_report(
        &self,
        case_id: &str,
        report: &Value,
        score: u32,
        created_at: &str,
    ) -> Result<(), StorageError> {
        let report_json = serde_json::to_string(report)?;
        self.conn().execute(
            "INSERT INTO forensic_reports (id, case_id, report_json, score, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
               report_json = excluded.report_json,
               score = excluded.score,
               created_at = excluded.created_at",
            params![format!("fr-{case_id}"), case_id, report_json, score as i64, created_at],
        )?;
        Ok(())
    }

    pub fn save_mission_report(
        &self,
        mission_id: &str,
        report: &Value,
        completed_at: &str,
    ) -> Result<(), StorageError> {
        let report_json = serde_json::to_string(report)?;
        self.conn().execute(
            "INSERT INTO mission_reports (id, mission_id, report_json, completed_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET
               report_json = excluded.report_json,
               completed_at = excluded.completed_at",
            params![format!("mr-{mission_id}"), mission_id, report_json, completed_at],
        )?;
        Ok(())
    }

    pub fn delete_workspace(&self, id: &str) -> Result<(), StorageError> {
        self.conn()
            .execute("DELETE FROM workspace_layouts WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn reset_auxiliary_tables(&self) -> Result<(), StorageError> {
        self.conn().execute_batch(
            "DELETE FROM activity_log;
             DELETE FROM workspace_layouts;
             DELETE FROM forensic_reports;
             DELETE FROM mission_reports;",
        )?;
        Ok(())
    }

    pub fn close(&mut self) {
        if let Some(conn) = self.conn.take() {
            if !self.is_memory {
                let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
            }
            let _ = conn.close();
        }
    }
}

impl Drop for CyberForgeDatabase {
    fn drop(&mut self) {
        self.close();
    }
}

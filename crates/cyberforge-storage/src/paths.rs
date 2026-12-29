use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use rusqlite::Connection;

#[derive(Debug, Clone)]
pub struct DesktopPaths {
    pub data_dir: PathBuf,
    pub db_dir: PathBuf,
    pub db_path: PathBuf,
    pub logs_dir: PathBuf,
    pub log_file: PathBuf,
    pub window_state_file: PathBuf,
    pub is_portable: bool,
}

#[derive(Debug, Default)]
pub struct ResolvePathsOptions {
    pub app_data_dir: Option<PathBuf>,
    pub portable_dir: Option<PathBuf>,
    pub override_data_dir: Option<PathBuf>,
    pub exe_path: Option<PathBuf>,
}

fn is_dir_writable(dir: &Path) -> bool {
    if fs::create_dir_all(dir).is_err() {
        return false;
    }
    let probe = dir.join(format!(".cf-write-probe-{}", std::process::id()));
    if fs::write(&probe, b"ok").is_err() {
        return false;
    }
    let _ = fs::remove_file(&probe);
    true
}

fn detect_portable_dir(opts: &ResolvePathsOptions) -> Option<PathBuf> {
    if let Some(ref p) = opts.portable_dir {
        if !p.as_os_str().is_empty() {
            return Some(p.clone());
        }
    }
    if let Ok(env_dir) = std::env::var("PORTABLE_EXECUTABLE_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    let exe = opts
        .exe_path
        .clone()
        .or_else(|| std::env::current_exe().ok())?;
    let exe_dir = exe.parent()?.to_path_buf();
    let exe_name = exe
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let has_marker = exe_dir.join(".portable").exists() || exe_dir.join("CyberForge-Data").exists();
    if exe_name.contains("portable") || has_marker {
        return Some(exe_dir);
    }
    None
}

pub fn resolve_desktop_paths(opts: ResolvePathsOptions) -> DesktopPaths {
    let default_base = opts
        .app_data_dir
        .clone()
        .or_else(dirs::config_dir)
        .or_else(dirs::data_dir)
        .unwrap_or_else(|| PathBuf::from("."));

    let override_dir = opts
        .override_data_dir
        .clone()
        .or_else(|| {
            std::env::var("CYBERFORGE_DATA_DIR")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        });

    let detected_portable = detect_portable_dir(&opts);

    let (data_dir, is_portable) = if let Some(ov) = override_dir {
        (ov, detected_portable.is_some())
    } else if let Some(p_dir) = detected_portable {
        let candidate = p_dir.join("CyberForge-Data");
        if is_dir_writable(&candidate) {
            (candidate, true)
        } else {
            (default_base.join("CyberForge"), false)
        }
    } else {
        (default_base.join("CyberForge"), false)
    };

    let db_dir = data_dir.join("data");
    let logs_dir = data_dir.join("logs");
    DesktopPaths {
        db_path: db_dir.join("cyberforge.db"),
        log_file: logs_dir.join("cyberforge.log"),
        window_state_file: data_dir.join("window-state.json"),
        data_dir,
        db_dir,
        logs_dir,
        is_portable,
    }
}

/// Checks SQLite integrity on an existing database file; backs up corrupt DB + WAL/SHM sidecars.
pub fn prepare_database_path(db_path: &Path) -> Result<Option<PathBuf>, std::io::Error> {
    if let Some(parent) = db_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    if !db_path.exists() {
        return Ok(None);
    }

    let intact = match Connection::open(db_path) {
        Ok(conn) => {
            let ok = conn
                .query_row("PRAGMA quick_check;", [], |row| row.get::<_, String>(0))
                .map(|v| v == "ok")
                .unwrap_or(false);
            let _ = conn.close();
            ok
        }
        Err(_) => false,
    };

    if intact {
        return Ok(None);
    }

    let stamp = Utc::now().format("%Y-%m-%dT%H-%M-%S-%3fZ");
    let backup = PathBuf::from(format!("{}.corrupt-{stamp}.bak", db_path.display()));
    fs::rename(db_path, &backup)?;
    for suffix in ["-wal", "-shm"] {
        let sidecar = PathBuf::from(format!("{}{suffix}", db_path.display()));
        if sidecar.exists() {
            let _ = fs::rename(&sidecar, format!("{}{suffix}", backup.display()));
        }
    }
    Ok(Some(backup))
}

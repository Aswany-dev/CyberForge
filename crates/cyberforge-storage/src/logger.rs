use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

use chrono::Utc;

const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;

pub struct DesktopLogger {
    pub log_file: PathBuf,
    lock: Mutex<()>,
}

impl DesktopLogger {
    pub fn new(log_file: PathBuf) -> Self {
        if let Some(parent) = log_file.parent() {
            let _ = fs::create_dir_all(parent);
        }
        Self {
            log_file,
            lock: Mutex::new(()),
        }
    }

    pub fn write(&self, level: &str, message: &str) {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Ok(meta) = fs::metadata(&self.log_file) {
            if meta.len() >= MAX_LOG_BYTES {
                let rotated = PathBuf::from(format!("{}.1", self.log_file.display()));
                let _ = fs::remove_file(&rotated);
                let _ = fs::rename(&self.log_file, &rotated);
            }
        }
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log_file)
        {
            let ts = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            let _ = writeln!(f, "[{ts}] [{level}] {message}");
        }
    }

    pub fn info(&self, msg: &str) {
        self.write("INFO", msg);
    }

    pub fn warn(&self, msg: &str) {
        self.write("WARN", msg);
    }

    pub fn error(&self, msg: &str) {
        self.write("ERROR", msg);
    }
}

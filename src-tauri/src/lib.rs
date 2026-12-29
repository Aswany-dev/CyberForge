pub mod commands;

use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;

use cyberforge_core::{EnvironmentId, CYBERFORGE_VERSION};
use cyberforge_storage::{
    load_window_state, prepare_database_path, resolve_desktop_paths, save_window_state,
    DesktopLogger, DisplayWorkArea, ResolvePathsOptions, StateManager, WindowState,
};
use serde_json::json;
use tauri::{Manager, RunEvent, WindowEvent};

use crate::commands::AppState;

pub fn is_allowed_navigation_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    lower.starts_with("tauri://localhost")
        || lower.starts_with("http://tauri.localhost")
        || lower.starts_with("https://tauri.localhost")
        || lower.starts_with("http://127.0.0.1:5173")
        || lower.starts_with("http://localhost:5173")
        || lower == "about:blank"
}

/// Runs headless verification against the real compiled Rust engine + bundled SQLite DB.
pub fn run_smoke_test(verify_persistence: bool) -> Result<(), String> {
    let paths = resolve_desktop_paths(ResolvePathsOptions::default());
    fs::create_dir_all(&paths.data_dir).map_err(|e| e.to_string())?;
    let logger = DesktopLogger::new(paths.log_file.clone());
    logger.info(&format!(
        "Running headless Rust smoke test (v{CYBERFORGE_VERSION}, verify_persistence={verify_persistence}, mode={})",
        if paths.is_portable { "portable" } else { "installed" }
    ));

    let result: Result<(), String> = (|| {
        if let Ok(Some(backup)) = prepare_database_path(&paths.db_path) {
            logger.warn(&format!("Backed up corrupt DB to {}", backup.display()));
        }
        let manager = StateManager::open(&paths.db_path).map_err(|e| e.to_string())?;
        let mut checks = BTreeMap::new();

        manager.with_lock(|m| -> Result<(), String> {
            let sid = m.engine.get_state().active_session_id.clone();

            // 1. Isolation guard check
            let iso = m.engine.exec_command(&sid, "ping 8.8.8.8");
            let iso_ok = iso.is_isolation_block == Some(true)
                && iso.output.contains("[ISOLATION GUARD]");
            checks.insert("isolationGuardActive", iso_ok);
            if !iso_ok {
                return Err("ISOLATION GUARD did not block ping 8.8.8.8".into());
            }

            if !verify_persistence {
                let nmap = m.engine.exec_command(&sid, "nmap -sn 10.42.0.0/24");
                let nmap_ok = nmap.exit_code == 0
                    && m.engine.get_state().discovered_hosts_by_env[&EnvironmentId::Corporate].len() > 4;
                checks.insert("nmapWorked", nmap_ok);
                if !nmap_ok {
                    return Err("Simulated nmap did not discover corporate hosts".into());
                }

                let mut q = BTreeMap::new();
                q.insert("query".into(), "' OR '1'='1".into());
                let sqli = m.engine.nexbank_action("search_transactions", &q);
                let sqli_ok = sqli["sqliTriggered"] == true;
                checks.insert("nexbankSqliWorked", sqli_ok);

                let patch = m.engine.apply_remediation("nb-v-sqli");
                let patched = m.engine.nexbank_action("search_transactions", &q);
                let patch_ok = patch.ok && patched["blockedByPatch"] == true;
                checks.insert("nexbankPatchWorked", patch_ok);
                if !sqli_ok || !patch_ok {
                    return Err("NexBank SQLi/patch verification failed".into());
                }

                m.persist().map_err(|e| e.to_string())?;
                let sqlite_ok = paths.db_path.exists() && m.db.verify_integrity();
                checks.insert("sqliteCreated", sqlite_ok);
                if !sqlite_ok {
                    return Err(format!("SQLite database missing or corrupt at {}", paths.db_path.display()));
                }
            } else {
                let st = m.engine.get_state();
                let disc_ok = st.discovered_hosts_by_env[&EnvironmentId::Corporate].len() > 4;
                let patch_ok = st.environments[&EnvironmentId::Nexbank].sqli_patched;
                let cmd_ok = st.progression.commands_executed >= 2;
                checks.insert("persistedDiscovery", disc_ok);
                checks.insert("persistedPatch", patch_ok);
                checks.insert("persistedCommands", cmd_ok);
                if !disc_ok || !patch_ok || !cmd_ok {
                    return Err(format!("Persistence verification failed: {checks:?}"));
                }
            }
            Ok(())
        })?;
        manager.close();

        let report_name = if verify_persistence {
            "smoke-pass2.json"
        } else {
            "smoke-pass1.json"
        };
        let report_path = paths.data_dir.join(report_name);
        let report = json!({
            "ok": true,
            "version": CYBERFORGE_VERSION,
            "tauriVersion": tauri::VERSION,
            "platform": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "mode": if paths.is_portable { "portable" } else { "installed" },
            "verifyPersistenceMode": verify_persistence,
            "dataDir": paths.data_dir.display().to_string(),
            "dbPath": paths.db_path.display().to_string(),
            "checks": checks,
        });
        fs::write(
            &report_path,
            serde_json::to_string_pretty(&report).unwrap_or_default(),
        )
        .map_err(|e| e.to_string())?;
        logger.info(&format!("Smoke test PASSED: {}", report_path.display()));
        Ok(())
    })();

    if let Err(ref err) = result {
        logger.error(&format!("Smoke test FAILED: {err}"));
        let err_report = json!({
            "ok": false,
            "version": CYBERFORGE_VERSION,
            "verifyPersistenceMode": verify_persistence,
            "error": err,
        });
        let _ = fs::write(
            paths.data_dir.join("smoke-error.json"),
            serde_json::to_string_pretty(&err_report).unwrap_or_default(),
        );
    }

    result
}

pub fn run() {
    let paths = resolve_desktop_paths(ResolvePathsOptions::default());
    let logger = Arc::new(DesktopLogger::new(paths.log_file.clone()));
    logger.info(&format!(
        "Launching CyberForge v{CYBERFORGE_VERSION} (Rust + Tauri 2, mode={}, dataDir={})",
        if paths.is_portable { "portable" } else { "installed" },
        paths.data_dir.display()
    ));

    if let Ok(Some(backup)) = prepare_database_path(&paths.db_path) {
        logger.warn(&format!(
            "Existing SQLite DB failed integrity check and was backed up to {}",
            backup.display()
        ));
    }

    let manager = Arc::new(
        StateManager::open(&paths.db_path).expect("failed to initialize CyberForge SQLite database"),
    );

    let app_state = AppState {
        manager: Arc::clone(&manager),
        paths: paths.clone(),
        logger: Arc::clone(&logger),
    };

    let window_state_path = paths.window_state_file.clone();
    let exit_manager = Arc::clone(&manager);
    let exit_logger = Arc::clone(&logger);

    let app = tauri::Builder::default()
        .plugin(
            tauri::plugin::Builder::<tauri::Wry, ()>::new("navigation-guard")
                .on_navigation(|_webview, url| is_allowed_navigation_url(url.as_str()))
                .build(),
        )
        .plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.unminimize();
                let _ = win.set_focus();
            }
        }))
        .manage(app_state)
        .setup(move |app| {
            if let Some(win) = app.get_webview_window("main") {
                let areas: Vec<DisplayWorkArea> = win
                    .available_monitors()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|m| {
                        let p = m.position();
                        let sz = m.size();
                        DisplayWorkArea {
                            x: p.x,
                            y: p.y,
                            width: sz.width,
                            height: sz.height,
                        }
                    })
                    .collect();
                let ws = load_window_state(&window_state_path, &areas);
                let _ = win.set_size(tauri::LogicalSize::new(ws.width as f64, ws.height as f64));
                if let (Some(x), Some(y)) = (ws.x, ws.y) {
                    let _ = win.set_position(tauri::PhysicalPosition::new(x, y));
                }
                if ws.is_maximized {
                    let _ = win.maximize();
                }

                // Persist bounds on move/resize/close
                let ws_path_evt = window_state_path.clone();
                let win_clone = win.clone();
                win.on_window_event(move |event| match event {
                    WindowEvent::Resized(_)
                    | WindowEvent::Moved(_)
                    | WindowEvent::CloseRequested { .. } => {
                        if win_clone.is_minimized().unwrap_or(false)
                            || win_clone.is_fullscreen().unwrap_or(false)
                        {
                            return;
                        }
                        let is_max = win_clone.is_maximized().unwrap_or(false);
                        if let (Ok(size), Ok(pos)) = (win_clone.inner_size(), win_clone.outer_position()) {
                            let scale = win_clone.scale_factor().unwrap_or(1.0);
                            save_window_state(
                                &ws_path_evt,
                                &WindowState {
                                    width: (size.width as f64 / scale).round() as u32,
                                    height: (size.height as f64 / scale).round() as u32,
                                    x: Some(pos.x),
                                    y: Some(pos.y),
                                    is_maximized: is_max,
                                },
                            );
                        }
                    }
                    _ => {}
                });
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_desktop_info,
            commands::toggle_fullscreen,
            commands::get_state,
            commands::get_commands,
            commands::create_session,
            commands::delete_session,
            commands::exec_command,
            commands::autocomplete,
            commands::switch_env,
            commands::set_difficulty,
            commands::reset_env,
            commands::firewall_action,
            commands::remediate_vuln,
            commands::nexbank_action,
            commands::vulnshop_action,
            commands::submit_quiz,
            commands::complete_lesson,
            commands::start_mission,
            commands::mission_hint,
            commands::submit_mission,
            commands::update_alert,
            commands::toggle_rule,
            commands::forensic_collect,
            commands::forensic_hash,
            commands::forensic_timeline,
            commands::forensic_notes,
            commands::forensic_report,
            commands::ask_mentor,
            commands::save_workspace,
            commands::delete_workspace,
            commands::save_settings,
            commands::export_progress,
            commands::reset_progress,
        ])
        .build(tauri::generate_context!())
        .expect("error while building CyberForge Tauri application");

    app.run(move |_handle, event| {
        if matches!(event, RunEvent::Exit) {
            exit_logger.info("Shutting down CyberForge and checkpointing SQLite WAL...");
            exit_manager.close();
            exit_logger.info("Shutdown complete.");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::is_allowed_navigation_url;

    #[test]
    fn navigation_guard_allows_only_local_tauri_origins() {
        assert!(is_allowed_navigation_url("tauri://localhost"));
        assert!(is_allowed_navigation_url("http://tauri.localhost/index.html"));
        assert!(is_allowed_navigation_url("https://tauri.localhost/"));
        assert!(is_allowed_navigation_url("http://127.0.0.1:5173/"));
        assert!(!is_allowed_navigation_url("https://google.com"));
        assert!(!is_allowed_navigation_url("http://example.com"));
        assert!(!is_allowed_navigation_url("file:///etc/passwd"));
    }
}

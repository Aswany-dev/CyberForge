use cyberforge_core::EnvironmentId;
use cyberforge_storage::{
    prepare_database_path, resolve_desktop_paths, sanitize_window_state, CyberForgeDatabase,
    DisplayWorkArea, ResolvePathsOptions, StateManager, WindowState,
};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{prefix}-{nanos}-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn persists_state_across_sqlite_reopen_and_verifies_integrity() {
    let dir = temp_dir("cf-persist");
    let db_path = dir.join("data/cyberforge.db");

    {
        let mgr = StateManager::open(&db_path).expect("open db");
        mgr.with_lock(|m| {
            let sid = m.engine.get_state().active_session_id.clone();
            m.engine.exec_command(&sid, "nmap -sn 10.42.0.0/24");
            m.engine.apply_remediation("nb-v-sqli");
            m.persist().expect("persist state");
            assert!(m.db.verify_integrity());
        });
        mgr.close();
    }

    assert!(db_path.exists());

    {
        let mgr = StateManager::open(&db_path).expect("reopen db");
        mgr.with_lock(|m| {
            let state = m.engine.get_state();
            assert!(state.discovered_hosts_by_env[&EnvironmentId::Corporate].len() > 4);
            assert!(state.environments[&EnvironmentId::Nexbank].sqli_patched);
            assert_eq!(state.progression.commands_executed, 1);
        });
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn loads_v1_1_0_sqlite_snapshot_row_cleanly() {
    let dir = temp_dir("cf-v1compat");
    let db_path = dir.join("cyberforge.db");
    let mut db = CyberForgeDatabase::open(&db_path).unwrap();
    let raw_v1 = include_str!("../../cyberforge-core/tests/fixtures/v1_state_snapshot.json");
    let state: cyberforge_core::SimulationState = serde_json::from_str(raw_v1).unwrap();
    db.save_state(&state).unwrap();
    db.close();

    let reopened = CyberForgeDatabase::open(&db_path).unwrap();
    let loaded = reopened.load_state().unwrap().expect("loaded v1 state");
    assert_eq!(loaded.environments.len(), 4);
    assert_eq!(loaded.detection_rules.len(), 11);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn backs_up_corrupt_sqlite_database_and_recovers_fresh() {
    let dir = temp_dir("cf-corrupt");
    let db_path = dir.join("cyberforge.db");
    fs::write(&db_path, b"not a valid sqlite database file").unwrap();

    let backup = prepare_database_path(&db_path)
        .expect("prepare")
        .expect("backup created");
    assert!(backup.exists());
    assert!(!db_path.exists());

    let mgr = StateManager::open(&db_path).expect("fresh db after backup");
    mgr.with_lock(|m| {
        assert!(m.db.verify_integrity());
    });

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn resolves_installed_portable_and_override_paths() {
    let dir = temp_dir("cf-paths");
    let app_data = dir.join("appdata");
    let portable_dir = dir.join("portable");
    let override_dir = dir.join("override");

    let installed = resolve_desktop_paths(ResolvePathsOptions {
        app_data_dir: Some(app_data.clone()),
        portable_dir: None,
        override_data_dir: None,
        exe_path: Some(dir.join("CyberForge.exe")),
    });
    assert!(!installed.is_portable);
    assert_eq!(installed.data_dir, app_data.join("CyberForge"));

    let portable = resolve_desktop_paths(ResolvePathsOptions {
        app_data_dir: Some(app_data.clone()),
        portable_dir: Some(portable_dir.clone()),
        override_data_dir: None,
        exe_path: Some(portable_dir.join("CyberForge-Portable.exe")),
    });
    assert!(portable.is_portable);
    assert_eq!(portable.data_dir, portable_dir.join("CyberForge-Data"));

    let overridden = resolve_desktop_paths(ResolvePathsOptions {
        app_data_dir: Some(app_data),
        portable_dir: None,
        override_data_dir: Some(override_dir.clone()),
        exe_path: Some(dir.join("CyberForge.exe")),
    });
    assert_eq!(overridden.data_dir, override_dir);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sanitizes_offscreen_and_undersized_window_state() {
    let areas = [DisplayWorkArea {
        x: 0,
        y: 0,
        width: 1920,
        height: 1080,
    }];
    let raw = WindowState {
        width: 400,
        height: 300,
        x: Some(9999),
        y: Some(9999),
        is_maximized: false,
    };
    let clean = sanitize_window_state(Some(&raw), &areas);
    assert_eq!(clean.width, 1024);
    assert_eq!(clean.height, 680);
    assert_eq!(clean.x, None);
    assert_eq!(clean.y, None);
}

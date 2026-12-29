use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use cyberforge_core::CYBERFORGE_VERSION;
use cyberforge_server::build_router;
use cyberforge_storage::{prepare_database_path, StateManager};

#[tokio::main]
async fn main() {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8080);

    let db_path = std::env::var("CYBERFORGE_DB_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("data/cyberforge.db"));

    if let Ok(Some(backup)) = prepare_database_path(&db_path) {
        eprintln!(
            "[CyberForge] Existing DB failed integrity check; backed up to {}",
            backup.display()
        );
    }

    let manager = Arc::new(
        StateManager::open(&db_path).expect("failed to initialize CyberForge SQLite database"),
    );

    let web_dir = std::env::var("CYBERFORGE_WEB_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("apps/web/dist"));
    let web_dir_opt = if web_dir.join("index.html").exists() {
        Some(web_dir)
    } else {
        None
    };

    let app = build_router(Arc::clone(&manager), web_dir_opt);
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind loopback port");

    println!(
        "CyberForge Rust Simulation Server v{CYBERFORGE_VERSION} listening on http://{addr} (strict offline sandbox)"
    );

    let shutdown = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
        .expect("server error");
    manager.close();
}

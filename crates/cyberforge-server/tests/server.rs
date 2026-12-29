use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use cyberforge_core::CYBERFORGE_VERSION;
use cyberforge_server::build_router;
use cyberforge_storage::StateManager;
use serde_json::{json, Value};

fn temp_db(label: &str) -> (PathBuf, PathBuf) {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{label}-{nanos}-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let db = dir.join("cyberforge.db");
    (dir, db)
}

async fn http_json(method: &str, url: &str, body: Option<Value>) -> (u16, Value) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let rest = url.strip_prefix("http://").unwrap();
    let (host_port, path) = rest.split_once('/').unwrap();
    let path = format!("/{path}");
    let mut stream = tokio::net::TcpStream::connect(host_port).await.unwrap();
    let body_str = body.map(|b| b.to_string()).unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
        body_str.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf);
    let (head, payload) = text.split_once("\r\n\r\n").unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let json_val: Value = serde_json::from_str(payload).unwrap_or(Value::Null);
    (status, json_val)
}

#[tokio::test]
async fn serves_health_exec_isolation_sqli_and_persists_across_restart() {
    let (dir, db_path) = temp_db("cf-axum-test");

    // Instance 1
    {
        let manager = Arc::new(StateManager::open(&db_path).unwrap());
        let app = build_router(Arc::clone(&manager), None);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let base = format!("http://{addr}");
        let (st, health) = http_json("GET", &format!("{base}/api/health"), None).await;
        assert_eq!(st, 200);
        assert_eq!(health["status"], "ok");
        assert_eq!(health["version"], CYBERFORGE_VERSION);
        assert_eq!(health["isolation"], "strict-offline-sandbox");

        let (_, iso) = http_json(
            "POST",
            &format!("{base}/api/terminal/exec"),
            Some(json!({ "command": "ping 8.8.8.8" })),
        )
        .await;
        assert_eq!(iso["result"]["isIsolationBlock"], true);

        let (_, sqli) = http_json(
            "POST",
            &format!("{base}/api/webapp/nexbank/action"),
            Some(json!({ "action": "search_transactions", "payload": { "query": "' OR '1'='1" } })),
        )
        .await;
        assert_eq!(sqli["result"]["sqliTriggered"], true);

        let (pst, _) = http_json("POST", &format!("{base}/api/vulnerabilities/nb-v-sqli/remediate"), None).await;
        assert_eq!(pst, 200);

        let (_, blocked) = http_json(
            "POST",
            &format!("{base}/api/webapp/nexbank/action"),
            Some(json!({ "action": "search_transactions", "payload": { "query": "' OR '1'='1" } })),
        )
        .await;
        assert_eq!(blocked["result"]["blockedByPatch"], true);

        server.abort();
        manager.close();
    }

    // Instance 2: Verify full restart persistence
    {
        let manager = Arc::new(StateManager::open(&db_path).unwrap());
        let app = build_router(Arc::clone(&manager), None);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let (_, st) = http_json("GET", &format!("http://{addr}/api/state"), None).await;
        assert_eq!(st["state"]["environments"]["nexbank"]["sqliPatched"], true);
        assert_eq!(st["state"]["progression"]["commandsExecuted"], 1);

        server.abort();
        manager.close();
    }

    let _ = fs::remove_dir_all(&dir);
}

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use cyberforge_core::common::iso_now;
use cyberforge_core::{
    command_catalog, curriculum_levels, kali_tool_docs, mission_catalog, AlertStatus,
    DifficultyLevel, EnvironmentId, FirewallAction, FirewallDirection, FirewallProtocol,
    ForensicReportInput, MentorContext, NewFirewallRule, UserSettingsPatch, WorkspaceLayoutPreset,
    CYBERFORGE_VERSION,
};
use cyberforge_storage::StateManager;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::broadcast;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::set_header::SetResponseHeaderLayer;

#[derive(Clone)]
pub struct ServerState {
    pub manager: Arc<StateManager>,
    pub events_tx: broadcast::Sender<(String, String)>,
}

impl ServerState {
    fn emit(&self, event_type: &str, payload: Value) {
        let _ = self.events_tx.send((event_type.to_string(), payload.to_string()));
    }
}

fn api_error(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(json!({ "error": msg.into() }))).into_response()
}

pub fn build_router(manager: Arc<StateManager>, web_dir: Option<PathBuf>) -> Router {
    let (events_tx, _) = broadcast::channel(64);
    let state = ServerState { manager, events_tx };

    let api = Router::new()
        .route("/health", get(health))
        .route("/state", get(get_state))
        .route("/events", get(sse_events))
        .route("/commands", get(get_commands))
        .route("/academy", get(get_academy))
        .route("/missions", get(get_missions))
        .route("/terminal/session", post(create_session))
        .route("/terminal/session/{id}", delete(delete_session))
        .route("/terminal/exec", post(exec_command))
        .route("/terminal/complete", post(autocomplete))
        .route("/environments/switch", post(switch_env))
        .route("/environments/difficulty", post(set_difficulty))
        .route("/environments/reset", post(reset_env))
        .route("/network/firewall", post(firewall_action))
        .route("/vulnerabilities/{id}/remediate", post(remediate_vuln))
        .route("/webapp/nexbank/action", post(nexbank_action))
        .route("/webapp/vulnshop/action", post(vulnshop_action))
        .route("/academy/lesson/{id}/quiz", post(submit_quiz))
        .route("/academy/lesson/{id}/complete", post(complete_lesson))
        .route("/missions/{id}/start", post(start_mission))
        .route("/missions/{id}/hint", post(mission_hint))
        .route("/missions/{id}/submit", post(submit_mission))
        .route("/soc/alerts/{id}/status", post(update_alert))
        .route("/soc/rules/{id}/toggle", post(toggle_rule))
        .route("/forensics/{case_id}/collect", post(forensic_collect))
        .route("/forensics/{case_id}/hash", post(forensic_hash))
        .route("/forensics/{case_id}/timeline", post(forensic_timeline))
        .route("/forensics/{case_id}/notes", post(forensic_notes))
        .route("/forensics/{case_id}/report", post(forensic_report))
        .route("/mentor/ask", post(ask_mentor))
        .route("/workspaces/save", post(save_workspace))
        .route("/workspaces/{id}", delete(delete_workspace))
        .route("/settings", post(save_settings))
        .route("/progress/export", get(export_progress))
        .route("/progress/reset", post(reset_progress))
        .with_state(state);

    let mut router = Router::new().nest("/api", api);

    if let Some(dir) = web_dir {
        if dir.join("index.html").exists() {
            let index = dir.join("index.html");
            let serve = ServeDir::new(&dir).not_found_service(ServeFile::new(index));
            router = router.fallback_service(serve);
        }
    }

    router
        .layer(SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ))
}

async fn health() -> impl IntoResponse {
    Json(json!({
        "status": "ok",
        "service": "CyberForge Rust Simulation Server",
        "version": CYBERFORGE_VERSION,
        "isolation": "strict-offline-sandbox",
        "timestamp": iso_now(),
    }))
}

async fn get_state(State(s): State<ServerState>) -> impl IntoResponse {
    let payload = s.manager.with_lock(|m| m.full_payload());
    Json(payload)
}

async fn sse_events(
    State(s): State<ServerState>,
) -> Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>> {
    let rx = s.events_tx.subscribe();
    let initial = tokio_stream::once(Ok(Event::default().event("connected").data("{\"ok\":true}")));
    let stream = BroadcastStream::new(rx).filter_map(|msg| match msg {
        Ok((name, data)) => Some(Ok(Event::default().event(name).data(data))),
        Err(_) => None,
    });
    Sse::new(initial.chain(stream)).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(25))
            .text("heartbeat"),
    )
}

async fn get_commands() -> impl IntoResponse {
    Json(json!({ "commands": command_catalog() }))
}

async fn get_academy() -> impl IntoResponse {
    Json(json!({ "levels": curriculum_levels(), "tools": kali_tool_docs() }))
}

async fn get_missions() -> impl IntoResponse {
    Json(json!({ "missions": mission_catalog() }))
}

#[derive(Deserialize, Default)]
struct CreateSessionBody {
    title: Option<String>,
}

async fn create_session(
    State(s): State<ServerState>,
    Json(body): Json<CreateSessionBody>,
) -> impl IntoResponse {
    let (session, state) = s.manager.with_lock(|m| {
        let sess = m.engine.create_session(body.title.as_deref());
        let _ = m.persist();
        (sess, m.engine.get_state().clone())
    });
    s.emit("state_update", json!({ "updatedAt": iso_now() }));
    Json(json!({ "session": session, "state": state }))
}

async fn delete_session(State(s): State<ServerState>, Path(id): Path<String>) -> Response {
    let res = s.manager.with_lock(|m| {
        m.engine.delete_session(&id)?;
        let _ = m.persist();
        Ok::<_, cyberforge_core::CyberForgeError>(m.engine.get_state().clone())
    });
    match res {
        Ok(st) => {
            s.emit("state_update", json!({ "updatedAt": iso_now() }));
            Json(json!({ "ok": true, "state": st })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExecBody {
    session_id: Option<String>,
    command: String,
}

async fn exec_command(State(s): State<ServerState>, Json(body): Json<ExecBody>) -> impl IntoResponse {
    let (result, mutation) = s.manager.with_lock(|m| {
        let sid = body
            .session_id
            .unwrap_or_else(|| m.engine.get_state().active_session_id.clone());
        let res = m.engine.exec_command(&sid, &body.command);
        let _ = m.persist();
        (res, m.mutation_payload())
    });
    s.emit("soc_event", json!({ "command": body.command, "exitCode": result.exit_code }));
    Json(json!({
        "result": result,
        "state": mutation.state,
        "skillTree": mutation.skill_tree,
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CompleteBody {
    session_id: Option<String>,
    input: Option<String>,
}

async fn autocomplete(
    State(s): State<ServerState>,
    Json(body): Json<CompleteBody>,
) -> impl IntoResponse {
    let out = s.manager.with_lock(|m| {
        let sid = body
            .session_id
            .unwrap_or_else(|| m.engine.get_state().active_session_id.clone());
        m.engine.autocomplete(&sid, body.input.as_deref().unwrap_or(""))
    });
    Json(out)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SwitchEnvBody {
    env_id: EnvironmentId,
}

async fn switch_env(
    State(s): State<ServerState>,
    Json(body): Json<SwitchEnvBody>,
) -> impl IntoResponse {
    let mutation = s.manager.with_lock(|m| {
        m.engine.switch_environment(body.env_id);
        let _ = m.persist();
        m.mutation_payload()
    });
    s.emit("state_update", json!({ "updatedAt": iso_now() }));
    Json(mutation)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DifficultyBody {
    env_id: Option<EnvironmentId>,
    difficulty: DifficultyLevel,
}

async fn set_difficulty(
    State(s): State<ServerState>,
    Json(body): Json<DifficultyBody>,
) -> impl IntoResponse {
    let mutation = s.manager.with_lock(|m| {
        let target = body.env_id.unwrap_or_else(|| m.engine.get_state().active_env_id);
        m.engine.set_difficulty(target, body.difficulty);
        let _ = m.persist();
        m.mutation_payload()
    });
    s.emit("state_update", json!({ "updatedAt": iso_now() }));
    Json(mutation)
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ResetEnvBody {
    env_id: Option<EnvironmentId>,
}

async fn reset_env(
    State(s): State<ServerState>,
    Json(body): Json<ResetEnvBody>,
) -> impl IntoResponse {
    let mutation = s.manager.with_lock(|m| {
        let target = body.env_id.unwrap_or_else(|| m.engine.get_state().active_env_id);
        m.engine.reset_environment(target);
        let _ = m.persist();
        m.mutation_payload()
    });
    s.emit("state_update", json!({ "updatedAt": iso_now() }));
    Json(mutation)
}

async fn firewall_action(State(s): State<ServerState>, Json(body): Json<Value>) -> Response {
    let action = body.get("action").and_then(Value::as_str).unwrap_or("");
    let env_opt = body
        .get("envId")
        .and_then(Value::as_str)
        .and_then(EnvironmentId::parse);
    let result = s.manager.with_lock(|m| {
        let target_env = env_opt.unwrap_or_else(|| m.engine.get_state().active_env_id);
        match action {
            "add" => {
                let Some(rule) = body.get("rule") else {
                    return Err("Missing firewall rule");
                };
                let act = if rule.get("action").and_then(Value::as_str) == Some("deny") {
                    FirewallAction::Deny
                } else {
                    FirewallAction::Allow
                };
                let dir = if rule.get("direction").and_then(Value::as_str) == Some("outbound") {
                    FirewallDirection::Outbound
                } else {
                    FirewallDirection::Inbound
                };
                let proto = match rule.get("protocol").and_then(Value::as_str) {
                    Some("udp") => FirewallProtocol::Udp,
                    Some("icmp") => FirewallProtocol::Icmp,
                    Some("any") => FirewallProtocol::Any,
                    _ => FirewallProtocol::Tcp,
                };
                let _ = m.engine.add_firewall_rule(
                    target_env,
                    NewFirewallRule {
                        enabled: true,
                        action: act,
                        direction: dir,
                        src: rule.get("src").and_then(Value::as_str).unwrap_or("any").into(),
                        dst: rule.get("dst").and_then(Value::as_str).unwrap_or("any").into(),
                        port: rule.get("port").and_then(Value::as_str).unwrap_or("any").into(),
                        protocol: proto,
                        comment: rule
                            .get("comment")
                            .and_then(Value::as_str)
                            .unwrap_or("Custom virtual ACL rule")
                            .into(),
                    },
                );
            }
            "toggle" => {
                let Some(rid) = body.get("ruleId").and_then(Value::as_str) else {
                    return Err("Missing ruleId");
                };
                m.engine.toggle_firewall_rule(target_env, rid);
            }
            "delete" => {
                let Some(rid) = body.get("ruleId").and_then(Value::as_str) else {
                    return Err("Missing ruleId");
                };
                m.engine.delete_firewall_rule(target_env, rid);
            }
            _ => return Err("Invalid firewall action"),
        }
        let _ = m.persist();
        Ok(m.mutation_payload())
    });

    match result {
        Ok(mutation) => {
            s.emit("state_update", json!({ "updatedAt": iso_now() }));
            Json(mutation).into_response()
        }
        Err(msg) => api_error(StatusCode::BAD_REQUEST, msg),
    }
}

async fn remediate_vuln(State(s): State<ServerState>, Path(id): Path<String>) -> Response {
    let (res, mutation) = s.manager.with_lock(|m| {
        let r = m.engine.apply_remediation(&id);
        if r.ok {
            let _ = m.persist();
        }
        (r, m.mutation_payload())
    });
    if !res.ok {
        return (StatusCode::NOT_FOUND, Json(res)).into_response();
    }
    s.emit("state_update", json!({ "remediated": id }));
    Json(json!({
        "result": res,
        "state": mutation.state,
        "skillTree": mutation.skill_tree,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct WebAppBody {
    action: String,
    #[serde(default)]
    payload: BTreeMap<String, String>,
}

async fn nexbank_action(
    State(s): State<ServerState>,
    Json(body): Json<WebAppBody>,
) -> impl IntoResponse {
    let (res, mutation) = s.manager.with_lock(|m| {
        let r = m.engine.nexbank_action(&body.action, &body.payload);
        let _ = m.persist();
        (r, m.mutation_payload())
    });
    s.emit("soc_event", json!({ "app": "nexbank", "action": body.action }));
    Json(json!({
        "result": res,
        "state": mutation.state,
        "skillTree": mutation.skill_tree,
    }))
}

async fn vulnshop_action(
    State(s): State<ServerState>,
    Json(body): Json<WebAppBody>,
) -> impl IntoResponse {
    let (res, mutation) = s.manager.with_lock(|m| {
        let r = m.engine.vulnshop_action(&body.action, &body.payload);
        let _ = m.persist();
        (r, m.mutation_payload())
    });
    s.emit("soc_event", json!({ "app": "vulnshop", "action": body.action }));
    Json(json!({
        "result": res,
        "state": mutation.state,
        "skillTree": mutation.skill_tree,
    }))
}

#[derive(Deserialize)]
struct QuizBody {
    #[serde(default)]
    answers: BTreeMap<String, usize>,
}

async fn submit_quiz(
    State(s): State<ServerState>,
    Path(id): Path<String>,
    Json(body): Json<QuizBody>,
) -> Response {
    let out = s.manager.with_lock(|m| {
        let r = m.engine.submit_lesson_quiz(&id, body.answers)?;
        let _ = m.persist();
        Some((r, m.mutation_payload()))
    });
    match out {
        Some((res, mutation)) => {
            s.emit("state_update", json!({ "updatedAt": iso_now() }));
            Json(json!({
                "result": res,
                "state": mutation.state,
                "skillTree": mutation.skill_tree,
            }))
            .into_response()
        }
        None => api_error(StatusCode::NOT_FOUND, "Lesson not found"),
    }
}

async fn complete_lesson(State(s): State<ServerState>, Path(id): Path<String>) -> Response {
    let out = s.manager.with_lock(|m| {
        if !m.engine.complete_lesson(&id) {
            return None;
        }
        let _ = m.persist();
        Some(m.mutation_payload())
    });
    match out {
        Some(mutation) => {
            s.emit("state_update", json!({ "updatedAt": iso_now() }));
            Json(mutation).into_response()
        }
        None => api_error(StatusCode::NOT_FOUND, "Lesson not found"),
    }
}

async fn start_mission(State(s): State<ServerState>, Path(id): Path<String>) -> Response {
    let out = s.manager.with_lock(|m| {
        let mp = m.engine.begin_mission(&id)?;
        let _ = m.persist();
        Some((mp, m.mutation_payload()))
    });
    match out {
        Some((mp, mutation)) => {
            s.emit("mission_update", json!({ "missionId": id }));
            Json(json!({
                "missionProgress": mp,
                "state": mutation.state,
                "skillTree": mutation.skill_tree,
            }))
            .into_response()
        }
        None => api_error(StatusCode::NOT_FOUND, "Mission not found"),
    }
}

async fn mission_hint(State(s): State<ServerState>, Path(id): Path<String>) -> Response {
    let out = s.manager.with_lock(|m| {
        let hint = m.engine.get_mission_hint(&id)?;
        let _ = m.persist();
        Some((hint, m.mutation_payload()))
    });
    match out {
        Some((hint, mutation)) => {
            s.emit("state_update", json!({ "updatedAt": iso_now() }));
            Json(json!({
                "hint": hint,
                "state": mutation.state,
                "skillTree": mutation.skill_tree,
            }))
            .into_response()
        }
        None => api_error(StatusCode::NOT_FOUND, "Mission not found"),
    }
}

#[derive(Deserialize)]
struct SubmitMissionBody {
    #[serde(default)]
    recommendations: String,
}

async fn submit_mission(
    State(s): State<ServerState>,
    Path(id): Path<String>,
    Json(body): Json<SubmitMissionBody>,
) -> Response {
    let out = s.manager.with_lock(|m| {
        let report = m.engine.submit_mission(&id, &body.recommendations)?;
        let report_val = serde_json::to_value(&report).unwrap_or_default();
        let _ = m.db.save_mission_report(&id, &report_val, &report.completed_at);
        let _ = m.persist();
        Some((report, m.mutation_payload()))
    });
    match out {
        Some((report, mutation)) => {
            s.emit("mission_update", json!({ "missionId": id, "completed": true }));
            Json(json!({
                "report": report,
                "state": mutation.state,
                "skillTree": mutation.skill_tree,
            }))
            .into_response()
        }
        None => api_error(StatusCode::NOT_FOUND, "Mission not found"),
    }
}

#[derive(Deserialize)]
struct UpdateAlertBody {
    status: AlertStatus,
    note: Option<String>,
}

async fn update_alert(
    State(s): State<ServerState>,
    Path(id): Path<String>,
    Json(body): Json<UpdateAlertBody>,
) -> Response {
    let out = s.manager.with_lock(|m| {
        if !m
            .engine
            .update_alert_status(&id, body.status, body.note.as_deref())
        {
            return None;
        }
        let _ = m.persist();
        Some(m.mutation_payload())
    });
    match out {
        Some(mutation) => {
            s.emit("soc_event", json!({ "alertId": id }));
            Json(mutation).into_response()
        }
        None => api_error(StatusCode::NOT_FOUND, "Alert not found"),
    }
}

async fn toggle_rule(State(s): State<ServerState>, Path(id): Path<String>) -> Response {
    let out = s.manager.with_lock(|m| {
        if !m.engine.toggle_rule(&id) {
            return None;
        }
        let _ = m.persist();
        Some(m.mutation_payload())
    });
    match out {
        Some(mutation) => {
            s.emit("state_update", json!({ "updatedAt": iso_now() }));
            Json(mutation).into_response()
        }
        None => api_error(StatusCode::NOT_FOUND, "Rule not found"),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ForensicCollectBody {
    evidence_id: String,
    note: Option<String>,
}

async fn forensic_collect(
    State(s): State<ServerState>,
    Path(case_id): Path<String>,
    Json(body): Json<ForensicCollectBody>,
) -> Response {
    let out = s.manager.with_lock(|m| {
        m.engine
            .forensic_collect(&case_id, &body.evidence_id, body.note.as_deref())?;
        let _ = m.persist();
        Ok::<_, String>(m.mutation_payload())
    });
    match out {
        Ok(mutation) => {
            s.emit("state_update", json!({ "updatedAt": iso_now() }));
            Json(mutation).into_response()
        }
        Err(msg) => api_error(StatusCode::NOT_FOUND, msg),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ForensicHashBody {
    evidence_id: String,
}

async fn forensic_hash(
    State(s): State<ServerState>,
    Path(case_id): Path<String>,
    Json(body): Json<ForensicHashBody>,
) -> Response {
    let out = s.manager.with_lock(|m| {
        let hashes = m.engine.forensic_hash(&case_id, &body.evidence_id)?;
        let _ = m.persist();
        Some((hashes, m.mutation_payload()))
    });
    match out {
        Some((hashes, mutation)) => {
            s.emit("state_update", json!({ "updatedAt": iso_now() }));
            Json(json!({
                "hashes": hashes,
                "state": mutation.state,
                "skillTree": mutation.skill_tree,
            }))
            .into_response()
        }
        None => api_error(StatusCode::NOT_FOUND, "Evidence not found"),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ForensicTimelineBody {
    entry_id: String,
}

async fn forensic_timeline(
    State(s): State<ServerState>,
    Path(case_id): Path<String>,
    Json(body): Json<ForensicTimelineBody>,
) -> Response {
    let out = s.manager.with_lock(|m| {
        if !m.engine.forensic_toggle_timeline(&case_id, &body.entry_id) {
            return None;
        }
        let _ = m.persist();
        Some(m.mutation_payload())
    });
    match out {
        Some(mutation) => {
            s.emit("state_update", json!({ "updatedAt": iso_now() }));
            Json(mutation).into_response()
        }
        None => api_error(StatusCode::NOT_FOUND, "Timeline entry not found"),
    }
}

#[derive(Deserialize)]
struct ForensicNotesBody {
    #[serde(default)]
    notes: String,
}

async fn forensic_notes(
    State(s): State<ServerState>,
    Path(case_id): Path<String>,
    Json(body): Json<ForensicNotesBody>,
) -> Response {
    let out = s.manager.with_lock(|m| {
        if !m.engine.forensic_save_notes(&case_id, &body.notes) {
            return None;
        }
        let _ = m.persist();
        Some(m.mutation_payload())
    });
    match out {
        Some(mutation) => {
            s.emit("state_update", json!({ "updatedAt": iso_now() }));
            Json(mutation).into_response()
        }
        None => api_error(StatusCode::NOT_FOUND, "Case not found"),
    }
}

async fn forensic_report(
    State(s): State<ServerState>,
    Path(case_id): Path<String>,
    Json(body): Json<ForensicReportInput>,
) -> Response {
    let out = s.manager.with_lock(|m| {
        let report = m.engine.forensic_submit_report(&case_id, body)?;
        let report_val = serde_json::to_value(&report).unwrap_or_default();
        let _ = m
            .db
            .save_forensic_report(&case_id, &report_val, report.score, &report.submitted_at);
        let _ = m.persist();
        Some((report, m.mutation_payload()))
    });
    match out {
        Some((report, mutation)) => {
            s.emit("state_update", json!({ "updatedAt": iso_now() }));
            Json(json!({
                "report": report,
                "state": mutation.state,
                "skillTree": mutation.skill_tree,
            }))
            .into_response()
        }
        None => api_error(StatusCode::NOT_FOUND, "Case not found"),
    }
}

#[derive(Deserialize)]
struct MentorBody {
    question: String,
    context: Option<MentorContext>,
}

async fn ask_mentor(State(s): State<ServerState>, Json(body): Json<MentorBody>) -> Response {
    let q = body.question.trim();
    if q.is_empty() {
        return api_error(StatusCode::BAD_REQUEST, "Question cannot be empty");
    }
    let (reply, mutation) = s.manager.with_lock(|m| {
        let r = m.engine.mentor_ask(q, body.context.as_ref());
        let _ = m.persist();
        (r, m.mutation_payload())
    });
    s.emit("state_update", json!({ "updatedAt": iso_now() }));
    Json(json!({
        "reply": reply,
        "state": mutation.state,
        "skillTree": mutation.skill_tree,
    }))
    .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SaveWorkspaceBody {
    name: Option<String>,
    preset: Option<WorkspaceLayoutPreset>,
    env_id: Option<EnvironmentId>,
    split_ratio: Option<u32>,
    show_attack_chain: Option<bool>,
}

async fn save_workspace(
    State(s): State<ServerState>,
    Json(body): Json<SaveWorkspaceBody>,
) -> impl IntoResponse {
    let (saved, mutation) = s.manager.with_lock(|m| {
        let env_id = body
            .env_id
            .unwrap_or_else(|| m.engine.get_state().active_env_id);
        let ws = m.engine.save_workspace(
            body.name.unwrap_or_else(|| "Saved Layout".into()),
            body.preset.unwrap_or(WorkspaceLayoutPreset::KaliNexbank),
            env_id,
            body.split_ratio.unwrap_or(50),
            body.show_attack_chain.unwrap_or(false),
        );
        let _ = m.persist();
        (ws, m.mutation_payload())
    });
    s.emit("state_update", json!({ "updatedAt": iso_now() }));
    Json(json!({
        "saved": saved,
        "state": mutation.state,
        "skillTree": mutation.skill_tree,
    }))
}

async fn delete_workspace(
    State(s): State<ServerState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let mutation = s.manager.with_lock(|m| {
        m.engine.delete_workspace(&id);
        let _ = m.db.delete_workspace(&id);
        let _ = m.persist();
        m.mutation_payload()
    });
    s.emit("state_update", json!({ "updatedAt": iso_now() }));
    Json(mutation)
}

async fn save_settings(
    State(s): State<ServerState>,
    Json(patch): Json<UserSettingsPatch>,
) -> impl IntoResponse {
    let (settings, mutation) = s.manager.with_lock(|m| {
        let st = m.engine.update_settings(patch);
        let _ = m.persist();
        (st, m.mutation_payload())
    });
    s.emit("state_update", json!({ "updatedAt": iso_now() }));
    Json(json!({
        "settings": settings,
        "state": mutation.state,
        "skillTree": mutation.skill_tree,
    }))
}

async fn export_progress(State(s): State<ServerState>) -> impl IntoResponse {
    let data = s.manager.with_lock(|m| m.export_progress_json());
    (
        [(
            header::CONTENT_DISPOSITION,
            "attachment; filename=\"cyberforge-progress.json\"",
        )],
        Json(data),
    )
}

async fn reset_progress(State(s): State<ServerState>) -> impl IntoResponse {
    let mutation = s.manager.with_lock(|m| {
        let _ = m.db.reset_auxiliary_tables();
        m.engine.reset_all_progress();
        let _ = m.persist();
        m.mutation_payload()
    });
    s.emit("state_update", json!({ "updatedAt": iso_now() }));
    Json(mutation)
}

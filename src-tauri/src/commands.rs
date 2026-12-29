use std::collections::BTreeMap;
use std::sync::Arc;

use cyberforge_core::common::iso_now;
use cyberforge_core::{
    command_catalog, AlertStatus, DifficultyLevel, EnvironmentId, FirewallAction,
    FirewallDirection, FirewallProtocol, ForensicReportInput, MentorContext, NewFirewallRule,
    UserSettingsPatch, WorkspaceLayoutPreset, CYBERFORGE_VERSION,
};
use cyberforge_storage::{DesktopLogger, DesktopPaths, StateManager};
use serde::Serialize;
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, State, WebviewWindow};

pub struct AppState {
    pub manager: Arc<StateManager>,
    pub paths: DesktopPaths,
    pub logger: Arc<DesktopLogger>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopInfo {
    pub version: String,
    pub platform: String,
    pub arch: String,
    pub mode: String,
    pub data_dir: String,
    pub db_path: String,
    pub log_file: String,
    pub isolation: String,
    pub tauri_version: String,
    pub rust_engine_version: String,
}

fn emit_evt(app: &AppHandle, event: &str, payload: Value) {
    let _ = app.emit(event, payload);
}

#[tauri::command]
pub fn get_desktop_info(state: State<'_, AppState>) -> DesktopInfo {
    DesktopInfo {
        version: CYBERFORGE_VERSION.to_string(),
        platform: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        mode: if state.paths.is_portable {
            "portable".into()
        } else {
            "installed".into()
        },
        data_dir: state.paths.data_dir.display().to_string(),
        db_path: state.paths.db_path.display().to_string(),
        log_file: state.paths.log_file.display().to_string(),
        isolation: "strict-offline-sandbox".into(),
        tauri_version: tauri::VERSION.to_string(),
        rust_engine_version: CYBERFORGE_VERSION.to_string(),
    }
}

#[tauri::command]
pub fn toggle_fullscreen(window: WebviewWindow) -> Result<bool, String> {
    let current = window.is_fullscreen().map_err(|e| e.to_string())?;
    let next = !current;
    window.set_fullscreen(next).map_err(|e| e.to_string())?;
    Ok(next)
}

#[tauri::command]
pub fn get_state(state: State<'_, AppState>) -> Result<Value, String> {
    let payload = state.manager.with_lock(|m| m.full_payload());
    serde_json::to_value(payload).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_commands() -> Result<Value, String> {
    serde_json::to_value(json!({ "commands": command_catalog() })).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn create_session(
    app: AppHandle,
    state: State<'_, AppState>,
    title: Option<String>,
) -> Result<Value, String> {
    let (session, st) = state.manager.with_lock(|m| {
        let sess = m.engine.create_session(title.as_deref());
        let _ = m.persist();
        (sess, m.engine.get_state().clone())
    });
    emit_evt(&app, "cyberforge:state_update", json!({ "updatedAt": iso_now() }));
    Ok(json!({ "session": session, "state": st }))
}

#[tauri::command]
pub fn delete_session(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<Value, String> {
    let st = state.manager.with_lock(|m| {
        m.engine.delete_session(&id).map_err(|e| e.to_string())?;
        let _ = m.persist();
        Ok::<_, String>(m.engine.get_state().clone())
    })?;
    emit_evt(&app, "cyberforge:state_update", json!({ "updatedAt": iso_now() }));
    Ok(json!({ "ok": true, "state": st }))
}

#[tauri::command]
pub fn exec_command(
    app: AppHandle,
    state: State<'_, AppState>,
    session_id: String,
    command: String,
) -> Result<Value, String> {
    let (result, mutation) = state.manager.with_lock(|m| {
        let sid = if session_id.is_empty() {
            m.engine.get_state().active_session_id.clone()
        } else {
            session_id
        };
        let res = m.engine.exec_command(&sid, &command);
        let _ = m.persist();
        (res, m.mutation_payload())
    });
    emit_evt(
        &app,
        "cyberforge:soc_event",
        json!({ "command": command, "exitCode": result.exit_code }),
    );
    Ok(json!({
        "result": result,
        "state": mutation.state,
        "skillTree": mutation.skill_tree,
    }))
}

#[tauri::command]
pub fn autocomplete(
    state: State<'_, AppState>,
    session_id: String,
    input: String,
) -> Result<Value, String> {
    let out = state.manager.with_lock(|m| {
        let sid = if session_id.is_empty() {
            m.engine.get_state().active_session_id.clone()
        } else {
            session_id
        };
        m.engine.autocomplete(&sid, &input)
    });
    serde_json::to_value(out).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn switch_env(
    app: AppHandle,
    state: State<'_, AppState>,
    env_id: EnvironmentId,
) -> Result<Value, String> {
    let mutation = state.manager.with_lock(|m| {
        m.engine.switch_environment(env_id);
        let _ = m.persist();
        m.mutation_payload()
    });
    emit_evt(&app, "cyberforge:state_update", json!({ "updatedAt": iso_now() }));
    serde_json::to_value(mutation).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn set_difficulty(
    app: AppHandle,
    state: State<'_, AppState>,
    env_id: EnvironmentId,
    difficulty: DifficultyLevel,
) -> Result<Value, String> {
    let mutation = state.manager.with_lock(|m| {
        m.engine.set_difficulty(env_id, difficulty);
        let _ = m.persist();
        m.mutation_payload()
    });
    emit_evt(&app, "cyberforge:state_update", json!({ "updatedAt": iso_now() }));
    serde_json::to_value(mutation).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn reset_env(
    app: AppHandle,
    state: State<'_, AppState>,
    env_id: EnvironmentId,
) -> Result<Value, String> {
    let mutation = state.manager.with_lock(|m| {
        m.engine.reset_environment(env_id);
        let _ = m.persist();
        m.mutation_payload()
    });
    emit_evt(&app, "cyberforge:state_update", json!({ "updatedAt": iso_now() }));
    serde_json::to_value(mutation).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn firewall_action(
    app: AppHandle,
    state: State<'_, AppState>,
    body: Value,
) -> Result<Value, String> {
    let action = body.get("action").and_then(Value::as_str).unwrap_or("");
    let env_opt = body
        .get("envId")
        .and_then(Value::as_str)
        .and_then(EnvironmentId::parse);
    let mutation = state.manager.with_lock(|m| {
        let target_env = env_opt.unwrap_or_else(|| m.engine.get_state().active_env_id);
        match action {
            "add" => {
                let rule = body.get("rule").ok_or("Missing firewall rule")?;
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
                m.engine
                    .add_firewall_rule(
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
                    )
                    .map_err(|e| e.to_string())?;
            }
            "toggle" => {
                let rid = body
                    .get("ruleId")
                    .and_then(Value::as_str)
                    .ok_or("Missing ruleId")?;
                m.engine.toggle_firewall_rule(target_env, rid);
            }
            "delete" => {
                let rid = body
                    .get("ruleId")
                    .and_then(Value::as_str)
                    .ok_or("Missing ruleId")?;
                m.engine.delete_firewall_rule(target_env, rid);
            }
            _ => return Err("Invalid firewall action".into()),
        }
        let _ = m.persist();
        Ok::<_, String>(m.mutation_payload())
    })?;
    emit_evt(&app, "cyberforge:state_update", json!({ "updatedAt": iso_now() }));
    serde_json::to_value(mutation).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn remediate_vuln(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<Value, String> {
    let (res, mutation) = state.manager.with_lock(|m| {
        let r = m.engine.apply_remediation(&id);
        if r.ok {
            let _ = m.persist();
        }
        (r, m.mutation_payload())
    });
    if !res.ok {
        return Err(res.summary);
    }
    emit_evt(&app, "cyberforge:state_update", json!({ "remediated": id }));
    Ok(json!({
        "result": res,
        "state": mutation.state,
        "skillTree": mutation.skill_tree,
    }))
}

#[tauri::command]
pub fn nexbank_action(
    app: AppHandle,
    state: State<'_, AppState>,
    action: String,
    payload: BTreeMap<String, String>,
) -> Result<Value, String> {
    let (res, mutation) = state.manager.with_lock(|m| {
        let r = m.engine.nexbank_action(&action, &payload);
        let _ = m.persist();
        (r, m.mutation_payload())
    });
    emit_evt(
        &app,
        "cyberforge:soc_event",
        json!({ "app": "nexbank", "action": action }),
    );
    Ok(json!({
        "result": res,
        "state": mutation.state,
        "skillTree": mutation.skill_tree,
    }))
}

#[tauri::command]
pub fn vulnshop_action(
    app: AppHandle,
    state: State<'_, AppState>,
    action: String,
    payload: BTreeMap<String, String>,
) -> Result<Value, String> {
    let (res, mutation) = state.manager.with_lock(|m| {
        let r = m.engine.vulnshop_action(&action, &payload);
        let _ = m.persist();
        (r, m.mutation_payload())
    });
    emit_evt(
        &app,
        "cyberforge:soc_event",
        json!({ "app": "vulnshop", "action": action }),
    );
    Ok(json!({
        "result": res,
        "state": mutation.state,
        "skillTree": mutation.skill_tree,
    }))
}

#[tauri::command]
pub fn submit_quiz(
    app: AppHandle,
    state: State<'_, AppState>,
    lesson_id: String,
    answers: BTreeMap<String, usize>,
) -> Result<Value, String> {
    let (res, mutation) = state.manager.with_lock(|m| {
        let r = m
            .engine
            .submit_lesson_quiz(&lesson_id, answers)
            .ok_or("Lesson not found")?;
        let _ = m.persist();
        Ok::<_, String>((r, m.mutation_payload()))
    })?;
    emit_evt(&app, "cyberforge:state_update", json!({ "updatedAt": iso_now() }));
    Ok(json!({
        "result": res,
        "state": mutation.state,
        "skillTree": mutation.skill_tree,
    }))
}

#[tauri::command]
pub fn complete_lesson(
    app: AppHandle,
    state: State<'_, AppState>,
    lesson_id: String,
) -> Result<Value, String> {
    let mutation = state.manager.with_lock(|m| {
        if !m.engine.complete_lesson(&lesson_id) {
            return Err("Lesson not found".into());
        }
        let _ = m.persist();
        Ok::<_, String>(m.mutation_payload())
    })?;
    emit_evt(&app, "cyberforge:state_update", json!({ "updatedAt": iso_now() }));
    serde_json::to_value(mutation).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn start_mission(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<Value, String> {
    let (mp, mutation) = state.manager.with_lock(|m| {
        let mp = m.engine.begin_mission(&id).ok_or("Mission not found")?;
        let _ = m.persist();
        Ok::<_, String>((mp, m.mutation_payload()))
    })?;
    emit_evt(&app, "cyberforge:mission_update", json!({ "missionId": id }));
    Ok(json!({
        "missionProgress": mp,
        "state": mutation.state,
        "skillTree": mutation.skill_tree,
    }))
}

#[tauri::command]
pub fn mission_hint(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<Value, String> {
    let (hint, mutation) = state.manager.with_lock(|m| {
        let h = m.engine.get_mission_hint(&id).ok_or("Mission not found")?;
        let _ = m.persist();
        Ok::<_, String>((h, m.mutation_payload()))
    })?;
    emit_evt(&app, "cyberforge:state_update", json!({ "updatedAt": iso_now() }));
    Ok(json!({
        "hint": hint,
        "state": mutation.state,
        "skillTree": mutation.skill_tree,
    }))
}

#[tauri::command]
pub fn submit_mission(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
    recommendations: String,
) -> Result<Value, String> {
    let (report, mutation) = state.manager.with_lock(|m| {
        let rep = m
            .engine
            .submit_mission(&id, &recommendations)
            .ok_or("Mission not found")?;
        let val = serde_json::to_value(&rep).unwrap_or_default();
        let _ = m.db.save_mission_report(&id, &val, &rep.completed_at);
        let _ = m.persist();
        Ok::<_, String>((rep, m.mutation_payload()))
    })?;
    emit_evt(
        &app,
        "cyberforge:mission_update",
        json!({ "missionId": id, "completed": true }),
    );
    Ok(json!({
        "report": report,
        "state": mutation.state,
        "skillTree": mutation.skill_tree,
    }))
}

#[tauri::command]
pub fn update_alert(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
    status: AlertStatus,
    note: Option<String>,
) -> Result<Value, String> {
    let mutation = state.manager.with_lock(|m| {
        if !m.engine.update_alert_status(&id, status, note.as_deref()) {
            return Err("Alert not found".into());
        }
        let _ = m.persist();
        Ok::<_, String>(m.mutation_payload())
    })?;
    emit_evt(&app, "cyberforge:soc_event", json!({ "alertId": id }));
    serde_json::to_value(mutation).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn toggle_rule(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<Value, String> {
    let mutation = state.manager.with_lock(|m| {
        if !m.engine.toggle_rule(&id) {
            return Err("Rule not found".into());
        }
        let _ = m.persist();
        Ok::<_, String>(m.mutation_payload())
    })?;
    emit_evt(&app, "cyberforge:state_update", json!({ "updatedAt": iso_now() }));
    serde_json::to_value(mutation).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn forensic_collect(
    app: AppHandle,
    state: State<'_, AppState>,
    case_id: String,
    evidence_id: String,
    note: Option<String>,
) -> Result<Value, String> {
    let mutation = state.manager.with_lock(|m| {
        m.engine
            .forensic_collect(&case_id, &evidence_id, note.as_deref())?;
        let _ = m.persist();
        Ok::<_, String>(m.mutation_payload())
    })?;
    emit_evt(&app, "cyberforge:state_update", json!({ "updatedAt": iso_now() }));
    serde_json::to_value(mutation).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn forensic_hash(
    app: AppHandle,
    state: State<'_, AppState>,
    case_id: String,
    evidence_id: String,
) -> Result<Value, String> {
    let (hashes, mutation) = state.manager.with_lock(|m| {
        let h = m
            .engine
            .forensic_hash(&case_id, &evidence_id)
            .ok_or("Evidence not found")?;
        let _ = m.persist();
        Ok::<_, String>((h, m.mutation_payload()))
    })?;
    emit_evt(&app, "cyberforge:state_update", json!({ "updatedAt": iso_now() }));
    Ok(json!({
        "hashes": hashes,
        "state": mutation.state,
        "skillTree": mutation.skill_tree,
    }))
}

#[tauri::command]
pub fn forensic_timeline(
    app: AppHandle,
    state: State<'_, AppState>,
    case_id: String,
    entry_id: String,
) -> Result<Value, String> {
    let mutation = state.manager.with_lock(|m| {
        if !m.engine.forensic_toggle_timeline(&case_id, &entry_id) {
            return Err("Timeline entry not found".into());
        }
        let _ = m.persist();
        Ok::<_, String>(m.mutation_payload())
    })?;
    emit_evt(&app, "cyberforge:state_update", json!({ "updatedAt": iso_now() }));
    serde_json::to_value(mutation).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn forensic_notes(
    app: AppHandle,
    state: State<'_, AppState>,
    case_id: String,
    notes: String,
) -> Result<Value, String> {
    let mutation = state.manager.with_lock(|m| {
        if !m.engine.forensic_save_notes(&case_id, &notes) {
            return Err("Case not found".into());
        }
        let _ = m.persist();
        Ok::<_, String>(m.mutation_payload())
    })?;
    emit_evt(&app, "cyberforge:state_update", json!({ "updatedAt": iso_now() }));
    serde_json::to_value(mutation).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn forensic_report(
    app: AppHandle,
    state: State<'_, AppState>,
    case_id: String,
    payload: ForensicReportInput,
) -> Result<Value, String> {
    let (report, mutation) = state.manager.with_lock(|m| {
        let rep = m
            .engine
            .forensic_submit_report(&case_id, payload)
            .ok_or("Case not found")?;
        let val = serde_json::to_value(&rep).unwrap_or_default();
        let _ = m
            .db
            .save_forensic_report(&case_id, &val, rep.score, &rep.submitted_at);
        let _ = m.persist();
        Ok::<_, String>((rep, m.mutation_payload()))
    })?;
    emit_evt(&app, "cyberforge:state_update", json!({ "updatedAt": iso_now() }));
    Ok(json!({
        "report": report,
        "state": mutation.state,
        "skillTree": mutation.skill_tree,
    }))
}

#[tauri::command]
pub fn ask_mentor(
    app: AppHandle,
    state: State<'_, AppState>,
    question: String,
    context: Option<MentorContext>,
) -> Result<Value, String> {
    let trimmed = question.trim();
    if trimmed.is_empty() {
        return Err("Question cannot be empty".into());
    }
    let (reply, mutation) = state.manager.with_lock(|m| {
        let r = m.engine.mentor_ask(trimmed, context.as_ref());
        let _ = m.persist();
        (r, m.mutation_payload())
    });
    emit_evt(&app, "cyberforge:state_update", json!({ "updatedAt": iso_now() }));
    Ok(json!({
        "reply": reply,
        "state": mutation.state,
        "skillTree": mutation.skill_tree,
    }))
}

#[tauri::command]
pub fn save_workspace(
    app: AppHandle,
    state: State<'_, AppState>,
    name: String,
    preset: WorkspaceLayoutPreset,
    env_id: EnvironmentId,
    split_ratio: u32,
    show_attack_chain: bool,
) -> Result<Value, String> {
    let (saved, mutation) = state.manager.with_lock(|m| {
        let ws = m
            .engine
            .save_workspace(name, preset, env_id, split_ratio, show_attack_chain);
        let _ = m.persist();
        (ws, m.mutation_payload())
    });
    emit_evt(&app, "cyberforge:state_update", json!({ "updatedAt": iso_now() }));
    Ok(json!({
        "saved": saved,
        "state": mutation.state,
        "skillTree": mutation.skill_tree,
    }))
}

#[tauri::command]
pub fn delete_workspace(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<Value, String> {
    let mutation = state.manager.with_lock(|m| {
        m.engine.delete_workspace(&id);
        let _ = m.db.delete_workspace(&id);
        let _ = m.persist();
        m.mutation_payload()
    });
    emit_evt(&app, "cyberforge:state_update", json!({ "updatedAt": iso_now() }));
    serde_json::to_value(mutation).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn save_settings(
    app: AppHandle,
    state: State<'_, AppState>,
    patch: UserSettingsPatch,
) -> Result<Value, String> {
    let (settings, mutation) = state.manager.with_lock(|m| {
        let st = m.engine.update_settings(patch);
        let _ = m.persist();
        (st, m.mutation_payload())
    });
    emit_evt(&app, "cyberforge:state_update", json!({ "updatedAt": iso_now() }));
    Ok(json!({
        "settings": settings,
        "state": mutation.state,
        "skillTree": mutation.skill_tree,
    }))
}

#[tauri::command]
pub fn export_progress(state: State<'_, AppState>) -> Value {
    state.manager.with_lock(|m| m.export_progress_json())
}

#[tauri::command]
pub fn reset_progress(app: AppHandle, state: State<'_, AppState>) -> Result<Value, String> {
    let mutation = state.manager.with_lock(|m| {
        let _ = m.db.reset_auxiliary_tables();
        m.engine.reset_all_progress();
        let _ = m.persist();
        m.mutation_payload()
    });
    emit_evt(&app, "cyberforge:state_update", json!({ "updatedAt": iso_now() }));
    serde_json::to_value(mutation).map_err(|e| e.to_string())
}

use regex::Regex;
use serde_json::{json, Value};
use std::collections::BTreeMap;

use crate::auth_sim::{simulate_nexbank_login, simulate_vulnshop_login};
use crate::catalogs::{
    curriculum_levels, seed_environments, seed_forensic_cases, seed_hashes, seed_vulnerabilities,
};
use crate::commands::{dispatch_command, get_autocomplete_suggestions, validate_command_syntax};
use crate::common::{iso_now, make_id};
use crate::error::CyberForgeError;
use crate::events::{
    create_default_detection_rules, create_initial_soc_telemetry, emit_soc_event,
    push_attack_stage, SocEventInput,
};
use crate::forensics::{
    collect_evidence_item, hash_evidence_item, submit_forensic_report, toggle_timeline_flag,
};
use crate::http_sim::{simulate_http_request, SimHttpRequest};
use crate::mentor::ask_cyber_mentor;
use crate::missions::{
    evaluate_all_missions, reveal_next_hint, start_mission, submit_mission_recommendations,
};
use crate::network::apply_environment_difficulty;
use crate::progression::{award_xp, create_initial_progression, evaluate_achievements};
use crate::sql_sim::{
    create_seed_databases, looks_like_xss, query_nexbank_transactions, search_vulnshop_products,
};
use crate::types::{
    ActivityCategory, AlertStatus, AttackStage, AttackStageEvent, AutocompleteResponse,
    CommandResult, DifficultyLevel, EnvironmentId, FirewallRule, ForensicHashes, ForensicReport,
    ForensicReportInput, LessonProgress, MentorContext, MentorMessage, MissionProgress,
    MissionReport, MsfState, NewFirewallRule, QuizResult, RecentLab, RemediationResult,
    SavedWorkspaceLayout, Severity, SimulationState, SkillCategoryId, SocCategory, SyntheticReview,
    TerminalEntry, TerminalSessionState, UserSettings, UserSettingsPatch, VulnStatus, WebAppState,
    WorkspaceLayoutPreset,
};
use crate::vfs::{create_seed_processes, create_seed_vfs};
use crate::vuln::remediate_vulnerability;
use crate::CYBERFORGE_VERSION;

pub fn create_initial_settings() -> UserSettings {
    UserSettings {
        theme: "dark".into(),
        high_contrast: false,
        reduced_motion: false,
        terminal_font: "JetBrains Mono".into(),
        terminal_font_size: 13,
        assistance_mode: "guided".into(),
        sound_enabled: false,
        show_line_numbers: false,
        default_layout: WorkspaceLayoutPreset::KaliNexbank,
        learner_name: "Analyst".into(),
    }
}

pub fn create_terminal_session(
    id: &str,
    title: &str,
    env_id: EnvironmentId,
    host: &str,
) -> TerminalSessionState {
    TerminalSessionState {
        id: id.into(),
        title: title.into(),
        cwd: "/home/kali".into(),
        user: "kali".into(),
        host: host.into(),
        env_id,
        history: Vec::new(),
        entries: vec![TerminalEntry {
            id: make_id("term"),
            timestamp: iso_now(),
            cwd: "/home/kali".into(),
            command: String::new(),
            output: [
                format!("CyberForge Kali Simulator v{CYBERFORGE_VERSION} — Isolated Offline Training Environment"),
                "Synthetic ranges ready: corporate | nexbank | homenet | vulnshop".into(),
                "Type \"help\" for supported tools or \"cat README.txt\" to begin.".into(),
            ]
            .join("\n"),
            exit_code: 0,
            is_error: None,
            is_isolation_block: None,
            hint: None,
        }],
        msf: MsfState::default(),
        created_at: iso_now(),
    }
}

pub fn create_initial_simulation_state() -> SimulationState {
    let (events, alerts) = create_initial_soc_telemetry();
    let initial_session = create_terminal_session("term-1", "Kali-1", EnvironmentId::Corporate, "kali");
    let mut terminal_sessions = BTreeMap::new();
    let active_session_id = initial_session.id.clone();
    terminal_sessions.insert(active_session_id.clone(), initial_session);

    let mut discovered_hosts_by_env = BTreeMap::new();
    discovered_hosts_by_env.insert(
        EnvironmentId::Corporate,
        vec!["corp-kali".into(), "corp-rtr".into()],
    );
    discovered_hosts_by_env.insert(
        EnvironmentId::Nexbank,
        vec!["nb-kali".into(), "nb-fw".into()],
    );
    discovered_hosts_by_env.insert(
        EnvironmentId::Homenet,
        vec!["hn-kali".into(), "hn-router".into()],
    );
    discovered_hosts_by_env.insert(
        EnvironmentId::Vulnshop,
        vec!["vs-kali".into(), "vs-gw".into()],
    );

    SimulationState {
        version: 1,
        active_env_id: EnvironmentId::Corporate,
        active_session_id,
        environments: seed_environments(),
        vfs: create_seed_vfs(),
        processes: create_seed_processes(),
        vulnerabilities: seed_vulnerabilities(),
        captured_traffic: Vec::new(),
        soc_events: events,
        soc_alerts: alerts,
        detection_rules: create_default_detection_rules(),
        attack_chain: vec![AttackStageEvent {
            id: "atk-seed-1".into(),
            env_id: EnvironmentId::Corporate,
            timestamp: iso_now(),
            stage: AttackStage::Attacker,
            label: "Assessment Station Ready".into(),
            command_or_action: "Workspace initialized".into(),
            target_host: "kali.meridian.sim".into(),
            why_it_worked: "Authorized training workstation booted on isolated VLAN.".into(),
            evidence_created: "Initial session record logged".into(),
            how_to_prevent: "Maintain strict segmentation between test and production environments.".into(),
            severity: Severity::Info,
            blocked: None,
        }],
        databases: create_seed_databases(),
        hashes: seed_hashes(),
        terminal_sessions,
        forensic_cases: seed_forensic_cases(),
        progression: create_initial_progression(),
        settings: create_initial_settings(),
        saved_workspaces: vec![SavedWorkspaceLayout {
            id: "ws-default-1".into(),
            name: "NexBank Assessment Layout".into(),
            preset: WorkspaceLayoutPreset::KaliNexbank,
            env_id: EnvironmentId::Nexbank,
            split_ratio: 50,
            show_attack_chain: true,
            created_at: iso_now(),
        }],
        mentor_history: vec![MentorMessage {
            id: "msg-welcome".into(),
            role: "mentor".into(),
            content: "Welcome to **CyberForge**! I am your context-aware Cybersecurity Mentor. I track your active range, lesson, mission, and recent commands so I can give tailored hints, diagnose errors, and explain defensive controls—strictly inside our synthetic sandbox.".into(),
            timestamp: iso_now(),
            context_tag: Some("Mentor Ready".into()),
            suggestions: Some(vec![
                "Give me a hint".into(),
                "Explain nmap".into(),
                "Analyze my progress".into(),
            ]),
        }],
        discovered_hosts_by_env,
        inspected_alerts_count: 0,
        commands_history_global: Vec::new(),
        web_app_state: WebAppState {
            nexbank_user: None,
            vulnshop_user: None,
            last_sql_query: String::new(),
            last_xss_warning: None,
            last_csrf_note: None,
        },
    }
}

pub struct CyberForgeEngine {
    pub state: SimulationState,
}

impl Default for CyberForgeEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl CyberForgeEngine {
    pub fn new() -> Self {
        Self {
            state: create_initial_simulation_state(),
        }
    }

    pub fn from_state(state: SimulationState) -> Self {
        Self { state }
    }

    pub fn get_state(&self) -> &SimulationState {
        &self.state
    }

    pub fn switch_environment(&mut self, env_id: EnvironmentId) {
        if !self.state.environments.contains_key(&env_id) {
            return;
        }
        self.state.active_env_id = env_id;
        self.state.progression.recent_labs.retain(|r| r.env_id != env_id);
        self.state.progression.recent_labs.insert(
            0,
            RecentLab {
                env_id,
                opened_at: iso_now(),
            },
        );
        self.state.progression.recent_labs.truncate(6);
        if let Some(sess) = self
            .state
            .terminal_sessions
            .get_mut(&self.state.active_session_id)
        {
            sess.env_id = env_id;
        }
    }

    pub fn set_difficulty(&mut self, env_id: EnvironmentId, difficulty: DifficultyLevel) {
        let Some(env) = self.state.environments.get_mut(&env_id) else {
            return;
        };
        apply_environment_difficulty(env, difficulty);
        let attacker_ip = env.attacker_ip.clone();
        let subnet = env.subnet.clone();
        let host_id = env
            .hosts
            .first()
            .map(|h| h.id.clone())
            .unwrap_or_else(|| env_id.as_str().to_string());
        let env_name = env.name.clone();
        emit_soc_event(
            &mut self.state,
            SocEventInput {
                env_id,
                source_ip: attacker_ip,
                dest_ip: subnet,
                dest_port: None,
                protocol: "SYSTEM",
                host_id,
                category: SocCategory::System,
                event_type: "CONFIG_CHANGE",
                severity: Severity::Info,
                summary: format!(
                    "Range difficulty changed to {} for {env_name}",
                    difficulty.as_str().to_ascii_uppercase()
                ),
                raw_log: format!(
                    "env_config env={} difficulty={}",
                    env_id.as_str(),
                    difficulty.as_str()
                ),
                suspicious: false,
            },
        );
    }

    pub fn create_session(&mut self, title: Option<&str>) -> TerminalSessionState {
        let num = self.state.terminal_sessions.len() + 1;
        let id = make_id("term-s");
        let fallback_title = format!("Kali-{num}");
        let sess = create_terminal_session(
            &id,
            title.filter(|t| !t.trim().is_empty()).unwrap_or(&fallback_title),
            self.state.active_env_id,
            "kali",
        );
        self.state.terminal_sessions.insert(id.clone(), sess.clone());
        self.state.active_session_id = id;
        sess
    }

    pub fn delete_session(&mut self, session_id: &str) -> Result<(), CyberForgeError> {
        if self.state.terminal_sessions.len() <= 1
            || !self.state.terminal_sessions.contains_key(session_id)
        {
            return Err(CyberForgeError::LastSession);
        }
        self.state.terminal_sessions.remove(session_id);
        if self.state.active_session_id == session_id {
            if let Some(first_key) = self.state.terminal_sessions.keys().next().cloned() {
                self.state.active_session_id = first_key;
            }
        }
        Ok(())
    }

    pub fn exec_command(&mut self, session_id: &str, raw_command: &str) -> CommandResult {
        let resolved_sid = if self.state.terminal_sessions.contains_key(session_id) {
            session_id.to_string()
        } else if let Some(first) = self.state.terminal_sessions.keys().next().cloned() {
            first
        } else {
            self.create_session(None).id
        };
        self.state.active_session_id = resolved_sid.clone();
        let cmd = raw_command.trim();
        if cmd.is_empty() {
            return CommandResult {
                output: String::new(),
                exit_code: 0,
                clear_screen: None,
                is_isolation_block: None,
                hint: None,
                discovered_hosts: None,
                discovered_vulns: None,
                events_generated: None,
                xp_earned: None,
            };
        }

        let cwd_before = self.state.terminal_sessions[&resolved_sid].cwd.clone();
        let result = dispatch_command(&mut self.state, &resolved_sid, cmd);

        if let Some(sess) = self.state.terminal_sessions.get_mut(&resolved_sid) {
            if result.clear_screen.unwrap_or(false) {
                sess.entries.clear();
            } else {
                sess.entries.push(TerminalEntry {
                    id: make_id("ent"),
                    timestamp: iso_now(),
                    cwd: cwd_before,
                    command: cmd.to_string(),
                    output: result.output.clone(),
                    exit_code: result.exit_code,
                    is_error: Some(
                        result.exit_code != 0 && !result.is_isolation_block.unwrap_or(false),
                    ),
                    is_isolation_block: result.is_isolation_block,
                    hint: result.hint.clone(),
                });
                if sess.entries.len() > 200 {
                    let excess = sess.entries.len() - 200;
                    sess.entries.drain(0..excess);
                }
            }
            sess.history.push(cmd.to_string());
            if sess.history.len() > 100 {
                sess.history.remove(0);
            }
        }

        self.state.commands_history_global.push(cmd.to_string());
        self.state.progression.commands_executed += 1;
        if result.exit_code == 0 {
            self.state.progression.successful_commands += 1;
            if self.state.progression.commands_executed <= 5 {
                let short_name = self
                    .state
                    .environments
                    .get(&self.state.active_env_id)
                    .map(|e| e.short_name.clone())
                    .unwrap_or_default();
                award_xp(
                    &mut self.state,
                    10,
                    ActivityCategory::Terminal,
                    &format!("Executed: {cmd}"),
                    &format!("Ran simulated command in {short_name}"),
                    None,
                );
            }
        }

        let mut matched_lessons = Vec::new();
        for level in curriculum_levels() {
            for lesson in &level.lessons {
                if let Ok(re) = Regex::new(&format!("(?i){}", lesson.exercise.match_regex)) {
                    if re.is_match(cmd) {
                        matched_lessons.push((
                            lesson.id.clone(),
                            lesson.title.clone(),
                            lesson.skill_category,
                        ));
                    }
                }
            }
        }
        for (lesson_id, title, skill) in matched_lessons {
            let newly_passed = {
                let lp = self.ensure_lesson_progress(&lesson_id);
                if !lp.exercise_passed {
                    lp.exercise_passed = true;
                    true
                } else {
                    false
                }
            };
            if newly_passed {
                award_xp(
                    &mut self.state,
                    20,
                    ActivityCategory::Lesson,
                    &format!("Exercise Passed: {title}"),
                    &format!("Matched with command: {cmd}"),
                    Some(skill),
                );
            }
            self.check_lesson_completion(&lesson_id);
        }

        evaluate_all_missions(&mut self.state);
        evaluate_achievements(&mut self.state);
        result
    }

    pub fn autocomplete(&self, session_id: &str, input: &str) -> AutocompleteResponse {
        let resolved_sid = if self.state.terminal_sessions.contains_key(session_id) {
            session_id
        } else {
            self.state
                .terminal_sessions
                .keys()
                .next()
                .map(String::as_str)
                .unwrap_or("")
        };
        AutocompleteResponse {
            suggestions: get_autocomplete_suggestions(&self.state, resolved_sid, input),
            validation: validate_command_syntax(input),
        }
    }

    pub fn add_firewall_rule(
        &mut self,
        env_id: EnvironmentId,
        rule: NewFirewallRule,
    ) -> Result<FirewallRule, CyberForgeError> {
        let Some(env) = self.state.environments.get_mut(&env_id) else {
            return Err(CyberForgeError::InvalidEnvironment(env_id.as_str().into()));
        };
        let new_rule = FirewallRule {
            id: make_id("fw"),
            env_id,
            order: 0,
            enabled: rule.enabled,
            action: rule.action,
            direction: rule.direction,
            src: rule.src.clone(),
            dst: rule.dst.clone(),
            port: rule.port.clone(),
            protocol: rule.protocol,
            comment: rule.comment.clone(),
        };
        env.firewall_rules.insert(0, new_rule.clone());
        for (idx, r) in env.firewall_rules.iter_mut().enumerate() {
            r.order = idx + 1;
        }
        let attacker_ip = env.attacker_ip.clone();
        let host_id = env
            .hosts
            .first()
            .map(|h| h.id.clone())
            .unwrap_or_else(|| env_id.as_str().into());
        let action_upper = format!("{:?}", rule.action).to_ascii_uppercase();
        let proto_upper = format!("{:?}", rule.protocol).to_ascii_uppercase();
        let protocol_static: &'static str = match proto_upper.as_str() {
            "TCP" => "TCP",
            "UDP" => "UDP",
            "ICMP" => "ICMP",
            _ => "ANY",
        };
        emit_soc_event(
            &mut self.state,
            SocEventInput {
                env_id,
                source_ip: attacker_ip,
                dest_ip: rule.dst.clone(),
                dest_port: None,
                protocol: protocol_static,
                host_id,
                category: SocCategory::Defense,
                event_type: "FIREWALL_RULE_ADDED",
                severity: Severity::Info,
                summary: format!(
                    "Firewall rule added: {action_upper} {} → {}:{}",
                    rule.src, rule.dst, rule.port
                ),
                raw_log: format!(
                    "fw_update action={} dst={} port={} comment=\"{}\"",
                    action_upper.to_ascii_lowercase(),
                    rule.dst,
                    rule.port,
                    rule.comment
                ),
                suspicious: false,
            },
        );
        Ok(new_rule)
    }

    pub fn toggle_firewall_rule(&mut self, env_id: EnvironmentId, rule_id: &str) -> bool {
        let Some(env) = self.state.environments.get_mut(&env_id) else {
            return false;
        };
        let Some(rule) = env.firewall_rules.iter_mut().find(|r| r.id == rule_id) else {
            return false;
        };
        rule.enabled = !rule.enabled;
        true
    }

    pub fn delete_firewall_rule(&mut self, env_id: EnvironmentId, rule_id: &str) -> bool {
        let Some(env) = self.state.environments.get_mut(&env_id) else {
            return false;
        };
        let before = env.firewall_rules.len();
        env.firewall_rules.retain(|r| r.id != rule_id);
        env.firewall_rules.len() < before
    }

    pub fn apply_remediation(&mut self, vuln_id: &str) -> RemediationResult {
        let res = remediate_vulnerability(&mut self.state, vuln_id);
        if res.ok {
            if let Some(ref v) = res.vuln {
                award_xp(
                    &mut self.state,
                    60,
                    ActivityCategory::Defense,
                    "Vulnerability Remediated",
                    &v.title,
                    Some(SkillCategoryId::Defense),
                );
                evaluate_all_missions(&mut self.state);
                evaluate_achievements(&mut self.state);
            }
        }
        res
    }

    pub fn nexbank_action(&mut self, action: &str, payload: &BTreeMap<String, String>) -> Value {
        self.switch_environment(EnvironmentId::Nexbank);
        let get = |k: &str| payload.get(k).map(String::as_str).unwrap_or("");
        match action {
            "login" => {
                let res = simulate_nexbank_login(&mut self.state, get("email"), get("password"), "10.88.0.5");
                simulate_http_request(
                    &mut self.state,
                    SimHttpRequest {
                        method: "POST",
                        url: "http://auth.nexbank.sim/api/login",
                        source_ip: None,
                        request_headers: None,
                        request_body: Some(format!("email={}", get("email"))),
                        record_traffic: true,
                    },
                );
                evaluate_all_missions(&mut self.state);
                evaluate_achievements(&mut self.state);
                res
            }
            "logout" => {
                self.state.web_app_state.nexbank_user = None;
                json!({ "ok": true, "message": "Signed out of NexBank synthetic session." })
            }
            "search_transactions" => {
                let acct = self
                    .state
                    .web_app_state
                    .nexbank_user
                    .as_ref()
                    .map(|u| u.account_number.clone())
                    .unwrap_or_else(|| "SYN-NB-1001".into());
                let q = get("query");
                let encoded = q.replace(' ', "%20").replace('\'', "%27").replace('=', "%3D");
                simulate_http_request(
                    &mut self.state,
                    SimHttpRequest {
                        method: "GET",
                        url: &format!("http://web.nexbank.sim/api/transactions?q={encoded}"),
                        source_ip: None,
                        request_headers: None,
                        request_body: None,
                        record_traffic: true,
                    },
                );
                let res = query_nexbank_transactions(&mut self.state, q, &acct, "10.88.0.5");
                evaluate_all_missions(&mut self.state);
                evaluate_achievements(&mut self.state);
                res
            }
            "lookup_account" => {
                let id = payload.get("id").map(String::as_str).unwrap_or("1001");
                let http_res = simulate_http_request(
                    &mut self.state,
                    SimHttpRequest {
                        method: "GET",
                        url: &format!("http://api.nexbank.sim/api/v1/accounts/{id}"),
                        source_ip: None,
                        request_headers: None,
                        request_body: None,
                        record_traffic: true,
                    },
                );
                evaluate_all_missions(&mut self.state);
                evaluate_achievements(&mut self.state);
                json!({
                    "status": http_res.status,
                    "headers": http_res.headers,
                    "body": http_res.body,
                    "flags": http_res.flags
                })
            }
            "debug_endpoint" => {
                let http_res = simulate_http_request(
                    &mut self.state,
                    SimHttpRequest {
                        method: "GET",
                        url: "http://api.nexbank.sim/api/dev/debug",
                        source_ip: None,
                        request_headers: None,
                        request_body: None,
                        record_traffic: true,
                    },
                );
                evaluate_all_missions(&mut self.state);
                evaluate_achievements(&mut self.state);
                json!({
                    "status": http_res.status,
                    "headers": http_res.headers,
                    "body": http_res.body,
                    "flags": http_res.flags
                })
            }
            "portal_view" => {
                let mfa_enabled = self.state.environments[&EnvironmentId::Nexbank].mfa_enabled;
                let role_header = payload.get("role").map(String::as_str).unwrap_or("customer");
                let mut req_headers = BTreeMap::new();
                req_headers.insert("X-Simulated-Role".into(), role_header.into());
                let http_res = simulate_http_request(
                    &mut self.state,
                    SimHttpRequest {
                        method: "GET",
                        url: "http://portal.nexbank.sim/admin",
                        source_ip: None,
                        request_headers: Some(req_headers),
                        request_body: None,
                        record_traffic: true,
                    },
                );
                if !mfa_enabled && role_header == "admin" {
                    if let Some(v) = self.state.vulnerabilities.iter_mut().find(|x| x.id == "nb-v-rbac") {
                        if v.status == VulnStatus::Open {
                            v.status = VulnStatus::Discovered;
                        }
                    }
                    emit_soc_event(
                        &mut self.state,
                        SocEventInput {
                            env_id: EnvironmentId::Nexbank,
                            source_ip: "10.88.0.5".into(),
                            dest_ip: "10.88.0.15".into(),
                            dest_port: Some(8080),
                            protocol: "HTTP",
                            host_id: "nb-portal".into(),
                            category: SocCategory::Auth,
                            event_type: "ACCESS_CONTROL_VIOLATION",
                            severity: Severity::High,
                            summary: "Client-supplied role header accessed employee portal overview".into(),
                            raw_log: "portal_rbac role_header=admin server_enforced=false".into(),
                            suspicious: true,
                        },
                    );
                    let employees: Vec<Value> = self
                        .state
                        .databases
                        .nexbank
                        .customers
                        .iter()
                        .map(|c| {
                            json!({
                                "name": c.name,
                                "role": c.role,
                                "hashAlgo": c.hash_algo,
                                "mfaEnabled": c.mfa_enabled
                            })
                        })
                        .collect();
                    json!({
                        "allowed": true,
                        "warning": "Broken Access Control! The simulated portal trusted the client-side X-Simulated-Role header because MFA/RBAC enforcement is off.",
                        "employees": employees,
                        "headers": http_res.headers
                    })
                } else {
                    let allowed = mfa_enabled
                        && self
                            .state
                            .web_app_state
                            .nexbank_user
                            .as_ref()
                            .map(|u| u.role == "admin")
                            .unwrap_or(false);
                    json!({
                        "allowed": allowed,
                        "warning": if mfa_enabled {
                            "Access denied: server-side RBAC + MFA blocked client role spoofing."
                        } else {
                            "Viewing customer-level portal."
                        },
                        "employees": [],
                        "headers": http_res.headers
                    })
                }
            }
            _ => json!({ "error": "Unknown NexBank action." }),
        }
    }

    pub fn vulnshop_action(&mut self, action: &str, payload: &BTreeMap<String, String>) -> Value {
        self.switch_environment(EnvironmentId::Vulnshop);
        let get = |k: &str| payload.get(k).map(String::as_str).unwrap_or("");
        match action {
            "login" => {
                let res = simulate_vulnshop_login(&mut self.state, get("username"), get("password"), "10.55.0.5");
                simulate_http_request(
                    &mut self.state,
                    SimHttpRequest {
                        method: "POST",
                        url: "http://app.vulnshop.sim/login",
                        source_ip: None,
                        request_headers: None,
                        request_body: Some(format!("username={}", get("username"))),
                        record_traffic: true,
                    },
                );
                evaluate_all_missions(&mut self.state);
                evaluate_achievements(&mut self.state);
                res
            }
            "logout" => {
                self.state.web_app_state.vulnshop_user = None;
                json!({ "ok": true })
            }
            "search" => {
                let q = get("query");
                let encoded = q.replace(' ', "%20").replace('\'', "%27").replace('=', "%3D");
                simulate_http_request(
                    &mut self.state,
                    SimHttpRequest {
                        method: "GET",
                        url: &format!("http://app.vulnshop.sim/search?q={encoded}"),
                        source_ip: None,
                        request_headers: None,
                        request_body: None,
                        record_traffic: true,
                    },
                );
                let res = search_vulnshop_products(&mut self.state, q, "10.55.0.5");
                evaluate_all_missions(&mut self.state);
                evaluate_achievements(&mut self.state);
                res
            }
            "add_review" => {
                let comment = get("comment");
                let is_xss = looks_like_xss(comment);
                let xss_patched = self.state.environments[&EnvironmentId::Vulnshop].xss_patched;
                if is_xss {
                    if let Some(v) = self.state.vulnerabilities.iter_mut().find(|x| x.id == "vs-v-xss") {
                        if v.status == VulnStatus::Open {
                            v.status = VulnStatus::Discovered;
                        }
                    }
                    let snippet: String = comment.chars().take(80).collect();
                    emit_soc_event(
                        &mut self.state,
                        SocEventInput {
                            env_id: EnvironmentId::Vulnshop,
                            source_ip: "10.55.0.5".into(),
                            dest_ip: "10.55.0.10".into(),
                            dest_port: Some(80),
                            protocol: "HTTP",
                            host_id: "vs-app".into(),
                            category: SocCategory::Web,
                            event_type: "XSS_ATTEMPT",
                            severity: if xss_patched { Severity::Low } else { Severity::High },
                            summary: if xss_patched {
                                "Stored XSS escaped safely".into()
                            } else {
                                "Stored XSS payload submitted in product review".into()
                            },
                            raw_log: format!("review_post encoded={xss_patched} payload=\"{snippet}\""),
                            suspicious: true,
                        },
                    );
                }
                let author = self
                    .state
                    .web_app_state
                    .vulnshop_user
                    .as_ref()
                    .map(|u| u.username.clone())
                    .unwrap_or_else(|| "guest_buyer".into());
                let sanitized = if xss_patched {
                    comment.replace('<', "&lt;").replace('>', "&gt;")
                } else {
                    comment.to_string()
                };
                self.state.databases.vulnshop.reviews.insert(
                    0,
                    SyntheticReview {
                        id: chrono::Utc::now().timestamp_millis(),
                        product_id: get("productId").parse::<u32>().unwrap_or(1),
                        author,
                        rating: 5,
                        comment: sanitized,
                        created_at: iso_now(),
                        contains_xss: Some(is_xss && !xss_patched),
                    },
                );
                evaluate_all_missions(&mut self.state);
                evaluate_achievements(&mut self.state);
                json!({
                    "ok": true,
                    "sandboxAlert": if is_xss && !xss_patched {
                        Value::String("Stored XSS triggered (safely sandboxed — raw HTML is never executed).".into())
                    } else {
                        Value::Null
                    }
                })
            }
            "update_email" => {
                let csrf_patched = self.state.environments[&EnvironmentId::Vulnshop].csrf_patched;
                let csrf_token = get("csrfToken");
                if !csrf_patched {
                    if let Some(v) = self.state.vulnerabilities.iter_mut().find(|x| x.id == "vs-v-csrf") {
                        if v.status == VulnStatus::Open {
                            v.status = VulnStatus::Discovered;
                        }
                    }
                    let note = "Warning: Email updated WITHOUT an anti-CSRF token or SameSite=Strict cookie.";
                    self.state.web_app_state.last_csrf_note = Some(note.into());
                    simulate_http_request(
                        &mut self.state,
                        SimHttpRequest {
                            method: "POST",
                            url: "http://app.vulnshop.sim/account/email",
                            source_ip: None,
                            request_headers: None,
                            request_body: Some(format!("email={}", get("email"))),
                            record_traffic: true,
                        },
                    );
                    json!({ "ok": true, "csrfProtected": false, "message": note })
                } else if csrf_token.is_empty() {
                    json!({ "ok": false, "csrfProtected": true, "message": "403 Forbidden: Missing anti-CSRF token (CSRF protection active)." })
                } else {
                    json!({ "ok": true, "csrfProtected": true, "message": "Email updated safely with verified anti-CSRF token." })
                }
            }
            "lookup_user" => {
                let id = payload.get("id").map(String::as_str).unwrap_or("1");
                let res = simulate_http_request(
                    &mut self.state,
                    SimHttpRequest {
                        method: "GET",
                        url: &format!("http://app.vulnshop.sim/api/users/{id}"),
                        source_ip: None,
                        request_headers: None,
                        request_body: None,
                        record_traffic: true,
                    },
                );
                evaluate_all_missions(&mut self.state);
                json!({
                    "status": res.status,
                    "headers": res.headers,
                    "body": res.body,
                    "flags": res.flags
                })
            }
            _ => json!({ "error": "Unknown VulnShop action." }),
        }
    }

    fn ensure_lesson_progress(&mut self, lesson_id: &str) -> &mut LessonProgress {
        self.state
            .progression
            .lesson_progress
            .entry(lesson_id.to_string())
            .or_insert_with(|| LessonProgress {
                lesson_id: lesson_id.to_string(),
                exercise_passed: false,
                quiz_answers: BTreeMap::new(),
                quiz_passed: false,
                completed: false,
                completed_at: None,
            })
    }

    fn check_lesson_completion(&mut self, lesson_id: &str) {
        let Some(lesson) = curriculum_levels()
            .iter()
            .flat_map(|l| l.lessons.iter())
            .find(|l| l.id == lesson_id)
        else {
            return;
        };
        let completed_now = {
            let lp = self.ensure_lesson_progress(lesson_id);
            if lp.exercise_passed && lp.quiz_passed && !lp.completed {
                lp.completed = true;
                lp.completed_at = Some(iso_now());
                true
            } else {
                false
            }
        };
        if completed_now {
            award_xp(
                &mut self.state,
                lesson.xp_reward,
                ActivityCategory::Lesson,
                &format!("Lesson Completed: {}", lesson.title),
                &format!("Level {}", lesson.level_number),
                Some(lesson.skill_category),
            );
        }
    }

    pub fn submit_lesson_quiz(
        &mut self,
        lesson_id: &str,
        answers: BTreeMap<String, usize>,
    ) -> Option<QuizResult> {
        let lesson = curriculum_levels()
            .iter()
            .flat_map(|l| l.lessons.iter())
            .find(|l| l.id == lesson_id)?;
        let correct_count = lesson
            .quiz
            .iter()
            .filter(|q| answers.get(&q.id) == Some(&q.correct_index))
            .count();
        let total = lesson.quiz.len();
        let passed = correct_count == total;
        let newly_passed = {
            let lp = self.ensure_lesson_progress(lesson_id);
            lp.quiz_answers = answers;
            if passed && !lp.quiz_passed {
                lp.quiz_passed = true;
                true
            } else {
                false
            }
        };
        if newly_passed {
            award_xp(
                &mut self.state,
                25,
                ActivityCategory::Lesson,
                &format!("Quiz Passed: {}", lesson.title),
                &format!("Scored {correct_count}/{total}"),
                Some(lesson.skill_category),
            );
        }
        self.check_lesson_completion(lesson_id);
        evaluate_achievements(&mut self.state);
        let completed = self.state.progression.lesson_progress[lesson_id].completed;
        Some(QuizResult {
            passed,
            correct_count,
            total,
            completed,
        })
    }

    pub fn complete_lesson(&mut self, lesson_id: &str) -> bool {
        let Some(lesson) = curriculum_levels()
            .iter()
            .flat_map(|l| l.lessons.iter())
            .find(|l| l.id == lesson_id)
        else {
            return false;
        };
        let newly_done = {
            let lp = self.ensure_lesson_progress(lesson_id);
            if !lp.completed {
                lp.completed = true;
                lp.exercise_passed = true;
                lp.quiz_passed = true;
                lp.completed_at = Some(iso_now());
                true
            } else {
                false
            }
        };
        if newly_done {
            award_xp(
                &mut self.state,
                lesson.xp_reward,
                ActivityCategory::Lesson,
                &format!("Lesson Completed: {}", lesson.title),
                &format!("Level {}", lesson.level_number),
                Some(lesson.skill_category),
            );
            evaluate_achievements(&mut self.state);
        }
        true
    }

    pub fn begin_mission(&mut self, mission_id: &str) -> Option<MissionProgress> {
        let mp = start_mission(&mut self.state, mission_id)?;
        evaluate_achievements(&mut self.state);
        Some(mp)
    }

    pub fn get_mission_hint(&mut self, mission_id: &str) -> Option<String> {
        reveal_next_hint(&mut self.state, mission_id)
    }

    pub fn submit_mission(&mut self, mission_id: &str, recommendations: &str) -> Option<MissionReport> {
        let report = submit_mission_recommendations(&mut self.state, mission_id, recommendations)?;
        evaluate_achievements(&mut self.state);
        Some(report)
    }

    pub fn update_alert_status(
        &mut self,
        alert_id: &str,
        status: AlertStatus,
        note: Option<&str>,
    ) -> bool {
        let (found, newly_triaged, title) = {
            let Some(alert) = self.state.soc_alerts.iter_mut().find(|a| a.id == alert_id) else {
                return false;
            };
            let triaged = alert.status == AlertStatus::New && status != AlertStatus::New;
            alert.status = status;
            alert.updated_at = iso_now();
            if let Some(n) = note {
                alert.analyst_note = Some(n.to_string());
            }
            (true, triaged, alert.title.clone())
        };
        if !found {
            return false;
        }
        if newly_triaged {
            self.state.inspected_alerts_count += 1;
            award_xp(
                &mut self.state,
                20,
                ActivityCategory::Soc,
                "SOC Alert Triaged",
                &format!("{title} marked {}", status.as_str()),
                Some(SkillCategoryId::IncidentResponse),
            );
        }
        evaluate_all_missions(&mut self.state);
        evaluate_achievements(&mut self.state);
        true
    }

    pub fn toggle_rule(&mut self, rule_id: &str) -> bool {
        let Some(r) = self.state.detection_rules.iter_mut().find(|x| x.id == rule_id) else {
            return false;
        };
        r.enabled = !r.enabled;
        true
    }

    pub fn forensic_collect(
        &mut self,
        case_id: &str,
        evidence_id: &str,
        note: Option<&str>,
    ) -> Result<(), String> {
        collect_evidence_item(&mut self.state, case_id, evidence_id, note)?;
        award_xp(
            &mut self.state,
            20,
            ActivityCategory::Forensics,
            "Evidence Preserved",
            &format!("Collected {evidence_id} into Chain of Custody"),
            Some(SkillCategoryId::Forensics),
        );
        evaluate_all_missions(&mut self.state);
        evaluate_achievements(&mut self.state);
        Ok(())
    }

    pub fn forensic_hash(&mut self, case_id: &str, evidence_id: &str) -> Option<ForensicHashes> {
        hash_evidence_item(&mut self.state, case_id, evidence_id)
    }

    pub fn forensic_toggle_timeline(&mut self, case_id: &str, entry_id: &str) -> bool {
        toggle_timeline_flag(&mut self.state, case_id, entry_id)
    }

    pub fn forensic_save_notes(&mut self, case_id: &str, notes: &str) -> bool {
        let Some(c) = self.state.forensic_cases.get_mut(case_id) else {
            return false;
        };
        c.notes = notes.to_string();
        true
    }

    pub fn forensic_submit_report(
        &mut self,
        case_id: &str,
        payload: ForensicReportInput,
    ) -> Option<ForensicReport> {
        let report = submit_forensic_report(&mut self.state, case_id, payload)?;
        let xp = self
            .state
            .forensic_cases
            .get(case_id)
            .map(|c| c.xp_reward)
            .unwrap_or(150);
        award_xp(
            &mut self.state,
            xp,
            ActivityCategory::Forensics,
            "Forensic Report Submitted",
            &format!("{} ({}/100)", report.case_title, report.score),
            Some(SkillCategoryId::Forensics),
        );
        evaluate_all_missions(&mut self.state);
        evaluate_achievements(&mut self.state);
        Some(report)
    }

    pub fn mentor_ask(&mut self, question: &str, context: Option<&MentorContext>) -> MentorMessage {
        let user_msg = MentorMessage {
            id: make_id("msg-u"),
            role: "user".into(),
            content: question.to_string(),
            timestamp: iso_now(),
            context_tag: None,
            suggestions: None,
        };
        let reply = ask_cyber_mentor(&self.state, question, context);
        self.state.mentor_history.push(user_msg);
        self.state.mentor_history.push(reply.clone());
        if self.state.mentor_history.len() > 60 {
            let excess = self.state.mentor_history.len() - 60;
            self.state.mentor_history.drain(0..excess);
        }
        reply
    }

    pub fn save_workspace(
        &mut self,
        name: String,
        preset: WorkspaceLayoutPreset,
        env_id: EnvironmentId,
        split_ratio: u32,
        show_attack_chain: bool,
    ) -> SavedWorkspaceLayout {
        let saved = SavedWorkspaceLayout {
            id: make_id("ws"),
            name,
            preset,
            env_id,
            split_ratio,
            show_attack_chain,
            created_at: iso_now(),
        };
        self.state.saved_workspaces.insert(0, saved.clone());
        saved
    }

    pub fn delete_workspace(&mut self, id: &str) -> bool {
        let before = self.state.saved_workspaces.len();
        self.state.saved_workspaces.retain(|w| w.id != id);
        self.state.saved_workspaces.len() < before
    }

    pub fn update_settings(&mut self, patch: UserSettingsPatch) -> UserSettings {
        if let Some(theme) = patch.theme {
            self.state.settings.theme = theme;
        }
        if let Some(v) = patch.high_contrast {
            self.state.settings.high_contrast = v;
        }
        if let Some(v) = patch.reduced_motion {
            self.state.settings.reduced_motion = v;
        }
        if let Some(v) = patch.terminal_font {
            self.state.settings.terminal_font = v;
        }
        if let Some(v) = patch.terminal_font_size {
            self.state.settings.terminal_font_size = v.clamp(11, 18);
        }
        if let Some(v) = patch.assistance_mode {
            self.state.settings.assistance_mode = v;
        }
        if let Some(v) = patch.sound_enabled {
            self.state.settings.sound_enabled = v;
        }
        if let Some(v) = patch.show_line_numbers {
            self.state.settings.show_line_numbers = v;
        }
        if let Some(v) = patch.default_layout {
            self.state.settings.default_layout = v;
        }
        if let Some(v) = patch.learner_name {
            self.state.settings.learner_name = v.clone();
            self.state.progression.username = v;
        }
        self.state.settings.clone()
    }

    pub fn reset_environment(&mut self, env_id: EnvironmentId) {
        let mut fresh_envs = seed_environments();
        if let Some(fresh_env) = fresh_envs.remove(&env_id) {
            let subnet = fresh_env.subnet.clone();
            let discovered: Vec<String> = fresh_env
                .hosts
                .iter()
                .filter(|h| h.discovered)
                .map(|h| h.id.clone())
                .collect();
            self.state.environments.insert(env_id, fresh_env);
            let mut kept: Vec<_> = self
                .state
                .vulnerabilities
                .drain(..)
                .filter(|v| v.env_id != env_id)
                .collect();
            kept.extend(
                seed_vulnerabilities()
                    .into_iter()
                    .filter(|v| v.env_id == env_id),
            );
            self.state.vulnerabilities = kept;
            self.state.discovered_hosts_by_env.insert(env_id, discovered);
            if env_id == EnvironmentId::Nexbank {
                self.state.web_app_state.nexbank_user = None;
            }
            if env_id == EnvironmentId::Vulnshop {
                self.state.web_app_state.vulnshop_user = None;
            }
            push_attack_stage(
                &mut self.state,
                env_id,
                AttackStage::Attacker,
                "Environment Reset",
                &format!("reset {}", env_id.as_str()),
                &subnet,
                "Clean baseline restored.",
                "Reset logged.",
                "Maintain repeatable labs.",
                Severity::Info,
                false,
            );
        }
    }

    pub fn reset_all_progress(&mut self) {
        let current_settings = self.state.settings.clone();
        self.state = create_initial_simulation_state();
        self.state.progression.username = current_settings.learner_name.clone();
        self.state.settings = current_settings;
    }
}

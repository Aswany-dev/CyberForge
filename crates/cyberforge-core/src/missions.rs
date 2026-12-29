use regex::Regex;
use std::collections::BTreeMap;

use crate::catalogs::mission_catalog;
use crate::common::iso_now;
use crate::progression::award_xp;
use crate::types::{
    ActivityCategory, EnvironmentId, MissionDefinition, MissionProgress, MissionReport,
    MissionStatus, SimulationState, SkillCategoryId, VulnStatus,
};

pub fn get_mission(id: &str) -> Option<&'static MissionDefinition> {
    mission_catalog().iter().find(|m| m.id == id)
}

fn ensure_progress<'a>(state: &'a mut SimulationState, mission_id: &str) -> &'a mut MissionProgress {
    state
        .progression
        .mission_progress
        .entry(mission_id.to_string())
        .or_insert_with(|| MissionProgress {
            mission_id: mission_id.to_string(),
            status: MissionStatus::InProgress,
            completed_objective_ids: Vec::new(),
            hints_revealed: 0,
            started_at: Some(iso_now()),
            completed_at: None,
            user_recommendations: None,
            report: None,
        })
}

pub fn start_mission(state: &mut SimulationState, mission_id: &str) -> Option<MissionProgress> {
    let def = get_mission(mission_id)?;
    let env_id = def.env_id;
    let prog = ensure_progress(state, mission_id);
    if prog.status == MissionStatus::NotStarted {
        prog.status = MissionStatus::InProgress;
        prog.started_at = Some(iso_now());
    }
    state.active_env_id = env_id;
    evaluate_all_missions(state);
    state.progression.mission_progress.get(mission_id).cloned()
}

pub fn reveal_next_hint(state: &mut SimulationState, mission_id: &str) -> Option<String> {
    let def = get_mission(mission_id)?;
    let prog = ensure_progress(state, mission_id);
    if prog.hints_revealed < def.hints.len() {
        prog.hints_revealed += 1;
    }
    def.hints.get(prog.hints_revealed.saturating_sub(1)).cloned()
}

fn mission_skill(id: &str) -> SkillCategoryId {
    match id {
        "m1-network-assessment" => SkillCategoryId::Recon,
        "m2-vuln-web" => SkillCategoryId::Web,
        "m3-nexbank-assessment" => SkillCategoryId::Database,
        "m4-password-audit" => SkillCategoryId::Authentication,
        "m5-wireless-lab" => SkillCategoryId::Defense,
        "m6-digital-forensics" => SkillCategoryId::Forensics,
        _ => SkillCategoryId::IncidentResponse,
    }
}

pub fn evaluate_all_missions(state: &mut SimulationState) {
    let cmds: Vec<String> = state
        .commands_history_global
        .iter()
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let has_cmd = |pattern: &str| -> bool {
        Regex::new(pattern)
            .map(|re| cmds.iter().any(|c| re.is_match(c)))
            .unwrap_or(false)
    };
    let vuln_discovered = |id: &str| -> bool {
        state
            .vulnerabilities
            .iter()
            .any(|v| v.id == id && v.status != VulnStatus::Open)
    };
    let env_remediated_count = |env_id: EnvironmentId| -> usize {
        state
            .vulnerabilities
            .iter()
            .filter(|v| v.env_id == env_id && v.status == VulnStatus::Remediated)
            .count()
    };
    let has_recs = |id: &str| -> bool {
        state
            .progression
            .mission_progress
            .get(id)
            .and_then(|p| p.user_recommendations.as_deref())
            .map(|s| !s.is_empty())
            .unwrap_or(false)
    };

    let mut evaluators = BTreeMap::new();
    // Mission 1
    evaluators.insert("m1-o1", has_cmd(r"^(ip\s|ifconfig)"));
    evaluators.insert(
        "m1-o2",
        state
            .discovered_hosts_by_env
            .get(&EnvironmentId::Corporate)
            .map(|v| v.len() >= 5)
            .unwrap_or(false),
    );
    evaluators.insert(
        "m1-o3",
        has_cmd(r"nmap.*-sv.*10\.42\.0\.(20|25)") || has_cmd(r"nmap.*10\.42\.0\.(20|25)"),
    );
    evaluators.insert("m1-o4", vuln_discovered("corp-v-ftp") || vuln_discovered("corp-v-db"));
    evaluators.insert("m1-o5", has_cmd(r"^ufw\s+status"));
    evaluators.insert("m1-o6", has_recs("m1-network-assessment"));

    // Mission 2
    evaluators.insert(
        "m2-o1",
        has_cmd(r"curl.*-i.*vulnshop") || has_cmd(r"nikto.*vulnshop"),
    );
    evaluators.insert("m2-o2", has_cmd(r"gobuster.*vulnshop") || vuln_discovered("vs-v-backup"));
    evaluators.insert(
        "m2-o3",
        has_cmd(r"burpsuite")
            || state
                .captured_traffic
                .iter()
                .any(|t| t.env_id == EnvironmentId::Vulnshop),
    );
    evaluators.insert(
        "m2-o4",
        vuln_discovered("vs-v-sqli")
            || vuln_discovered("vs-v-xss")
            || vuln_discovered("vs-v-idor"),
    );
    evaluators.insert("m2-o5", env_remediated_count(EnvironmentId::Vulnshop) >= 1);
    evaluators.insert("m2-o6", has_recs("m2-vuln-web"));

    // Mission 3
    evaluators.insert(
        "m3-o1",
        state
            .discovered_hosts_by_env
            .get(&EnvironmentId::Nexbank)
            .map(|v| v.len() >= 5)
            .unwrap_or(false),
    );
    evaluators.insert("m3-o2", vuln_discovered("nb-v-dev") || has_cmd(r"api/dev/debug"));
    evaluators.insert("m3-o3", vuln_discovered("nb-v-idor") || has_cmd(r"api/v1/accounts/"));
    evaluators.insert("m3-o4", vuln_discovered("nb-v-sqli") || has_cmd(r"sqlmap.*nexbank"));
    evaluators.insert(
        "m3-o5",
        (has_cmd(r"john.*nexbank") || has_cmd(r"hashcat.*nexbank"))
            && env_remediated_count(EnvironmentId::Nexbank) >= 1,
    );
    evaluators.insert("m3-o6", has_recs("m3-nexbank-assessment"));

    // Mission 4
    evaluators.insert("m4-o1", has_cmd(r"cat.*corp_hashes"));
    evaluators.insert("m4-o2", has_cmd(r"^john\b"));
    evaluators.insert("m4-o3", has_cmd(r"^hashcat\b"));
    evaluators.insert(
        "m4-o4",
        state
            .vulnerabilities
            .iter()
            .any(|v| v.remediation_action_id == "harden_passwords" && v.status == VulnStatus::Remediated),
    );
    evaluators.insert("m4-o5", has_recs("m4-password-audit"));

    // Mission 5
    evaluators.insert("m5-o1", has_cmd(r"^(airodump-ng|iwlist)"));
    evaluators.insert(
        "m5-o2",
        state
            .discovered_hosts_by_env
            .get(&EnvironmentId::Homenet)
            .map(|v| v.len() >= 4)
            .unwrap_or(false),
    );
    evaluators.insert("m5-o3", vuln_discovered("hn-v-telnet") || has_cmd(r"nmap.*192\.168\.100\.20"));
    evaluators.insert(
        "m5-o4",
        state.vulnerabilities.iter().any(|v| {
            v.env_id == EnvironmentId::Homenet
                && v.remediation_action_id == "harden_wifi"
                && v.status == VulnStatus::Remediated
        }),
    );
    evaluators.insert("m5-o5", has_recs("m5-wireless-lab"));

    // Mission 6
    evaluators.insert("m6-o1", has_cmd(r"grep.*auth\.log") || has_cmd(r"cat.*auth\.log"));
    evaluators.insert("m6-o2", has_cmd(r"^ps\b"));
    evaluators.insert("m6-o3", has_cmd(r"sha256sum.*cache_export") || has_cmd(r"sha256sum\b"));
    evaluators.insert(
        "m6-o4",
        state
            .forensic_cases
            .get("case-ws-alice")
            .map(|c| c.collected_evidence_ids.len() >= 3)
            .unwrap_or(false),
    );
    evaluators.insert(
        "m6-o5",
        state
            .forensic_cases
            .get("case-ws-alice")
            .and_then(|c| c.report.as_ref())
            .is_some(),
    );
    evaluators.insert("m6-o6", has_recs("m6-digital-forensics"));

    // Mission 7
    evaluators.insert(
        "m7-o1",
        has_cmd(r"wireshark.*packet_sample") || has_cmd(r"cat.*packet_sample"),
    );
    evaluators.insert("m7-o2", state.inspected_alerts_count >= 2);
    evaluators.insert(
        "m7-o3",
        state
            .forensic_cases
            .get("case-meridian-breach")
            .map(|c| c.collected_evidence_ids.len() >= 3)
            .unwrap_or(false),
    );
    evaluators.insert(
        "m7-o4",
        state
            .forensic_cases
            .get("case-meridian-breach")
            .and_then(|c| c.report.as_ref())
            .is_some(),
    );
    evaluators.insert("m7-o5", env_remediated_count(EnvironmentId::Corporate) >= 2);
    evaluators.insert("m7-o6", has_recs("m7-advanced-incident"));

    for def in mission_catalog() {
        if !state.progression.mission_progress.contains_key(&def.id) {
            continue;
        }
        let mut newly_completed_objs = Vec::new();
        {
            let prog = state.progression.mission_progress.get_mut(&def.id).unwrap();
            for obj in &def.objectives {
                if !prog.completed_objective_ids.contains(&obj.id)
                    && *evaluators.get(obj.id.as_str()).unwrap_or(&false)
                {
                    prog.completed_objective_ids.push(obj.id.clone());
                    newly_completed_objs.push((obj.xp, obj.title.clone()));
                }
            }
        }
        let skill = mission_skill(&def.id);
        for (xp, title) in newly_completed_objs {
            award_xp(
                state,
                xp,
                ActivityCategory::Mission,
                &format!("Objective Complete: {title}"),
                &format!("Mission {}: {}", def.number, def.title),
                Some(skill),
            );
        }

        let should_complete = {
            let prog = &state.progression.mission_progress[&def.id];
            prog.completed_objective_ids.len() == def.objectives.len()
                && prog.status != MissionStatus::Completed
        };
        if should_complete {
            let prog_clone = state.progression.mission_progress[&def.id].clone();
            let report = build_mission_report(state, def, &prog_clone);
            let score = report.score;
            if let Some(prog) = state.progression.mission_progress.get_mut(&def.id) {
                prog.status = MissionStatus::Completed;
                prog.completed_at = Some(iso_now());
                prog.report = Some(report);
            }
            award_xp(
                state,
                def.xp_reward,
                ActivityCategory::Mission,
                &format!("Mission Completed: {}", def.title),
                &format!("Awarded professional completion report ({score}/100)."),
                Some(skill),
            );
        }
    }
}

pub fn submit_mission_recommendations(
    state: &mut SimulationState,
    mission_id: &str,
    recommendations: &str,
) -> Option<MissionReport> {
    let def = get_mission(mission_id)?;
    {
        let prog = ensure_progress(state, mission_id);
        prog.user_recommendations = Some(recommendations.trim().to_string());
    }
    evaluate_all_missions(state);
    let prog_clone = state.progression.mission_progress.get(mission_id)?.clone();
    let report = build_mission_report(state, def, &prog_clone);
    let should_award = {
        let prog = state.progression.mission_progress.get_mut(mission_id).unwrap();
        prog.report = Some(report.clone());
        if prog.completed_objective_ids.len() == def.objectives.len()
            && prog.status != MissionStatus::Completed
        {
            prog.status = MissionStatus::Completed;
            prog.completed_at = Some(iso_now());
            true
        } else {
            false
        }
    };
    if should_award {
        award_xp(
            state,
            def.xp_reward,
            ActivityCategory::Mission,
            &format!("Mission Completed: {}", def.title),
            &format!("Final assessment score: {}/100", report.score),
            Some(mission_skill(&def.id)),
        );
    }
    Some(report)
}

fn build_mission_report(
    state: &SimulationState,
    def: &MissionDefinition,
    prog: &MissionProgress,
) -> MissionReport {
    let text = prog
        .user_recommendations
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let matched = def
        .key_recommendation_terms
        .iter()
        .filter(|t| text.contains(&t.to_ascii_lowercase()))
        .count();
    let obj_ratio = prog.completed_objective_ids.len() as f64 / (def.objectives.len().max(1) as f64);
    let term_score = ((matched as f64 / def.key_recommendation_terms.len().max(1) as f64) * 25.0)
        .round()
        .min(25.0) as i32;
    let hint_penalty = (prog.hints_revealed as i32 * 2).min(10);
    let score = (obj_ratio * 75.0).round() as i32 + term_score - hint_penalty;
    let score = score.clamp(0, 100) as u32;

    let env_vulns: Vec<String> = state
        .vulnerabilities
        .iter()
        .filter(|v| v.env_id == def.env_id && v.status != VulnStatus::Open)
        .map(|v| {
            format!(
                "[{}] {} ({}, CVSS {})",
                format!("{:?}", v.status).to_ascii_uppercase(),
                v.title,
                v.cwe,
                v.cvss
            )
        })
        .collect();

    MissionReport {
        mission_id: def.id.clone(),
        mission_title: def.title.clone(),
        completed_at: iso_now(),
        score,
        objectives_completed: prog.completed_objective_ids.len(),
        total_objectives: def.objectives.len(),
        hints_used: prog.hints_revealed,
        findings_summary: if env_vulns.is_empty() {
            vec!["Baseline architecture reviewed inside isolated sandbox.".into()]
        } else {
            env_vulns
        },
        user_recommendations: prog.user_recommendations.clone().unwrap_or_default(),
        recommended_best_practices: vec![
            "Apply least-privilege access across network ACLs, APIs, and database roles.".into(),
            "Replace legacy cleartext protocols and unsalted hashes with TLS, Argon2id/bcrypt, and MFA.".into(),
            "Verify remediation directly by re-running the original validation test.".into(),
            "Maintain centralized append-only SIEM logs for detection and forensic reconstruction.".into(),
        ],
        xp_earned: def.xp_reward,
    }
}

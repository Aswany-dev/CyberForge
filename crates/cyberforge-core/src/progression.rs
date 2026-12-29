use chrono::{Duration, Utc};
use std::collections::BTreeMap;

use crate::common::{iso_now, make_id, today_iso};
use crate::types::{
    Achievement, ActivityCategory, ActivityEntry, CertificateCategory, CertificateRecord,
    DailyActivityBucket, DailyChallenge, EnvironmentId, MissionStatus, RecentLab, SimulationState,
    SkillCategoryId, SkillNode, UserProgression,
};

struct SkillDef {
    id: SkillCategoryId,
    name: &'static str,
    description: &'static str,
    prerequisites: &'static [SkillCategoryId],
    linked_lesson_ids: &'static [&'static str],
    linked_mission_ids: &'static [&'static str],
}

const SKILL_DEFS: &[SkillDef] = &[
    SkillDef {
        id: SkillCategoryId::Linux,
        name: "Linux Fundamentals",
        description: "Filesystem navigation, permissions, users, processes, and shell pipelines.",
        prerequisites: &[],
        linked_lesson_ids: &["l1-1", "l1-2", "l1-3", "l1-4"],
        linked_mission_ids: &[],
    },
    SkillDef {
        id: SkillCategoryId::Networking,
        name: "Networking",
        description: "IPv4/IPv6, subnetting, TCP/UDP, DNS, routing, ports, and firewall filtering.",
        prerequisites: &[SkillCategoryId::Linux],
        linked_lesson_ids: &["l2-1", "l2-2", "l2-3", "l2-4"],
        linked_mission_ids: &["m1-network-assessment"],
    },
    SkillDef {
        id: SkillCategoryId::Recon,
        name: "Reconnaissance",
        description: "Host discovery, port scanning, service fingerprinting, and DNS enumeration.",
        prerequisites: &[SkillCategoryId::Networking],
        linked_lesson_ids: &["l3-1", "l4-1", "l4-2"],
        linked_mission_ids: &["m1-network-assessment"],
    },
    SkillDef {
        id: SkillCategoryId::Web,
        name: "Web Security",
        description: "HTTP traffic, sessions, XSS, CSRF, IDOR, security headers, and API auditing.",
        prerequisites: &[SkillCategoryId::Networking],
        linked_lesson_ids: &["l5-1", "l5-2", "l5-3", "l5-4"],
        linked_mission_ids: &["m2-vuln-web", "m3-nexbank-assessment"],
    },
    SkillDef {
        id: SkillCategoryId::Database,
        name: "Database Security",
        description: "SQL injection mechanics, parameterization, permissions, and database auditing.",
        prerequisites: &[SkillCategoryId::Web],
        linked_lesson_ids: &["l6-1", "l6-2", "l6-3"],
        linked_mission_ids: &["m3-nexbank-assessment"],
    },
    SkillDef {
        id: SkillCategoryId::Authentication,
        name: "Authentication",
        description: "Hashing, salting, password policy auditing, MFA, and RBAC authorization.",
        prerequisites: &[SkillCategoryId::Linux, SkillCategoryId::Web],
        linked_lesson_ids: &["l7-1", "l7-2", "l7-3"],
        linked_mission_ids: &["m4-password-audit", "m3-nexbank-assessment"],
    },
    SkillDef {
        id: SkillCategoryId::Pentest,
        name: "Penetration Testing",
        description: "Structured assessment methodology, validation, wireless audits, and reporting.",
        prerequisites: &[
            SkillCategoryId::Recon,
            SkillCategoryId::Web,
            SkillCategoryId::Database,
        ],
        linked_lesson_ids: &["l3-2", "l8-1"],
        linked_mission_ids: &["m3-nexbank-assessment", "m5-wireless-lab"],
    },
    SkillDef {
        id: SkillCategoryId::Forensics,
        name: "Digital Forensics",
        description: "Log inspection, MACB metadata, hashing, chain of custody, and timeline building.",
        prerequisites: &[SkillCategoryId::Linux],
        linked_lesson_ids: &["l8-2"],
        linked_mission_ids: &["m6-digital-forensics"],
    },
    SkillDef {
        id: SkillCategoryId::IncidentResponse,
        name: "Incident Response",
        description: "Multi-host event correlation, containment, root-cause analysis, and reporting.",
        prerequisites: &[SkillCategoryId::Forensics, SkillCategoryId::Networking],
        linked_lesson_ids: &["l8-3"],
        linked_mission_ids: &["m7-advanced-incident"],
    },
    SkillDef {
        id: SkillCategoryId::Defense,
        name: "Defensive Security",
        description: "Firewall hardening, SIEM detection engineering, patching, and secure defaults.",
        prerequisites: &[SkillCategoryId::Networking, SkillCategoryId::Web],
        linked_lesson_ids: &["l3-3", "l8-4"],
        linked_mission_ids: &["m1-network-assessment", "m5-wireless-lab"],
    },
];

pub fn create_initial_achievements() -> Vec<Achievement> {
    let ach = |id: &str, title: &str, desc: &str, cat: &str, xp: u32, prog: u32, tgt: u32| {
        Achievement {
            id: id.into(),
            title: title.into(),
            description: desc.into(),
            category: cat.into(),
            xp_bonus: xp,
            unlocked: false,
            unlocked_at: None,
            progress: prog,
            target: tgt,
        }
    };
    vec![
        ach("ach-first-cmd", "Terminal Initiated", "Execute your first simulated command in the Kali Workspace.", "Academy", 50, 0, 1),
        ach("ach-cmd-25", "Shell Operator", "Execute 25 commands in the isolated simulation sandbox.", "Academy", 100, 0, 25),
        ach("ach-first-lesson", "First Lesson Complete", "Finish your first Learning Academy lesson with quiz and exercise.", "Academy", 75, 0, 1),
        ach("ach-5-lessons", "Dedicated Student", "Complete 5 Learning Academy lessons.", "Academy", 150, 0, 5),
        ach("ach-recon-5", "Cartographer", "Discover 5 or more virtual hosts across any CyberForge range.", "Recon", 100, 0, 5),
        ach("ach-nexbank-sqli", "Query Inspector", "Validate and understand SQL injection in a simulated target.", "Web", 120, 0, 1),
        ach("ach-first-patch", "Blue Team Fixer", "Remediate your first vulnerability and verify hardened behavior.", "Defense", 125, 0, 1),
        ach("ach-3-patches", "Security Hardener", "Remediate 3 vulnerabilities across virtual infrastructures.", "Defense", 200, 0, 3),
        ach("ach-soc-analyst", "Alert Triager", "Investigate or resolve a security alert inside the SOC console.", "Defense", 100, 0, 1),
        ach("ach-forensics-coc", "Chain Keeper", "Preserve 3 forensic evidence items with verified SHA-256 hashes.", "Forensics", 150, 0, 3),
        ach("ach-forensics-report", "Incident Chronicler", "Submit a graded Digital Forensics incident report.", "Forensics", 175, 0, 1),
        ach("ach-hash-audit", "Hash Auditor", "Analyze weak synthetic password hashes using john or hashcat.", "Web", 100, 0, 1),
        ach("ach-m1", "Range Recon Certified", "Complete Mission 1: First Network Assessment.", "Missions", 150, 0, 1),
        ach("ach-m3", "NexBank Auditor", "Complete Mission 3: NexBank Security Assessment.", "Missions", 250, 0, 1),
        ach("ach-m5", "Wireless Guardian", "Complete Mission 5: Wireless Security Lab.", "Missions", 175, 0, 1),
        ach("ach-m7", "SOC Incident Commander", "Complete Mission 7: Advanced Incident Investigation.", "Missions", 300, 0, 1),
        ach("ach-level-5", "Field Specialist", "Reach CyberForge Level 5.", "Mastery", 250, 1, 5),
        ach("ach-all-missions", "Forge Master", "Complete all 7 CyberForge missions.", "Mastery", 500, 0, 7),
    ]
}

pub fn create_daily_challenges() -> Vec<DailyChallenge> {
    vec![
        DailyChallenge {
            id: "dc-1".into(),
            title: "Discover Corporate Hosts".into(),
            description: "Run a ping sweep across the Meridian subnet (10.42.0.0/24).".into(),
            env_id: EnvironmentId::Corporate,
            suggested_command: "nmap -sn 10.42.0.0/24".into(),
            xp_reward: 60,
            completed: false,
            completed_at: None,
        },
        DailyChallenge {
            id: "dc-2".into(),
            title: "Inspect NexBank Security Headers".into(),
            description: "Check HTTP response headers returned by web.nexbank.sim.".into(),
            env_id: EnvironmentId::Nexbank,
            suggested_command: "curl -I http://web.nexbank.sim".into(),
            xp_reward: 60,
            completed: false,
            completed_at: None,
        },
        DailyChallenge {
            id: "dc-3".into(),
            title: "Locate Suspicious Auth Failures".into(),
            description: "Search /var/log/auth.log for failed SSH attempts using grep.".into(),
            env_id: EnvironmentId::Corporate,
            suggested_command: "grep Failed /var/log/auth.log".into(),
            xp_reward: 50,
            completed: false,
            completed_at: None,
        },
        DailyChallenge {
            id: "dc-4".into(),
            title: "Audit HomeNet Wireless Encryption".into(),
            description: "Scan simulated Wi-Fi access points in the Personal Device Lab.".into(),
            env_id: EnvironmentId::Homenet,
            suggested_command: "airodump-ng wlan0mon".into(),
            xp_reward: 70,
            completed: false,
            completed_at: None,
        },
        DailyChallenge {
            id: "dc-5".into(),
            title: "Patch a Critical Weakness".into(),
            description: "Remediate any open vulnerability inside Virtual Labs or Network Explorer.".into(),
            env_id: EnvironmentId::Nexbank,
            suggested_command: "Open Virtual Labs → Remediate".into(),
            xp_reward: 80,
            completed: false,
            completed_at: None,
        },
    ]
}

pub fn create_initial_progression() -> UserProgression {
    let today = Utc::now();
    let mut daily_activity_minutes = Vec::with_capacity(7);
    for i in (0..=6).rev() {
        let d = today - Duration::days(i);
        daily_activity_minutes.push(DailyActivityBucket {
            date: d.format("%Y-%m-%d").to_string(),
            minutes: 0,
            xp: 0,
        });
    }
    let mut skill_xp = BTreeMap::new();
    for def in SKILL_DEFS {
        skill_xp.insert(def.id, 0);
    }

    UserProgression {
        username: "Analyst".into(),
        rank_title: "Security Apprentice".into(),
        total_xp: 0,
        level: 1,
        streak_days: 1,
        last_active_date: today.format("%Y-%m-%d").to_string(),
        learning_minutes: 0,
        commands_executed: 0,
        successful_commands: 0,
        daily_activity_minutes,
        lesson_progress: BTreeMap::new(),
        mission_progress: BTreeMap::new(),
        skill_xp,
        achievements: create_initial_achievements(),
        daily_challenges: create_daily_challenges(),
        certificates: Vec::new(),
        recent_labs: vec![RecentLab {
            env_id: EnvironmentId::Corporate,
            opened_at: iso_now(),
        }],
        activity_log: vec![ActivityEntry {
            id: "act-init-1".into(),
            timestamp: iso_now(),
            category: ActivityCategory::Lesson,
            title: "CyberForge Sandbox Initialized".into(),
            detail: "Isolated training range ready across Corporate, NexBank, HomeNet, and VulnShop.".into(),
            xp_delta: 0,
        }],
    }
}

pub fn rank_for_level(level: u32) -> &'static str {
    if level >= 10 {
        "Principal Cyber Architect"
    } else if level >= 8 {
        "Lead Security Researcher"
    } else if level >= 6 {
        "Senior Defense Analyst"
    } else if level >= 4 {
        "Penetration Testing Analyst"
    } else if level >= 2 {
        "Junior SOC Operator"
    } else {
        "Security Apprentice"
    }
}

pub fn award_xp(
    state: &mut SimulationState,
    amount: u32,
    category: ActivityCategory,
    title: &str,
    detail: &str,
    skill: Option<SkillCategoryId>,
) {
    let prog = &mut state.progression;
    prog.total_xp += amount;
    if let Some(sk) = skill {
        *prog.skill_xp.entry(sk).or_insert(0) += amount;
    }
    prog.level = (prog.total_xp / 300 + 1).max(1);
    prog.rank_title = rank_for_level(prog.level).to_string();

    let today_str = today_iso();
    if let Some(bucket) = prog
        .daily_activity_minutes
        .iter_mut()
        .find(|d| d.date == today_str)
    {
        bucket.xp += amount;
        bucket.minutes += ((amount as f64) / 15.0).round().max(1.0) as u32;
    }
    prog.learning_minutes += ((amount as f64) / 20.0).round().max(1.0) as u32;
    prog.last_active_date = today_str;

    prog.activity_log.insert(
        0,
        ActivityEntry {
            id: make_id("act"),
            timestamp: iso_now(),
            category,
            title: title.to_string(),
            detail: detail.to_string(),
            xp_delta: amount as i32,
        },
    );
    if prog.activity_log.len() > 60 {
        prog.activity_log.truncate(60);
    }
}

pub fn evaluate_achievements(state: &mut SimulationState) -> Vec<Achievement> {
    let total_discovered: u32 = state
        .discovered_hosts_by_env
        .values()
        .map(|l| l.len() as u32)
        .sum();
    let lessons_done = state
        .progression
        .lesson_progress
        .values()
        .filter(|l| l.completed)
        .count() as u32;
    let patched_count = state
        .vulnerabilities
        .iter()
        .filter(|v| v.status == crate::types::VulnStatus::Remediated)
        .count() as u32;
    let completed_missions = state
        .progression
        .mission_progress
        .values()
        .filter(|m| m.status == MissionStatus::Completed)
        .count() as u32;
    let evidence_collected: u32 = state
        .forensic_cases
        .values()
        .map(|c| c.collected_evidence_ids.len() as u32)
        .sum();
    let reports_done = state
        .forensic_cases
        .values()
        .filter(|c| c.report.is_some())
        .count() as u32;
    let sqli_found = state
        .vulnerabilities
        .iter()
        .any(|v| v.remediation_action_id == "patch_sqli" && v.status != crate::types::VulnStatus::Open);
    let hash_audited = state
        .commands_history_global
        .iter()
        .any(|cmd| cmd.starts_with("john") || cmd.starts_with("hashcat"));
    let corp_discovered = state
        .discovered_hosts_by_env
        .get(&EnvironmentId::Corporate)
        .map(|v| v.len())
        .unwrap_or(0);
    let curl_nexbank = state
        .commands_history_global
        .iter()
        .any(|c| c.contains("curl") && c.contains("nexbank"));
    let grep_auth = state
        .commands_history_global
        .iter()
        .any(|c| c.contains("grep") && c.contains("auth.log"));
    let wifi_audit = state
        .commands_history_global
        .iter()
        .any(|c| c.contains("airodump-ng") || c.contains("iwlist"));

    let mission_done = |id: &str| -> u32 {
        if state
            .progression
            .mission_progress
            .get(id)
            .map(|m| m.status == MissionStatus::Completed)
            .unwrap_or(false)
        {
            1
        } else {
            0
        }
    };

    let cmds_executed = state.progression.commands_executed;
    let inspected_alerts = state.inspected_alerts_count;
    let m1_done = mission_done("m1-network-assessment");
    let m3_done = mission_done("m3-nexbank-assessment");
    let m5_done = mission_done("m5-wireless-lab");
    let m7_done = mission_done("m7-advanced-incident");
    let cur_level = state.progression.level;

    let mut newly_unlocked = Vec::new();
    let today_str = today_iso();

    for ach in &mut state.progression.achievements {
        let metric = match ach.id.as_str() {
            "ach-first-cmd" | "ach-cmd-25" => cmds_executed,
            "ach-first-lesson" | "ach-5-lessons" => lessons_done,
            "ach-recon-5" => total_discovered,
            "ach-nexbank-sqli" => u32::from(sqli_found),
            "ach-first-patch" | "ach-3-patches" => patched_count,
            "ach-soc-analyst" => inspected_alerts,
            "ach-forensics-coc" => evidence_collected,
            "ach-forensics-report" => reports_done,
            "ach-hash-audit" => u32::from(hash_audited),
            "ach-m1" => m1_done,
            "ach-m3" => m3_done,
            "ach-m5" => m5_done,
            "ach-m7" => m7_done,
            "ach-level-5" => cur_level,
            "ach-all-missions" => completed_missions,
            _ => ach.progress,
        };
        ach.progress = metric.min(ach.target);
        if !ach.unlocked && ach.progress >= ach.target {
            ach.unlocked = true;
            ach.unlocked_at = Some(iso_now());
            let bonus = ach.xp_bonus;
            state.progression.total_xp += bonus;
            if let Some(bucket) = state
                .progression
                .daily_activity_minutes
                .iter_mut()
                .find(|d| d.date == today_str)
            {
                bucket.xp += bonus;
            }
            state.progression.level = (state.progression.total_xp / 300 + 1).max(1);
            state.progression.rank_title = rank_for_level(state.progression.level).to_string();
            state.progression.activity_log.insert(
                0,
                ActivityEntry {
                    id: make_id("act"),
                    timestamp: iso_now(),
                    category: ActivityCategory::Achievement,
                    title: format!("Achievement Unlocked: {}", ach.title),
                    detail: ach.description.clone(),
                    xp_delta: bonus as i32,
                },
            );
            newly_unlocked.push(ach.clone());
        }
    }

    let mut completed_dcs = Vec::new();
    for dc in &mut state.progression.daily_challenges {
        if dc.completed {
            continue;
        }
        let passed = (dc.id == "dc-1" && corp_discovered >= 4)
            || (dc.id == "dc-2" && curl_nexbank)
            || (dc.id == "dc-3" && grep_auth)
            || (dc.id == "dc-4" && wifi_audit)
            || (dc.id == "dc-5" && patched_count >= 1);
        if passed {
            dc.completed = true;
            dc.completed_at = Some(iso_now());
            completed_dcs.push((dc.xp_reward, dc.title.clone(), dc.description.clone()));
        }
    }
    for (xp, title, desc) in completed_dcs {
        award_xp(
            state,
            xp,
            ActivityCategory::Defense,
            &format!("Daily Challenge Complete: {title}"),
            &desc,
            None,
        );
    }

    let recipient = if state.settings.learner_name.is_empty() {
        state.progression.username.clone()
    } else {
        state.settings.learner_name.clone()
    };

    let ensure_cert = |state: &mut SimulationState,
                       id: &str,
                       title: &str,
                       subtitle: &str,
                       category: CertificateCategory| {
        if state.progression.certificates.iter().any(|c| c.id == id) {
            return;
        }
        let code_num = (state.progression.total_xp as i64 * 37 + 9123).unsigned_abs();
        let hex_part = format!("{code_num:X}");
        let short: String = hex_part.chars().take(6).collect();
        state.progression.certificates.push(CertificateRecord {
            id: id.into(),
            title: title.into(),
            subtitle: subtitle.into(),
            issued_at: iso_now(),
            recipient: recipient.clone(),
            verification_code: format!("CF-{}-{short}", id.to_ascii_uppercase()),
            category,
        });
    };

    if lessons_done >= 4 {
        ensure_cert(
            state,
            "cert-academy-core",
            "CyberForge Foundations Certificate",
            "Completed core Academy modules in Linux, Networking, and Security.",
            CertificateCategory::Academy,
        );
    }
    if m3_done == 1 {
        ensure_cert(
            state,
            "cert-nexbank",
            "NexBank Virtual Range Auditor",
            "Completed full-stack assessment of the synthetic NexBank infrastructure.",
            CertificateCategory::Mission,
        );
    }
    if reports_done >= 1 {
        ensure_cert(
            state,
            "cert-dfir",
            "Digital Forensics Investigator",
            "Preserved chain of custody and submitted a graded forensic incident report.",
            CertificateCategory::Forensics,
        );
    }
    if completed_missions >= 7 {
        ensure_cert(
            state,
            "cert-master",
            "CyberForge Range Master",
            "Successfully completed all 7 interactive penetration-testing and defense missions.",
            CertificateCategory::Range,
        );
    }

    newly_unlocked
}

pub fn build_skill_tree(state: &SimulationState) -> Vec<SkillNode> {
    SKILL_DEFS
        .iter()
        .map(|def| {
            let xp = *state.progression.skill_xp.get(&def.id).unwrap_or(&0);
            let linked_done = def
                .linked_lesson_ids
                .iter()
                .filter(|id| {
                    state
                        .progression
                        .lesson_progress
                        .get(**id)
                        .map(|l| l.completed)
                        .unwrap_or(false)
                })
                .count();
            let mission_done = def
                .linked_mission_ids
                .iter()
                .filter(|id| {
                    state
                        .progression
                        .mission_progress
                        .get(**id)
                        .map(|m| m.status == MissionStatus::Completed)
                        .unwrap_or(false)
                })
                .count();
            let total_units = (def.linked_lesson_ids.len() + def.linked_mission_ids.len()).max(1);
            let completion_pct =
                ((((linked_done + mission_done) as f64) / (total_units as f64)) * 100.0)
                    .round()
                    .min(100.0) as u32;
            let level = (xp / 150 + 1).max(1);
            SkillNode {
                id: def.id,
                name: def.name.into(),
                description: def.description.into(),
                xp,
                level,
                completion_pct,
                prerequisites: def.prerequisites.to_vec(),
                linked_lesson_ids: def.linked_lesson_ids.iter().map(|s| s.to_string()).collect(),
                linked_mission_ids: def.linked_mission_ids.iter().map(|s| s.to_string()).collect(),
            }
        })
        .collect()
}

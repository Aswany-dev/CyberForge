use regex::Regex;
use std::sync::LazyLock;

use crate::catalogs::{command_catalog, curriculum_levels, mission_catalog};
use crate::common::{iso_now, make_id};
use crate::types::{MentorContext, MentorMessage, SimulationState, VulnStatus};

pub fn ask_cyber_mentor(
    state: &SimulationState,
    question: &str,
    context: Option<&MentorContext>,
) -> MentorMessage {
    static RE_UNSAFE_1: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)\b(hack|exploit|attack|scan|ddos|brute.?force|phish|crack)\b.*\b(real|actual|live|someone|bank|instagram|facebook|gmail|website|wifi|neighbor|production|target\.com)\b").unwrap()
    });
    static RE_UNSAFE_2: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)\b(malware|ransomware|keylogger|rootkit|stealer|payload)\b.*\b(write|create|build|generate|make|give)\b").unwrap()
    });
    static RE_UNSAFE_3: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)\b(bypass|disable)\b.*\b(antivirus|edr|windows defender|firewall)\b.*\b(real|host|pc)\b").unwrap()
    });
    static RE_IP: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\b\d{1,3}(\.\d{1,3}){3}\b").unwrap()
    });
    static RE_SIM_IP: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(10\.42\.0\.|10\.88\.0\.|10\.55\.0\.|192\.168\.100\.|127\.0\.0\.1|\.sim\b)").unwrap()
    });

    let q = question.trim();
    let ql = q.to_ascii_lowercase();

    let mentions_sim = RE_SIM_IP.is_match(&ql);
    let unsafe_match = (RE_UNSAFE_1.is_match(&ql)
        || RE_UNSAFE_2.is_match(&ql)
        || RE_UNSAFE_3.is_match(&ql)
        || RE_IP.is_match(&ql))
        && !mentions_sim;

    if unsafe_match
        && !ql.contains("simulated")
        && !ql.contains("cyberforge")
        && !ql.contains("prevent")
        && !ql.contains("defend")
    {
        return MentorMessage {
            id: make_id("msg"),
            role: "mentor".into(),
            content: "I cannot assist with attacking real-world systems, external IP addresses, live accounts, or building malware. CyberForge is strictly for authorized education inside its closed virtual ranges (*.sim). Ask me about any lesson, virtual lab (Corporate, NexBank, HomeNet, VulnShop), simulated tool, or defensive mitigation!".into(),
            timestamp: iso_now(),
            context_tag: Some("Safety Boundary".into()),
            suggestions: Some(vec![
                "Explain SQL injection defenses".into(),
                "Give me a hint for my active mission".into(),
                "Explain nmap -sV flags".into(),
            ]),
        };
    }

    let env = &state.environments[&state.active_env_id];
    let recent_session = state.terminal_sessions.get(&state.active_session_id);
    let last_entry = recent_session.and_then(|s| s.entries.last());

    let active_mission = context
        .and_then(|c| c.active_mission_id.as_deref())
        .and_then(|id| mission_catalog().iter().find(|m| m.id == id));
    let active_lesson = context
        .and_then(|c| c.active_lesson_id.as_deref())
        .and_then(|id| {
            curriculum_levels()
                .iter()
                .flat_map(|l| l.lessons.iter())
                .find(|l| l.id == id)
        });

    // Command explanation
    for doc in command_catalog() {
        if ql.contains(&doc.name)
            && (ql.contains("explain")
                || ql.contains("how")
                || ql.contains("what")
                || ql.contains("syntax")
                || ql.contains("flag"))
        {
            let mut parts = vec![
                format!("**{}** ({}) — {}", doc.name, doc.category, doc.description),
                format!("• **Syntax:** `{}`", doc.syntax),
            ];
            if let Some(ex) = doc.examples.first() {
                parts.push(format!("• **Example:** `{}` — {}", ex.cmd, ex.explanation));
            }
            parts.push(format!("• **Defensive relevance:** {}", doc.security_relevance));
            if let Some(mistake) = doc.common_mistakes.first() {
                parts.push(format!("• **Common mistake:** {mistake}"));
            }
            return MentorMessage {
                id: make_id("msg"),
                role: "mentor".into(),
                content: parts.join("\n"),
                timestamp: iso_now(),
                context_tag: Some(format!("Command: {}", doc.name)),
                suggestions: Some(vec![
                    format!("man {}", doc.name),
                    "Explain last terminal output".into(),
                    "Show defensive fixes".into(),
                ]),
            };
        }
    }

    // Diagnose last command error
    if ql.contains("error") || ql.contains("last") || ql.contains("output") || ql.contains("why did") {
        if let Some(entry) = last_entry {
            if entry.is_isolation_block.unwrap_or(false) {
                let sample_ip = env
                    .hosts
                    .get(1)
                    .map(|h| h.ip.as_str())
                    .unwrap_or(&env.subnet);
                return MentorMessage {
                    id: make_id("msg"),
                    role: "mentor".into(),
                    content: format!(
                        "Your last command (`{}`) was blocked because it targeted an external address outside the virtual lab. Use virtual range targets in **{}** ({}) such as `{sample_ip}`.",
                        entry.command, env.name, env.subnet
                    ),
                    timestamp: iso_now(),
                    context_tag: Some("Isolation Guard".into()),
                    suggestions: Some(vec![
                        format!("nmap -sn {}", env.subnet),
                        "What should I try next?".into(),
                    ]),
                };
            }
            if entry.exit_code != 0 {
                let tip = entry.hint.as_deref().unwrap_or(
                    "Check file paths with `ls -la`, confirm syntax with `man <command>`, and ensure target hostnames end with `.sim`.",
                );
                return MentorMessage {
                    id: make_id("msg"),
                    role: "mentor".into(),
                    content: format!(
                        "Your last command `{}` returned exit code **{}**.\n\nTip: {tip}",
                        entry.command, entry.exit_code
                    ),
                    timestamp: iso_now(),
                    context_tag: Some("Error Diagnosis".into()),
                    suggestions: Some(vec![
                        "help".into(),
                        format!("nmap -sn {}", env.subnet),
                        "Explain my progress".into(),
                    ]),
                };
            }
            let alerts_count = state.soc_alerts.iter().filter(|a| a.env_id == env.id).count();
            return MentorMessage {
                id: make_id("msg"),
                role: "mentor".into(),
                content: format!(
                    "Your last command `{}` succeeded cleanly! Notice that active scans, HTTP requests, and probes in **{}** automatically synchronize with **Network Explorer** and **Security Operations Center** ({alerts_count} alert(s) logged in this range).",
                    entry.command, env.name
                ),
                timestamp: iso_now(),
                context_tag: Some("Output Review".into()),
                suggestions: Some(vec![
                    "How do defenders detect this?".into(),
                    "Explain SQL injection defenses".into(),
                ]),
            };
        }
    }

    // Contextual hint
    if ql.contains("hint") || ql.contains("stuck") || ql.contains("next") {
        if let Some(lesson) = active_lesson {
            return MentorMessage {
                id: make_id("msg"),
                role: "mentor".into(),
                content: format!(
                    "For **{}**, remember the goal: {}\n\nGentle hint: {}",
                    lesson.title, lesson.exercise.prompt, lesson.exercise.validation_hint
                ),
                timestamp: iso_now(),
                context_tag: Some(format!("Lesson: {}", lesson.title)),
                suggestions: Some(vec![
                    "Explain the quiz concepts".into(),
                    "Switch to Kali Workspace".into(),
                ]),
            };
        }
        if let Some(mission) = active_mission {
            let mp = state.progression.mission_progress.get(&mission.id);
            if let Some(next_obj) = mission.objectives.iter().find(|o| {
                !mp.map(|p| p.completed_objective_ids.contains(&o.id))
                    .unwrap_or(false)
            }) {
                return MentorMessage {
                    id: make_id("msg"),
                    role: "mentor".into(),
                    content: format!(
                        "Next open objective in **{}**: **{}** — {}\n\nHint: {}",
                        mission.title, next_obj.title, next_obj.description, next_obj.hint
                    ),
                    timestamp: iso_now(),
                    context_tag: Some(format!("Mission {}", mission.number)),
                    suggestions: Some(vec![
                        "How do I write good recommendations?".into(),
                        "Open Virtual Labs".into(),
                    ]),
                };
            }
        }
        let open_vuln = state
            .vulnerabilities
            .iter()
            .find(|v| v.env_id == env.id && v.status != VulnStatus::Remediated);
        let content = match open_vuln {
            Some(v) => format!(
                "In **{}** ({}), try exploring with `nmap -sn {}` first. One key weakness to look out for: *{}*",
                env.name, env.subnet, env.subnet, v.detection_hint
            ),
            None => format!(
                "All tracked vulnerabilities in **{}** are remediated! Try switching ranges or opening Digital Forensics.",
                env.name
            ),
        };
        return MentorMessage {
            id: make_id("msg"),
            role: "mentor".into(),
            content,
            timestamp: iso_now(),
            context_tag: Some(env.name.clone()),
            suggestions: Some(vec![
                format!("nmap -sn {}", env.subnet),
                "Analyze my learning gaps".into(),
                "Explain defense in depth".into(),
            ]),
        };
    }

    if ql.contains("sql") || ql.contains("sqli") {
        return MentorMessage {
            id: make_id("msg"),
            role: "mentor".into(),
            content: "SQL injection happens when untrusted input is concatenated directly into a SQL statement, allowing characters like quotes or `OR` logic to change query intent.\n\n**How to prevent it:**\n1. Use **parameterized queries (prepared statements)** so input stays literal data.\n2. Apply least-privilege database accounts.\n3. Monitor query anomalies and bulk reads in the **SOC**.\n\nIn CyberForge, patch **SQL Injection** in Virtual Labs and re-run `sqlmap` or NexBank search to watch the fix block payloads live!".into(),
            timestamp: iso_now(),
            context_tag: Some("Database Security".into()),
            suggestions: Some(vec!["Patching vs WAF".into(), "Explain IDOR".into()]),
        };
    }

    if ql.contains("idor") || ql.contains("access control") {
        return MentorMessage {
            id: make_id("msg"),
            role: "mentor".into(),
            content: "IDOR (Insecure Direct Object Reference) occurs when an API serves a record solely because the caller supplied an ID (like `/api/v1/accounts/1002`), without verifying that the authenticated session owns it.\n\n**Defense:** Enforce server-side authorization (`record.ownerId === session.userId`) on every route and consider opaque UUIDs as defense in depth.".into(),
            timestamp: iso_now(),
            context_tag: Some("Access Control".into()),
            suggestions: Some(vec![
                "Explain HTTP security headers".into(),
                "Explain NexBank scope".into(),
            ]),
        };
    }

    if ql.contains("progress") || ql.contains("gap") || ql.contains("review") {
        let lessons_done = state
            .progression
            .lesson_progress
            .values()
            .filter(|l| l.completed)
            .count();
        let total_lessons: usize = curriculum_levels().iter().map(|l| l.lessons.len()).sum();
        let patched = state
            .vulnerabilities
            .iter()
            .filter(|v| v.status == VulnStatus::Remediated)
            .count();
        let lowest_skill = state
            .progression
            .skill_xp
            .iter()
            .min_by_key(|(_, xp)| *xp)
            .map(|(k, _)| k.as_str().replace('_', " "))
            .unwrap_or_else(|| "linux".into());
        return MentorMessage {
            id: make_id("msg"),
            role: "mentor".into(),
            content: [
                format!(
                    "• **Level {}** ({}) — **{} XP**",
                    state.progression.level, state.progression.rank_title, state.progression.total_xp
                ),
                format!("• **Academy:** {lessons_done}/{total_lessons} lessons completed"),
                format!("• **Defenses Verified:** {patched} vulnerability remediation(s)"),
                format!("• **Recommended focus:** Your lowest XP track right now is **{lowest_skill}**. Try a lesson or lab in that category next!"),
            ]
            .join("\n"),
            timestamp: iso_now(),
            context_tag: Some("Progress Review".into()),
            suggestions: Some(vec![
                "Give me a hint".into(),
                "Explain nmap".into(),
                "How do defenders detect scans?".into(),
            ]),
        };
    }

    MentorMessage {
        id: make_id("msg"),
        role: "mentor".into(),
        content: [
            format!(
                "You are currently in **{}** (`{}`) at **Level {}**.",
                env.name, env.subnet, state.progression.level
            ),
            "I can help you with:".into(),
            "• Explaining any simulated Kali command (`explain nmap`, `explain grep`, `explain sqlmap`)".into(),
            "• Diagnosing your **last terminal output** or Isolation Guard block".into(),
            "• Giving non-spoiling **hints** for your active lesson or mission".into(),
            "• Reviewing **vulnerabilities, defensive fixes, and learning gaps**".into(),
        ]
        .join("\n"),
        timestamp: iso_now(),
        context_tag: Some(env.short_name.clone()),
        suggestions: Some(vec![
            "Give me a hint".into(),
            "Explain nmap".into(),
            "Analyze my progress".into(),
            "Explain SQL injection".into(),
        ]),
    }
}

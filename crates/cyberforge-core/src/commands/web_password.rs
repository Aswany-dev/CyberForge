use crate::commands::network::isolation_block;
use crate::commands::parser::{get_flag_value, has_flag};
use crate::events::{emit_soc_event, push_attack_stage, SocEventInput};
use crate::http_sim::{simulate_http_request, SimHttpRequest};
use crate::network::{
    extract_host_from_target, find_host_across_envs, is_simulated_target, mark_host_discovered,
};
use crate::types::{
    AttackStage, CommandResult, EnvironmentId, Severity, SimulationState, SocCategory, VfsNodeType,
};
use crate::vfs::normalize_path;
use crate::vuln::discover_vulnerability;

fn ok(output: String) -> CommandResult {
    CommandResult {
        output,
        exit_code: 0,
        clear_screen: None,
        is_isolation_block: None,
        hint: None,
        discovered_hosts: None,
        discovered_vulns: None,
        events_generated: None,
        xp_earned: None,
    }
}

fn err(output: impl Into<String>, code: i32) -> CommandResult {
    CommandResult {
        output: output.into(),
        exit_code: code,
        clear_screen: None,
        is_isolation_block: None,
        hint: None,
        discovered_hosts: None,
        discovered_vulns: None,
        events_generated: None,
        xp_earned: None,
    }
}

pub fn run_web_password_pentest_command(
    state: &mut SimulationState,
    session_id: &str,
    cmd: &str,
    args: &[String],
) -> Option<CommandResult> {
    let env = state.environments.get(&state.active_env_id)?.clone();
    let cwd = state
        .terminal_sessions
        .get(session_id)
        .map(|s| s.cwd.clone())
        .unwrap_or_else(|| "/home/kali".into());

    match cmd {
        "gobuster" => {
            let url = get_flag_value(args, "-u")
                .or_else(|| args.iter().find(|a| a.starts_with("http")).map(String::as_str));
            let Some(url) = url else {
                return Some(err("Usage: gobuster dir -u <http://target.sim> [-w wordlist]", 1));
            };
            let host = extract_host_from_target(url);
            if !is_simulated_target(&host) {
                return Some(isolation_block(url));
            }
            let Some((m_env_id, m_host_id)) = find_host_across_envs(state, &host) else {
                return Some(err(format!("gobuster: target {host} not found in virtual ranges."), 1));
            };
            mark_host_discovered(state, m_env_id, &m_host_id);
            let m_env = state.environments[&m_env_id].clone();
            let m_host = m_env.hosts.iter().find(|h| h.id == m_host_id).unwrap();

            let mut findings = vec![
                "/login                (Status: 200) [Public]".to_string(),
                "/robots.txt           (Status: 200) [Hints disallowed routes]".to_string(),
            ];
            if !m_env.dev_endpoint_disabled {
                if m_env_id == EnvironmentId::Nexbank {
                    findings.push("/api/dev/debug        (Status: 200) [EXPOSED DEBUG ENDPOINT]".into());
                    findings.push("/portal               (Status: 302) [Employee Portal]".into());
                    findings.push("/api/v1/accounts/1001 (Status: 200) [Check Object Auth]".into());
                    discover_vulnerability(state, "nb-v-dev");
                } else {
                    findings.push("/admin-backup         (Status: 200) [EXPOSED BACKUP DIRECTORY]".into());
                    let vid = state
                        .vulnerabilities
                        .iter()
                        .find(|x| x.env_id == m_env_id && x.id.ends_with("-backup"))
                        .map(|x| x.id.clone());
                    if let Some(vid) = vid {
                        discover_vulnerability(state, &vid);
                    }
                }
            } else {
                findings.push("/admin-backup         (Status: 403) [Hardened / Blocked]".into());
                findings.push("/api/dev/debug        (Status: 403) [Disabled]".into());
            }

            let hits = findings.len();
            emit_soc_event(
                state,
                SocEventInput {
                    env_id: m_env_id,
                    source_ip: m_env.attacker_ip.clone(),
                    dest_ip: m_host.ip.clone(),
                    dest_port: Some(80),
                    protocol: "HTTP",
                    host_id: m_host_id,
                    category: SocCategory::Web,
                    event_type: "DIR_ENUMERATION",
                    severity: Severity::Medium,
                    summary: format!("Directory enumeration detected against {}", m_host.fqdn),
                    raw_log: format!("waf: dir_enum src={} target={url} hits={hits}", m_env.attacker_ip),
                    suspicious: true,
                },
            );

            let mut out = vec![
                format!("Gobuster (CyberForge Simulated) — Target: {url}"),
                "===============================================================".into(),
            ];
            out.extend(findings);
            out.push("===============================================================".into());
            out.push("Finished simulated directory scan (SOC alert emitted).".into());
            Some(ok(out.join("\n")))
        }
        "nikto" => {
            let target = get_flag_value(args, "-h")
                .or_else(|| args.iter().find(|a| !a.starts_with('-')).map(String::as_str));
            let Some(target) = target else {
                return Some(err("Usage: nikto -h <http://target.sim>", 1));
            };
            if !is_simulated_target(target) {
                return Some(isolation_block(target));
            }
            let res = simulate_http_request(
                state,
                SimHttpRequest {
                    method: "GET",
                    url: target,
                    source_ip: Some(&env.attacker_ip),
                    request_headers: None,
                    request_body: None,
                    record_traffic: true,
                },
            );
            let target_env = state.environments[&res.env_id].clone();
            let mut findings = Vec::new();
            if !target_env.security_headers.csp {
                findings.push("+ Missing Content-Security-Policy header (defense-in-depth XSS risk).");
            }
            if !target_env.security_headers.hsts {
                findings.push("+ Missing Strict-Transport-Security (HSTS) header.");
            }
            if !target_env.security_headers.x_frame_options {
                findings.push("+ Missing X-Frame-Options header (clickjacking risk).");
            }
            if !target_env.security_headers.x_content_type_options {
                findings.push("+ Missing X-Content-Type-Options: nosniff header.");
            }
            if !target_env.dev_endpoint_disabled {
                findings.push("+ Potentially exposed debug/backup route detected (/admin-backup or /api/dev/debug).");
            }
            if !target_env.sqli_patched {
                findings.push("+ Dynamic query parameter detected — recommend testing parameterization (sqlmap).");
            }
            if findings.is_empty() {
                findings.push("+ No baseline header or exposure misconfigurations detected.");
            }
            let count = findings.len();
            emit_soc_event(
                state,
                SocEventInput {
                    env_id: res.env_id,
                    source_ip: target_env.attacker_ip.clone(),
                    dest_ip: target.to_string(),
                    dest_port: None,
                    protocol: "HTTP",
                    host_id: res.host_id,
                    category: SocCategory::Web,
                    event_type: "VULN_SCAN",
                    severity: Severity::Medium,
                    summary: format!("Automated web vulnerability scan (nikto) on {target}"),
                    raw_log: format!(
                        "nikto_sig src={} target={target} findings={count}",
                        target_env.attacker_ip
                    ),
                    suspicious: true,
                },
            );
            let server = res.headers.get("Server").map(String::as_str).unwrap_or("unknown");
            let mut out = vec![
                "- Nikto v2.5.0 (CyberForge Simulated Scanner)".to_string(),
                format!("+ Target: {target}"),
                format!("+ Server: {server}"),
            ];
            for f in findings {
                out.push(f.to_string());
            }
            out.push(format!("+ Scan complete ({count} observation(s))."));
            Some(ok(out.join("\n")))
        }
        "sqlmap" => {
            let Some(url) = get_flag_value(args, "-u") else {
                return Some(err("Usage: sqlmap -u <http://target.sim/path?q=test> [--dbs]", 1));
            };
            if !is_simulated_target(url) {
                return Some(isolation_block(url));
            }
            let host = extract_host_from_target(url);
            let Some((m_env_id, m_host_id)) = find_host_across_envs(state, &host) else {
                return Some(err(format!("sqlmap: could not resolve simulated target {url}"), 1));
            };
            let enumerate_dbs = has_flag(args, "--dbs");
            let m_env = state.environments[&m_env_id].clone();
            let m_host = m_env.hosts.iter().find(|h| h.id == m_host_id).unwrap();

            if m_env.sqli_patched {
                emit_soc_event(
                    state,
                    SocEventInput {
                        env_id: m_env_id,
                        source_ip: m_env.attacker_ip.clone(),
                        dest_ip: m_host.ip.clone(),
                        dest_port: Some(80),
                        protocol: "HTTP/SQL",
                        host_id: m_host_id,
                        category: SocCategory::Database,
                        event_type: "SQL_INJECTION_ATTEMPT",
                        severity: Severity::Medium,
                        summary: format!("sqlmap probe blocked on hardened target {}", m_host.fqdn),
                        raw_log: format!("sqlmap_blocked target={url} control=prepared_statements"),
                        suspicious: true,
                    },
                );
                return Some(ok(
                    [
                        format!("[CyberForge sqlmap] Testing parameter on {url}"),
                        "[INFO] Parameterized query detected — payload escaped safely.".into(),
                        "[INFO] Result: NOT VULNERABLE (remediation verified).".into(),
                    ]
                    .join("\n"),
                ));
            }

            let vid = if m_env_id == EnvironmentId::Nexbank {
                "nb-v-sqli"
            } else {
                "vs-v-sqli"
            };
            discover_vulnerability(state, vid);
            emit_soc_event(
                state,
                SocEventInput {
                    env_id: m_env_id,
                    source_ip: m_env.attacker_ip.clone(),
                    dest_ip: m_host.ip.clone(),
                    dest_port: Some(80),
                    protocol: "HTTP/SQL",
                    host_id: m_host_id,
                    category: SocCategory::Database,
                    event_type: "SQL_INJECTION_SUCCESS",
                    severity: Severity::Critical,
                    summary: format!("sqlmap validated SQL injection on {}", m_host.fqdn),
                    raw_log: format!("sqli_probe target={url} dbs_flag={enumerate_dbs}"),
                    suspicious: true,
                },
            );
            push_attack_stage(
                state,
                m_env_id,
                AttackStage::Vulnerability,
                "SQL Injection Validated (sqlmap)",
                &format!("sqlmap -u {url}"),
                &m_host.fqdn,
                "Query parameter was concatenated into simulated SQL without prepared-statement binding.",
                "CRITICAL SQL_INJECTION_SUCCESS logged in SOC monitoring.",
                "Use parameterized queries everywhere and restrict database role privileges.",
                Severity::Critical,
                false,
            );
            let mut out = vec![
                format!("[CyberForge sqlmap (Synthetic Sandbox)] Target: {url}"),
                "[INFO] Heuristic test indicates parameter appears injectable (boolean-based / UNION).".into(),
                "[WARNING] Real SQL exploitation is never executed — synthetic confirmation only.".into(),
            ];
            if enumerate_dbs {
                out.push("available simulated databases:".into());
                let dbs = if m_env_id == EnvironmentId::Nexbank {
                    vec![
                        "nexbank_customers_sim",
                        "nexbank_transactions_sim",
                        "nexbank_audit_sim",
                    ]
                } else {
                    vec!["vulnshop_catalog_sim", "vulnshop_users_sim"]
                };
                for db in dbs {
                    out.push(format!("[*] {db}"));
                }
            } else {
                out.push("Tip: add --dbs to enumerate synthetic schema names.".into());
            }
            Some(ok(out.join("\n")))
        }
        "burpsuite" => {
            if let Some(inspect_raw) = get_flag_value(args, "--inspect") {
                let idx = inspect_raw.parse::<usize>().unwrap_or(0).saturating_sub(1);
                let Some(entry) = state.captured_traffic.get(idx) else {
                    return Some(err(
                        format!("burpsuite: no captured request at index {inspect_raw}"),
                        1,
                    ));
                };
                let mut out = vec![format!(
                    "=== Request #{inspect_raw} ({} {}) ===",
                    entry.method, entry.url
                )];
                for (k, v) in &entry.request_headers {
                    out.push(format!("{k}: {v}"));
                }
                if let Some(ref body) = entry.request_body {
                    out.push(format!("\nBody: {body}"));
                }
                out.push(format!("\n=== Response ({}) ===", entry.status));
                for (k, v) in &entry.response_headers {
                    out.push(format!("{k}: {v}"));
                }
                if !entry.flags.is_empty() {
                    out.push(format!("\nFlags: {}", entry.flags.join(", ")));
                }
                out.push(format!("\nPreview:\n{}", entry.response_preview));
                return Some(ok(out.join("\n")));
            }
            let list: Vec<_> = state.captured_traffic.iter().take(12).collect();
            if list.is_empty() {
                return Some(ok(
                    "Burp Proxy (Simulated) history is empty. Run curl or interact with NexBank/VulnShop first.".into(),
                ));
            }
            let mut out = vec![
                "Burp Proxy (Simulated) — Intercepted HTTP History".to_string(),
                "#   METHOD  STATUS  URL                                          FLAGS".to_string(),
            ];
            for (i, e) in list.iter().enumerate() {
                let url_trunc: String = e.url.chars().take(44).collect();
                out.push(format!(
                    "{:<3} {:<7} {:<7} {:<44} {}",
                    i + 1,
                    e.method,
                    e.status,
                    url_trunc,
                    e.flags.join(", ")
                ));
            }
            out.push(String::new());
            out.push("Inspect details: burpsuite --inspect 1".into());
            Some(ok(out.join("\n")))
        }
        "john" | "hashcat" => {
            let file_arg = args
                .iter()
                .find(|a| !a.starts_with('-') && (a.contains("hash") || a.ends_with(".txt")))
                .map(String::as_str)
                .unwrap_or("/home/kali/labs/corp_hashes.txt");
            let p = normalize_path(file_arg, &cwd);
            if !matches!(state.vfs.get(&p), Some(n) if n.node_type == VfsNodeType::File) {
                return Some(err(
                    format!("{cmd}: cannot open hash file '{file_arg}' (try ~/labs/corp_hashes.txt or ~/labs/nexbank_hashes.txt)"),
                    1,
                ));
            }
            let target_env = if file_arg.contains("nexbank") {
                EnvironmentId::Nexbank
            } else {
                EnvironmentId::Corporate
            };
            let mut lines = vec![
                format!(
                    "{} — {p}",
                    if cmd == "john" {
                        "John the Ripper (Simulated Audit)"
                    } else {
                        "Hashcat (Simulated Dictionary Check)"
                    }
                ),
                "Loaded synthetic password hashes for educational strength evaluation.".into(),
                String::new(),
            ];
            let mut cracked = 0usize;
            let mut total = 0usize;
            for h in state.hashes.iter_mut().filter(|h| h.env_id == target_env) {
                total += 1;
                if h.algorithm == "bcrypt-sim" || (h.salted && h.algorithm == "SHA256") {
                    lines.push(format!(
                        "[RESISTANT] {:<15} ({}, salted={}) — Not cracked by mini wordlist.",
                        h.account, h.algorithm, h.salted
                    ));
                } else {
                    h.cracked = true;
                    cracked += 1;
                    lines.push(format!(
                        "[WEAK/MATCH] {:<14} ({}) -> \"{}\"",
                        h.account,
                        h.algorithm,
                        h.plaintext.as_deref().unwrap_or("")
                    ));
                }
            }
            lines.push(String::new());
            lines.push(format!(
                "Summary: {cracked}/{total} synthetic hashes recovered using common dictionary."
            ));
            lines.push(
                "Defense: Migrate immediately to salted Argon2id or bcrypt + enforce MFA and >=12-char passphrases.".into(),
            );
            if cracked > 0 {
                let vid = state
                    .vulnerabilities
                    .iter()
                    .find(|v| v.remediation_action_id == "harden_passwords" && v.env_id == target_env)
                    .map(|v| v.id.clone());
                if let Some(vid) = vid {
                    discover_vulnerability(state, &vid);
                }
            }
            Some(ok(lines.join("\n")))
        }
        "airodump-ng" | "iwlist" => {
            let aps = state
                .environments
                .get(&EnvironmentId::Homenet)
                .map(|e| e.wireless_aps.clone())
                .unwrap_or_default();
            emit_soc_event(
                state,
                SocEventInput {
                    env_id: EnvironmentId::Homenet,
                    source_ip: "192.168.100.5".into(),
                    dest_ip: "192.168.100.2".into(),
                    dest_port: None,
                    protocol: "802.11",
                    host_id: "hn-ap".into(),
                    category: SocCategory::Wireless,
                    event_type: "WIRELESS_AUDIT",
                    severity: Severity::Low,
                    summary: format!("Simulated wireless survey performed ({cmd})"),
                    raw_log: format!("wifi_audit tool={cmd} aps_seen={}", aps.len()),
                    suspicious: true,
                },
            );
            if aps.iter().any(|a| a.encryption == "WEP" || a.wps_enabled) {
                discover_vulnerability(state, "hn-v-wep");
            }
            if aps.iter().any(|a| a.encryption == "OPEN") {
                discover_vulnerability(state, "hn-v-open-wifi");
            }
            let mut lines = vec![
                format!("[{cmd}] CyberForge Simulated Wireless Survey (Zero real radio access)"),
                "BSSID              CH  PWR   ENC        WPS   CLIENTS  ESSID".into(),
            ];
            for ap in &aps {
                lines.push(format!(
                    "{}  {:<3} {:<5} {:<10} {:<5} {:<8} {}",
                    ap.bssid,
                    ap.channel,
                    ap.signal_dbm,
                    ap.encryption,
                    if ap.wps_enabled { "YES!" } else { "no" },
                    ap.clients,
                    ap.ssid
                ));
            }
            lines.push(String::new());
            lines.push("Assessment Notes:".into());
            for ap in &aps {
                lines.push(format!("  • {}: {}", ap.ssid, ap.security_notes));
            }
            Some(ok(lines.join("\n")))
        }
        "msfconsole" => {
            const MODULES: [&str; 5] = [
                "auxiliary/scanner/http/http_header_audit",
                "auxiliary/scanner/ftp/anonymous_check",
                "auxiliary/scanner/postgres/exposed_port_check",
                "auxiliary/scanner/mysql/acl_check",
                "auxiliary/scanner/http/debug_endpoint_check",
            ];

            let mut run_sub = |sub: &str| -> String {
                let s = sub.trim();
                let sl = s.to_ascii_lowercase();
                if s == "exit" || s == "quit" {
                    if let Some(sess) = state.terminal_sessions.get_mut(session_id) {
                        sess.msf.active = false;
                    }
                    return "Exited simulated msfconsole.".into();
                }
                if s.starts_with("search") {
                    let mut out = vec!["Matching Educational Check Modules:".to_string()];
                    for m in MODULES {
                        out.push(format!("  {m}"));
                    }
                    return out.join("\n");
                }
                if let Some(module) = s.strip_prefix("use ") {
                    let m = module.trim().to_string();
                    if let Some(sess) = state.terminal_sessions.get_mut(session_id) {
                        sess.msf.module = Some(m.clone());
                        sess.msf.active = true;
                    }
                    return format!("Selected simulated module: {m}");
                }
                if s == "show options" {
                    let msf = state
                        .terminal_sessions
                        .get(session_id)
                        .map(|sess| sess.msf.clone())
                        .unwrap_or_default();
                    return format!(
                        "Module: {}\n  RHOSTS => {}\n  RPORT  => {}",
                        msf.module.as_deref().unwrap_or("(none)"),
                        if msf.rhosts.is_empty() { "(not set)" } else { &msf.rhosts },
                        if msf.rport.is_empty() { "(auto)" } else { &msf.rport },
                    );
                }
                if sl.starts_with("set rhosts ") {
                    let val = s.split_whitespace().nth(2).unwrap_or("");
                    if !is_simulated_target(val) {
                        return format!("[ISOLATION GUARD] Refused external RHOSTS \"{val}\".");
                    }
                    if let Some(sess) = state.terminal_sessions.get_mut(session_id) {
                        sess.msf.rhosts = val.to_string();
                    }
                    return format!("RHOSTS => {val}");
                }
                if matches!(s, "check" | "run" | "exploit") {
                    let msf = state
                        .terminal_sessions
                        .get(session_id)
                        .map(|sess| sess.msf.clone())
                        .unwrap_or_default();
                    let Some(module) = msf.module else {
                        return "Select a module first with: use auxiliary/scanner/...".into();
                    };
                    let target_host = if !msf.rhosts.is_empty() {
                        msf.rhosts
                    } else {
                        env.hosts
                            .get(1)
                            .map(|h| h.ip.clone())
                            .unwrap_or_else(|| env.attacker_ip.clone())
                    };
                    let host_id = env
                        .hosts
                        .get(1)
                        .or_else(|| env.hosts.first())
                        .map(|h| h.id.clone())
                        .unwrap_or_else(|| "kali".into());
                    emit_soc_event(
                        state,
                        SocEventInput {
                            env_id: env.id,
                            source_ip: env.attacker_ip.clone(),
                            dest_ip: target_host.clone(),
                            dest_port: None,
                            protocol: "SIM-MSF",
                            host_id,
                            category: SocCategory::Network,
                            event_type: "VULN_SCAN",
                            severity: Severity::High,
                            summary: format!("Simulated msfconsole validation check ({module})"),
                            raw_log: format!("msf_sim module={module} rhosts={target_host}"),
                            suspicious: true,
                        },
                    );
                    return format!(
                        "[+] CyberForge Safe Validation Complete\n    Module: {module}\n    Target: {target_host}\n    Note: No exploit payloads exist in CyberForge — validation telemetry logged to SOC."
                    );
                }
                "Simulated msfconsole commands: search, use <module>, show options, set RHOSTS <ip>, check, run, exit".into()
            };

            if let Some(batch) = get_flag_value(args, "-x") {
                let parts: Vec<String> = batch.split(';').map(run_sub).collect();
                let is_block = parts.iter().any(|p| p.contains("[ISOLATION GUARD]"));
                let mut res = ok(parts.join("\n"));
                if is_block {
                    res.is_isolation_block = Some(true);
                }
                return Some(res);
            }
            if !args.is_empty() {
                let out = run_sub(&args.join(" "));
                let is_block = out.contains("[ISOLATION GUARD]");
                let mut res = ok(out);
                if is_block {
                    res.is_isolation_block = Some(true);
                }
                return Some(res);
            }
            if let Some(sess) = state.terminal_sessions.get_mut(session_id) {
                sess.msf.active = true;
            }
            let mut out = vec![
                "       =[ metasploit v6.4-sim (CyberForge Safe Educational Mode) ]".to_string(),
                "+ -- --=[ 5 harmless validation modules — zero real exploits   ]=-- -- +".into(),
                String::new(),
                "Available modules:".into(),
            ];
            for m in MODULES {
                out.push(format!("  • {m}"));
            }
            out.push(String::new());
            out.push("Use: msfconsole -x \"use auxiliary/scanner/http/http_header_audit; set RHOSTS 10.88.0.10; check\"".into());
            out.push("Or run interactive commands directly (type \"exit\" to return).".into());
            Some(ok(out.join("\n")))
        }
        _ => None,
    }
}

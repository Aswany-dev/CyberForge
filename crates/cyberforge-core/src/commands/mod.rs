pub mod assessment;
pub mod linux;
pub mod network;
pub mod parser;
pub mod web_password;

use regex::Regex;
use std::collections::BTreeSet;
use std::sync::LazyLock;

use crate::catalogs::command_catalog;
use crate::commands::assessment::run_assessment_command;
use crate::commands::linux::run_linux_command;
use crate::commands::network::run_network_command;
use crate::commands::parser::parse_command_line;
use crate::commands::web_password::run_web_password_pentest_command;
use crate::types::{CommandResult, SimulationState, SyntaxValidation, VfsNodeType};
use crate::vfs::{normalize_path, write_file};

pub fn dispatch_command(
    state: &mut SimulationState,
    session_id: &str,
    raw_input: &str,
) -> CommandResult {
    static RE_MSF_SUB: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)^(search|use|show|set|check|run|exploit|exit|quit)\b").unwrap()
    });

    let trimmed = raw_input.trim();
    if trimmed.is_empty() {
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

    let msf_active = state
        .terminal_sessions
        .get(session_id)
        .map(|s| s.msf.active)
        .unwrap_or(false);
    if msf_active && RE_MSF_SUB.is_match(trimmed) {
        let args: Vec<String> = trimmed.split_whitespace().map(str::to_string).collect();
        if let Some(res) = run_web_password_pentest_command(state, session_id, "msfconsole", &args) {
            return res;
        }
    }

    let parsed = parse_command_line(trimmed);
    if parsed.stages.is_empty() {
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

    let mut last_output = String::new();
    let mut last_result = CommandResult {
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

    for stage in &parsed.stages {
        let mut cmd = stage.command.as_str();
        let mut args: &[String] = &stage.args;
        let prev_user = state
            .terminal_sessions
            .get(session_id)
            .map(|s| s.user.clone())
            .unwrap_or_else(|| "kali".into());

        if cmd == "sudo" {
            if args.is_empty() {
                return CommandResult {
                    output: "usage: sudo <command>".into(),
                    exit_code: 1,
                    clear_screen: None,
                    is_isolation_block: None,
                    hint: None,
                    discovered_hosts: None,
                    discovered_vulns: None,
                    events_generated: None,
                    xp_earned: None,
                };
            }
            if let Some(sess) = state.terminal_sessions.get_mut(session_id) {
                sess.user = "root".into();
            }
            cmd = args[0].as_str();
            args = &args[1..];
        }

        let res = run_linux_command(state, session_id, cmd, args, &last_output)
            .or_else(|| run_network_command(state, session_id, cmd, args))
            .or_else(|| run_assessment_command(state, session_id, cmd, args))
            .or_else(|| run_web_password_pentest_command(state, session_id, cmd, args));

        if let Some(sess) = state.terminal_sessions.get_mut(session_id) {
            sess.user = prev_user;
        }

        let Some(res) = res else {
            let similar = suggest_similar(cmd);
            let hint_list = if similar.is_empty() {
                "help, ls, nmap, curl".to_string()
            } else {
                similar.join(", ")
            };
            return CommandResult {
                output: format!(
                    "cyberforge: command not found: {cmd}\nType \"help\" to list all supported simulated commands."
                ),
                exit_code: 127,
                clear_screen: None,
                is_isolation_block: None,
                hint: Some(format!("Did you mean one of: {hint_list}?")),
                discovered_hosts: None,
                discovered_vulns: None,
                events_generated: None,
                xp_earned: None,
            };
        };

        last_output = res.output.clone();
        let stop = res.clear_screen.unwrap_or(false) || res.is_isolation_block.unwrap_or(false);
        last_result = res;
        if stop {
            break;
        }
    }

    if let Some(ref redir) = parsed.redirect_out {
        if !last_result.clear_screen.unwrap_or(false)
            && !last_result.is_isolation_block.unwrap_or(false)
        {
            let (cwd, user) = state
                .terminal_sessions
                .get(session_id)
                .map(|s| (s.cwd.clone(), s.user.clone()))
                .unwrap_or_else(|| ("/home/kali".into(), "kali".into()));
            let target_path = normalize_path(&redir.path, &cwd);
            let content = format!("{last_output}\n");
            if let Err(e) = write_file(&mut state.vfs, &target_path, &content, redir.append, &user, None)
            {
                return CommandResult {
                    output: e,
                    exit_code: 1,
                    clear_screen: None,
                    is_isolation_block: None,
                    hint: None,
                    discovered_hosts: None,
                    discovered_vulns: None,
                    events_generated: None,
                    xp_earned: None,
                };
            }
            last_result.output = String::new();
        }
    }

    last_result
}

fn suggest_similar(cmd: &str) -> Vec<String> {
    let lower = cmd.to_ascii_lowercase();
    let prefix: String = lower.chars().take(2).collect();
    command_catalog()
        .iter()
        .map(|c| c.name.as_str())
        .filter(|name| name.starts_with(&prefix) || name.contains(&prefix))
        .take(4)
        .map(str::to_string)
        .collect()
}

pub fn get_autocomplete_suggestions(
    state: &SimulationState,
    session_id: &str,
    input: &str,
) -> Vec<String> {
    let raw = input.trim_start();
    if raw.is_empty() {
        return command_catalog()
            .iter()
            .take(8)
            .map(|c| c.name.clone())
            .collect();
    }
    let parts: Vec<&str> = raw.split_whitespace().collect();
    let trailing_space = input.chars().last().map(|c| c.is_whitespace()).unwrap_or(false);

    if parts.len() == 1 && !trailing_space {
        let prefix = parts[0].to_ascii_lowercase();
        return command_catalog()
            .iter()
            .map(|c| &c.name)
            .filter(|n| n.starts_with(&prefix))
            .take(12)
            .cloned()
            .collect();
    }

    let cmd_name = parts[0].to_ascii_lowercase();
    let current_tok = if trailing_space {
        ""
    } else {
        parts.last().copied().unwrap_or("")
    };

    if current_tok.starts_with('-') {
        if let Some(doc) = command_catalog().iter().find(|c| c.name == cmd_name) {
            return doc
                .flags
                .iter()
                .map(|f| &f.flag)
                .filter(|f| f.starts_with(current_tok))
                .cloned()
                .collect();
        }
    }

    if matches!(
        cmd_name.as_str(),
        "nmap" | "ping" | "traceroute" | "dig" | "nslookup" | "whois" | "ssh"
    ) {
        if let Some(env) = state.environments.get(&state.active_env_id) {
            let tok_lower = current_tok.to_ascii_lowercase();
            let mut seen = BTreeSet::new();
            let mut out = Vec::new();
            if env.subnet.to_ascii_lowercase().starts_with(&tok_lower) && seen.insert(env.subnet.clone()) {
                out.push(env.subnet.clone());
            }
            for h in &env.hosts {
                for cand in [&h.ip, &h.fqdn] {
                    if cand.to_ascii_lowercase().starts_with(&tok_lower) && seen.insert(cand.clone()) {
                        out.push(cand.clone());
                    }
                }
            }
            out.truncate(10);
            return out;
        }
    }

    if matches!(cmd_name.as_str(), "curl" | "gobuster" | "nikto" | "sqlmap") {
        let urls = [
            "http://web.nexbank.sim",
            "http://api.nexbank.sim/api/dev/debug",
            "http://api.nexbank.sim/api/v1/accounts/1001",
            "http://app.vulnshop.sim",
            "http://web01.meridian.sim",
        ];
        return urls
            .iter()
            .filter(|u| u.starts_with(current_tok))
            .take(8)
            .map(|s| s.to_string())
            .collect();
    }

    let cwd = state
        .terminal_sessions
        .get(session_id)
        .map(|s| s.cwd.as_str())
        .unwrap_or("/home/kali");
    let (norm_base, typed_leaf) = if let Some(idx) = current_tok.rfind('/') {
        (
            normalize_path(&current_tok[..=idx], cwd),
            &current_tok[idx + 1..],
        )
    } else {
        (cwd.to_string(), current_tok)
    };
    let prefix = if norm_base == "/" {
        "/".to_string()
    } else {
        format!("{norm_base}/")
    };

    state
        .vfs
        .values()
        .filter_map(|n| {
            let rest = n.path.strip_prefix(&prefix)?;
            if rest.contains('/') {
                return None;
            }
            if !rest.starts_with(typed_leaf) {
                return None;
            }
            Some(if n.node_type == VfsNodeType::Dir {
                format!("{rest}/")
            } else {
                rest.to_string()
            })
        })
        .take(10)
        .collect()
}

pub fn validate_command_syntax(input: &str) -> SyntaxValidation {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return SyntaxValidation {
            valid: true,
            command_recognized: true,
            hint: None,
        };
    }
    let mut parts = trimmed.split_whitespace();
    let first = parts.next().unwrap_or("");
    let cmd = if first == "sudo" {
        parts.next().unwrap_or("")
    } else {
        first
    };
    if cmd.is_empty() {
        return SyntaxValidation {
            valid: true,
            command_recognized: true,
            hint: None,
        };
    }
    let cmd_lower = cmd.to_ascii_lowercase();
    if let Some(doc) = command_catalog().iter().find(|c| c.name == cmd_lower) {
        SyntaxValidation {
            valid: true,
            command_recognized: true,
            hint: Some(format!("{} — {}", doc.syntax, doc.description)),
        }
    } else {
        SyntaxValidation {
            valid: false,
            command_recognized: false,
            hint: Some(format!(
                "Unknown command \"{cmd}\". Type \"help\" for available tools."
            )),
        }
    }
}

use crate::catalogs::get_command_doc;
use crate::commands::parser::{get_flag_value, has_flag};
use crate::common::iso_now;
use crate::events::{emit_soc_event, SocEventInput};
use crate::hash::{md5_hex, sha256_hex};
use crate::types::{
    CommandResult, Severity, SimulationState, SocCategory, VfsNodeType,
};
use crate::vfs::{
    apply_chmod, base_name, find_nodes, format_permissions, list_dir, make_dir, normalize_path,
    write_file,
};

fn ok_out(output: impl Into<String>) -> CommandResult {
    CommandResult {
        output: output.into(),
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

fn err_out(output: impl Into<String>, code: i32) -> CommandResult {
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

pub fn run_linux_command(
    state: &mut SimulationState,
    session_id: &str,
    cmd: &str,
    args: &[String],
    stdin: &str,
) -> Option<CommandResult> {
    let (cwd, user) = {
        let sess = state.terminal_sessions.get(session_id)?;
        (sess.cwd.clone(), sess.user.clone())
    };

    match cmd {
        "pwd" => Some(ok_out(cwd)),
        "whoami" => Some(ok_out(user)),
        "id" => Some(ok_out(if user == "root" {
            "uid=0(root) gid=0(root) groups=0(root)"
        } else {
            "uid=1000(kali) gid=1000(kali) groups=1000(kali),27(sudo),4(adm)"
        })),
        "uname" => Some(ok_out(if has_flag(args, "-a") {
            "Linux cyberforge-sim 6.12.0-kali-amd64 #1 SMP CyberForge Sandbox x86_64 GNU/Linux"
        } else {
            "Linux"
        })),
        "clear" => Some(CommandResult {
            output: String::new(),
            exit_code: 0,
            clear_screen: Some(true),
            is_isolation_block: None,
            hint: None,
            discovered_hosts: None,
            discovered_vulns: None,
            events_generated: None,
            xp_earned: None,
        }),
        "history" => {
            let history = state
                .terminal_sessions
                .get(session_id)
                .map(|s| s.history.clone())
                .unwrap_or_default();
            let lines: Vec<String> = history
                .iter()
                .enumerate()
                .map(|(i, h)| format!("{:>4}  {h}", i + 1))
                .collect();
            Some(ok_out(lines.join("\n")))
        }
        "help" => Some(ok_out(
            [
                "CyberForge Kali Linux Simulator — Command Groups",
                "------------------------------------------------",
                "Linux      : pwd ls cd mkdir touch cat less head tail echo cp mv rm grep find chmod chown ps top whoami id sudo man ufw",
                "Forensics  : stat sha256sum md5sum",
                "Networking : ip ifconfig ping traceroute netstat ss dig nslookup whois curl ssh",
                "Assessment : nmap tcpdump wireshark",
                "Web Sec    : gobuster nikto sqlmap burpsuite",
                "Passwords  : john hashcat",
                "Pentest    : msfconsole",
                "Wireless   : airodump-ng iwlist",
                "",
                "Tip: Use \"man <cmd>\" for detailed syntax & examples, Tab for autocomplete,",
                "     or open the Command Reference panel in the top bar.",
            ]
            .join("\n"),
        )),
        "man" => {
            let Some(target) = args.first() else {
                return Some(err_out(
                    "What manual page do you want?\nFor example, try: man nmap",
                    1,
                ));
            };
            let Some(doc) = get_command_doc(target) else {
                return Some(err_out(
                    format!("No manual entry for {target} in CyberForge simulator."),
                    1,
                ));
            };
            Some(ok_out(doc.man_page.clone()))
        }
        "ls" => {
            let show_all = has_flag(args, "-a");
            let long_fmt = has_flag(args, "-l");
            let path_arg = args.iter().find(|a| !a.starts_with('-')).map(String::as_str);
            let target_path = path_arg
                .map(|p| normalize_path(p, &cwd))
                .unwrap_or_else(|| cwd.clone());
            let Some(node) = state.vfs.get(&target_path) else {
                return Some(err_out(
                    format!(
                        "ls: cannot access '{}': No such file or directory",
                        path_arg.unwrap_or(&target_path)
                    ),
                    2,
                ));
            };
            if node.node_type == VfsNodeType::File {
                let dt = &node.modified_at[..node.modified_at.len().min(16)].replace('T', " ");
                let out = if long_fmt {
                    format!(
                        "{} 1 {:<6} {:<6} {:>5} {dt} {}",
                        format_permissions(node),
                        node.owner,
                        node.group,
                        node.size,
                        base_name(&node.path)
                    )
                } else {
                    base_name(&node.path)
                };
                return Some(ok_out(out));
            }
            let items = list_dir(&state.vfs, &target_path, show_all);
            if items.is_empty() {
                return Some(ok_out(""));
            }
            if !long_fmt {
                let line = items
                    .iter()
                    .map(|i| {
                        let name = base_name(&i.path);
                        if i.node_type == VfsNodeType::Dir {
                            format!("{name}/")
                        } else {
                            name
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("  ");
                return Some(ok_out(line));
            }
            let mut lines = Vec::with_capacity(items.len() + 1);
            lines.push(format!("total {}", items.len()));
            for i in items {
                let perm = format_permissions(i);
                let dt = i.modified_at[..i.modified_at.len().min(16)].replace('T', " ");
                let suffix = if i.node_type == VfsNodeType::Dir { "/" } else { "" };
                lines.push(format!(
                    "{perm} 1 {:<8} {:<8} {:>5} {dt} {}{suffix}",
                    i.owner,
                    i.group,
                    i.size,
                    base_name(&i.path)
                ));
            }
            Some(ok_out(lines.join("\n")))
        }
        "cd" => {
            let target = args.first().map(String::as_str).unwrap_or("~");
            let resolved = normalize_path(target, &cwd);
            let Some(node) = state.vfs.get(&resolved) else {
                return Some(err_out(format!("cd: {target}: No such file or directory"), 1));
            };
            if node.node_type != VfsNodeType::Dir {
                return Some(err_out(format!("cd: {target}: Not a directory"), 1));
            }
            if let Some(sess) = state.terminal_sessions.get_mut(session_id) {
                sess.cwd = resolved;
            }
            Some(ok_out(""))
        }
        "mkdir" => {
            let Some(arg) = args.first() else {
                return Some(err_out("mkdir: missing operand", 1));
            };
            let target = normalize_path(arg, &cwd);
            match make_dir(&mut state.vfs, &target, &user) {
                Ok(()) => Some(ok_out("")),
                Err(e) => Some(err_out(e, 1)),
            }
        }
        "touch" => {
            let Some(arg) = args.first() else {
                return Some(err_out("touch: missing file operand", 1));
            };
            let p = normalize_path(arg, &cwd);
            if let Some(existing) = state.vfs.get_mut(&p) {
                let now = iso_now();
                existing.modified_at = now.clone();
                existing.accessed_at = now;
                return Some(ok_out(""));
            }
            match write_file(&mut state.vfs, &p, "", false, &user, None) {
                Ok(()) => Some(ok_out("")),
                Err(e) => Some(err_out(e, 1)),
            }
        }
        "echo" => Some(ok_out(args.join(" "))),
        "cat" | "less" => {
            let target = args.iter().find(|a| !a.starts_with('-'));
            let Some(target) = target else {
                return if !stdin.is_empty() {
                    Some(ok_out(stdin))
                } else {
                    Some(err_out(format!("{cmd}: missing file operand"), 1))
                };
            };
            let p = normalize_path(target, &cwd);
            let Some(node) = state.vfs.get_mut(&p) else {
                return Some(err_out(format!("{cmd}: {target}: No such file or directory"), 1));
            };
            if node.node_type == VfsNodeType::Dir {
                return Some(err_out(format!("{cmd}: {target}: Is a directory"), 1));
            }
            node.accessed_at = iso_now();
            Some(ok_out(node.content.clone().unwrap_or_default()))
        }
        "head" | "tail" => {
            let count = get_flag_value(args, "-n")
                .and_then(|v| v.parse::<usize>().ok())
                .map(|v| v.max(1))
                .unwrap_or(10);
            let non_flag: Vec<&String> = args
                .iter()
                .enumerate()
                .filter(|(i, a)| {
                    !a.starts_with('-') && (*i == 0 || args[*i - 1] != "-n")
                })
                .map(|(_, a)| a)
                .collect();
            let text = if let Some(target) = non_flag.first() {
                let p = normalize_path(target, &cwd);
                match state.vfs.get(&p) {
                    Some(node) if node.node_type == VfsNodeType::File => {
                        node.content.clone().unwrap_or_default()
                    }
                    _ => return Some(err_out(format!("{cmd}: cannot open '{target}'"), 1)),
                }
            } else {
                stdin.to_string()
            };
            let lines: Vec<&str> = text.split('\n').collect();
            let sliced = if cmd == "head" {
                &lines[..lines.len().min(count)]
            } else {
                let start = lines.len().saturating_sub(count);
                &lines[start..]
            };
            Some(ok_out(sliced.join("\n")))
        }
        "grep" => {
            let case_insensitive = has_flag(args, "-i");
            let show_numbers = has_flag(args, "-n");
            let invert = has_flag(args, "-v");
            let positional: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
            let Some(pattern) = positional.first() else {
                return Some(err_out("Usage: grep [OPTIONS] PATTERN [FILE]", 2));
            };
            let text = if let Some(target) = positional.get(1) {
                let p = normalize_path(target, &cwd);
                match state.vfs.get(&p) {
                    Some(node) if node.node_type == VfsNodeType::File => {
                        node.content.clone().unwrap_or_default()
                    }
                    _ => {
                        return Some(err_out(
                            format!("grep: {target}: No such file or directory"),
                            2,
                        ))
                    }
                }
            } else {
                stdin.to_string()
            };
            let pat_lower = pattern.to_ascii_lowercase();
            let mut matches = Vec::new();
            for (idx, line) in text.split('\n').enumerate() {
                let hit = if case_insensitive {
                    line.to_ascii_lowercase().contains(&pat_lower)
                } else {
                    line.contains(pattern.as_str())
                };
                if if invert { !hit } else { hit } {
                    if show_numbers {
                        matches.push(format!("{}:{line}", idx + 1));
                    } else {
                        matches.push(line.to_string());
                    }
                }
            }
            let code = if matches.is_empty() { 1 } else { 0 };
            Some(CommandResult {
                output: matches.join("\n"),
                exit_code: code,
                clear_screen: None,
                is_isolation_block: None,
                hint: None,
                discovered_hosts: None,
                discovered_vulns: None,
                events_generated: None,
                xp_earned: None,
            })
        }
        "find" => {
            let root_arg = args
                .first()
                .filter(|a| !a.starts_with('-'))
                .map(String::as_str)
                .unwrap_or(".");
            let root = normalize_path(root_arg, &cwd);
            if !state.vfs.contains_key(&root) {
                return Some(err_out(
                    format!("find: '{root_arg}': No such file or directory"),
                    1,
                ));
            }
            let name_pattern = get_flag_value(args, "-name");
            let node_type = match get_flag_value(args, "-type") {
                Some("f") => Some(VfsNodeType::File),
                Some("d") => Some(VfsNodeType::Dir),
                _ => None,
            };
            let results = find_nodes(&state.vfs, &root, name_pattern, node_type);
            Some(ok_out(results.join("\n")))
        }
        "chmod" => {
            let (Some(mode), Some(target)) = (args.first(), args.get(1)) else {
                return Some(err_out("Usage: chmod <mode> <file>", 1));
            };
            let p = normalize_path(target, &cwd);
            let Some(cur_perms) = state.vfs.get(&p).map(|n| n.permissions.clone()) else {
                return Some(err_out(
                    format!("chmod: cannot access '{target}': No such file or directory"),
                    1,
                ));
            };
            let Some(updated) = apply_chmod(&cur_perms, mode) else {
                return Some(err_out(format!("chmod: invalid mode: '{mode}'"), 1));
            };
            let perm_str = if let Some(node) = state.vfs.get_mut(&p) {
                node.permissions = updated.clone();
                node.modified_at = iso_now();
                format_permissions(node)
            } else {
                String::new()
            };
            if updated.ends_with('7') || p.contains("/var/log") {
                let env_id = state.active_env_id;
                let (attacker_ip, host_id) = state
                    .environments
                    .get(&env_id)
                    .map(|e| {
                        (
                            e.attacker_ip.clone(),
                            e.hosts.first().map(|h| h.id.clone()).unwrap_or_else(|| "kali".into()),
                        )
                    })
                    .unwrap_or_else(|| ("10.42.0.5".into(), "kali".into()));
                emit_soc_event(
                    state,
                    SocEventInput {
                        env_id,
                        source_ip: attacker_ip.clone(),
                        dest_ip: attacker_ip,
                        dest_port: None,
                        protocol: "LOCAL",
                        host_id,
                        category: SocCategory::Filesystem,
                        event_type: "PERMISSION_CHANGE",
                        severity: Severity::Medium,
                        summary: format!("Permission change chmod {mode} on {p}"),
                        raw_log: format!(
                            "auditd: chmod path={p} new_mode={updated} user={user}"
                        ),
                        suspicious: true,
                    },
                );
            }
            Some(ok_out(format!("Updated mode of '{p}' to {updated} ({perm_str})")))
        }
        "chown" => {
            let (Some(spec), Some(target)) = (args.first(), args.get(1)) else {
                return Some(err_out("Usage: chown <owner[:group]> <file>", 1));
            };
            let p = normalize_path(target, &cwd);
            let Some(node) = state.vfs.get_mut(&p) else {
                return Some(err_out(
                    format!("chown: cannot access '{target}': No such file or directory"),
                    1,
                ));
            };
            let (owner, group) = match spec.split_once(':') {
                Some((o, g)) => (o, Some(g)),
                None => (spec.as_str(), None),
            };
            if !owner.is_empty() {
                node.owner = owner.to_string();
            }
            if let Some(g) = group {
                if !g.is_empty() {
                    node.group = g.to_string();
                }
            }
            node.modified_at = iso_now();
            Some(ok_out(format!(
                "Changed ownership of '{p}' to {}:{}",
                node.owner, node.group
            )))
        }
        "cp" => {
            if args.len() < 2 {
                return Some(err_out("Usage: cp <source> <dest>", 1));
            }
            let src = normalize_path(&args[0], &cwd);
            let dst = normalize_path(&args[1], &cwd);
            let Some((content, perms)) = state
                .vfs
                .get(&src)
                .filter(|n| n.node_type == VfsNodeType::File)
                .map(|n| (n.content.clone().unwrap_or_default(), n.permissions.clone()))
            else {
                return Some(err_out(format!("cp: cannot stat '{}': No such file", args[0]), 1));
            };
            match write_file(&mut state.vfs, &dst, &content, false, &user, Some(&perms)) {
                Ok(()) => Some(ok_out("")),
                Err(e) => Some(err_out(e, 1)),
            }
        }
        "mv" => {
            if args.len() < 2 {
                return Some(err_out("Usage: mv <source> <dest>", 1));
            }
            let src = normalize_path(&args[0], &cwd);
            let dst = normalize_path(&args[1], &cwd);
            let Some((content, owner, perms)) = state
                .vfs
                .get(&src)
                .map(|n| (n.content.clone().unwrap_or_default(), n.owner.clone(), n.permissions.clone()))
            else {
                return Some(err_out(
                    format!("mv: cannot stat '{}': No such file or directory", args[0]),
                    1,
                ));
            };
            if let Err(e) = write_file(&mut state.vfs, &dst, &content, false, &owner, Some(&perms)) {
                return Some(err_out(e, 1));
            }
            state.vfs.remove(&src);
            Some(ok_out(""))
        }
        "rm" => {
            let Some(target) = args.iter().find(|a| !a.starts_with('-')) else {
                return Some(err_out("rm: missing operand", 1));
            };
            let p = normalize_path(target, &cwd);
            let Some(node_type) = state.vfs.get(&p).map(|n| n.node_type) else {
                return Some(err_out(
                    format!("rm: cannot remove '{target}': No such file or directory"),
                    1,
                ));
            };
            if p.starts_with("/var/log") || p.contains("forensics") {
                let env_id = state.active_env_id;
                let (attacker_ip, host_id) = state
                    .environments
                    .get(&env_id)
                    .map(|e| {
                        (
                            e.attacker_ip.clone(),
                            e.hosts.first().map(|h| h.id.clone()).unwrap_or_else(|| "kali".into()),
                        )
                    })
                    .unwrap_or_else(|| ("10.42.0.5".into(), "kali".into()));
                emit_soc_event(
                    state,
                    SocEventInput {
                        env_id,
                        source_ip: attacker_ip.clone(),
                        dest_ip: attacker_ip,
                        dest_port: None,
                        protocol: "LOCAL",
                        host_id,
                        category: SocCategory::Forensics,
                        event_type: "EVIDENCE_TAMPERING",
                        severity: Severity::Critical,
                        summary: format!("Blocked deletion attempt on protected log/evidence file {p}"),
                        raw_log: format!(
                            "fim_alert: rm_blocked path={p} user={user} reason=chain_of_custody"
                        ),
                        suspicious: true,
                    },
                );
                return Some(err_out(
                    format!("rm: protected forensic artifact '{p}' cannot be deleted (EVIDENCE_TAMPERING alert raised in SOC)."),
                    1,
                ));
            }
            if node_type == VfsNodeType::Dir {
                return Some(err_out(format!("rm: cannot remove '{target}': Is a directory"), 1));
            }
            state.vfs.remove(&p);
            Some(ok_out(""))
        }
        "stat" => {
            let Some(target) = args.first() else {
                return Some(err_out("stat: missing operand", 1));
            };
            let p = normalize_path(target, &cwd);
            let Some(node) = state.vfs.get(&p) else {
                return Some(err_out(
                    format!("stat: cannot stat '{target}': No such file or directory"),
                    1,
                ));
            };
            let mut lines = vec![
                format!("  File: {}", node.path),
                format!(
                    "  Size: {}\tType: {}",
                    node.size,
                    if node.node_type == VfsNodeType::Dir { "directory" } else { "regular file" }
                ),
                format!(
                    "Access: ({}/{})  Uid: ({})  Gid: ({})",
                    node.permissions,
                    format_permissions(node),
                    node.owner,
                    node.group
                ),
                format!("Access: {}", node.accessed_at),
                format!("Modify: {}", node.modified_at),
                format!("Change: {}", node.modified_at),
                format!(" Birth: {}", node.created_at),
            ];
            if let Some(ref tag) = node.forensic_tag {
                lines.push(format!("Forensic-Tag: {tag}"));
            }
            Some(ok_out(lines.join("\n")))
        }
        "sha256sum" | "md5sum" => {
            let Some(target) = args.first() else {
                return Some(err_out(format!("{cmd}: missing file operand"), 1));
            };
            let p = normalize_path(target, &cwd);
            let Some(node) = state.vfs.get(&p).filter(|n| n.node_type == VfsNodeType::File) else {
                return Some(err_out(format!("{cmd}: {target}: No such file"), 1));
            };
            let content = node.content.as_deref().unwrap_or("");
            let digest = if cmd == "sha256sum" {
                sha256_hex(content)
            } else {
                md5_hex(content)
            };
            Some(ok_out(format!("{digest}  {target}")))
        }
        "ps" => {
            let mut lines = vec!["USER       PID  %CPU %MEM TTY      STAT START COMMAND".to_string()];
            for p in &state.processes {
                lines.push(format!(
                    "{:<9} {:>4}  {:>4.1} {:>4.1} {:<8} {:<4} {:<5} {}",
                    p.user, p.pid, p.cpu, p.mem, p.tty, p.stat, p.start, p.command
                ));
            }
            Some(ok_out(lines.join("\n")))
        }
        "top" => {
            let mut lines = vec![
                "top - 08:15:10 up 1 day,  2:14,  1 user,  load average: 0.42, 0.31, 0.25".to_string(),
                format!(
                    "Tasks: {} total,   1 running,   {} sleeping,   0 stopped",
                    state.processes.len(),
                    state.processes.len().saturating_sub(1)
                ),
                "%Cpu(s):  6.3 us,  1.2 sy,  0.0 ni, 92.5 id".to_string(),
                "MiB Mem :   8192.0 total,   6204.2 free,   1142.8 used,    845.0 buff/cache".to_string(),
                String::new(),
                "  PID USER      %CPU %MEM  COMMAND".to_string(),
            ];
            let mut sorted = state.processes.clone();
            sorted.sort_by(|a, b| b.cpu.total_cmp(&a.cpu));
            for p in sorted {
                lines.push(format!(
                    "{:>5} {:<9} {:>4.1} {:>4.1}  {}",
                    p.pid, p.user, p.cpu, p.mem, p.command
                ));
            }
            Some(ok_out(lines.join("\n")))
        }
        "ufw" => {
            let env = state.environments.get(&state.active_env_id)?;
            let mut rules: Vec<_> = env.firewall_rules.iter().filter(|r| r.enabled).collect();
            rules.sort_by_key(|r| r.order);
            let mut lines = vec![
                format!("Status: active (Virtual Range: {} / {})", env.name, env.subnet),
                String::new(),
                "ORDER  ACTION  PROTO  SRC              DST              PORT      COMMENT".to_string(),
            ];
            for r in rules {
                let action = format!("{:?}", r.action).to_ascii_uppercase();
                let proto = format!("{:?}", r.protocol).to_ascii_uppercase();
                lines.push(format!(
                    "{:<6} {:<7} {:<6} {:<16} {:<16} {:<9} {}",
                    r.order, action, proto, r.src, r.dst, r.port, r.comment
                ));
            }
            Some(ok_out(lines.join("\n")))
        }
        _ => None,
    }
}

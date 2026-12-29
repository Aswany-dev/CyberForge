use crate::commands::parser::{get_flag_value, has_flag};
use crate::events::{emit_soc_event, push_attack_stage, SocEventInput};
use crate::network::{
    effective_port_state, expand_cidr_24, is_simulated_target, mark_host_discovered,
};
use crate::types::{
    AttackStage, CommandResult, EnvironmentId, PortState, Protocol, Severity, SimulationState,
    SocCategory, VfsNodeType,
};
use crate::vfs::normalize_path;
use crate::vuln::discover_vulnerability;

pub fn run_assessment_command(
    state: &mut SimulationState,
    session_id: &str,
    cmd: &str,
    args: &[String],
) -> Option<CommandResult> {
    let active_env_id = state.active_env_id;
    let active_env = state.environments.get(&active_env_id)?.clone();

    match cmd {
        "nmap" => {
            let target = args.iter().enumerate().find_map(|(i, a)| {
                if !a.starts_with('-') && (i == 0 || (args[i - 1] != "-p" && args[i - 1] != "-T")) {
                    Some(a.as_str())
                } else {
                    None
                }
            });
            let Some(target) = target else {
                return Some(CommandResult {
                    output: "Usage: nmap [-sn] [-sV] [-p ports] <virtual-host|subnet/24>".into(),
                    exit_code: 1,
                    clear_screen: None,
                    is_isolation_block: None,
                    hint: None,
                    discovered_hosts: None,
                    discovered_vulns: None,
                    events_generated: None,
                    xp_earned: None,
                });
            };
            if !is_simulated_target(target) {
                return Some(CommandResult {
                    output: format!(
                        "[ISOLATION GUARD] Refused external scan target \"{target}\". Only virtual .sim ranges (10.42.0.0/24, 10.88.0.0/24, 10.55.0.0/24, 192.168.100.0/24) are permitted."
                    ),
                    exit_code: 1,
                    clear_screen: None,
                    is_isolation_block: Some(true),
                    hint: None,
                    discovered_hosts: None,
                    discovered_vulns: None,
                    events_generated: None,
                    xp_earned: None,
                });
            }

            let ping_only = has_flag(args, "-sn");
            let service_version = has_flag(args, "-sV") || has_flag(args, "-A");
            let port_filter: Option<Vec<u16>> = get_flag_value(args, "-p").map(|raw| {
                raw.split(',')
                    .filter_map(|p| p.trim().parse::<u16>().ok())
                    .collect()
            });

            let mut scan_env_id = active_env_id;
            let mut matched_host_ids = expand_cidr_24(target, &active_env);
            if matched_host_ids.is_empty() {
                for (cid, cenv) in &state.environments {
                    let ids = expand_cidr_24(target, cenv);
                    if !ids.is_empty() {
                        scan_env_id = *cid;
                        matched_host_ids = ids;
                        break;
                    }
                }
            }

            let scan_env_name = state.environments[&scan_env_id].name.clone();
            let scan_env_subnet = state.environments[&scan_env_id].subnet.clone();
            let scan_attacker_ip = state.environments[&scan_env_id].attacker_ip.clone();

            if matched_host_ids.is_empty() {
                return Some(CommandResult {
                    output: format!(
                        "Starting CyberForge Nmap (Simulated) at 08:15 UTC\nNote: Host seems down in virtual range {scan_env_name} ({scan_env_subnet}).\nNmap done: 1 IP address (0 hosts up) scanned in 0.12 seconds"
                    ),
                    exit_code: 0,
                    clear_screen: None,
                    is_isolation_block: None,
                    hint: None,
                    discovered_hosts: None,
                    discovered_vulns: None,
                    events_generated: None,
                    xp_earned: None,
                });
            }

            let mut discovered_now = Vec::new();
            let mut found_vulns = Vec::new();
            let mut db_probes: Vec<(String, u16, String, String)> = Vec::new();
            let mut lines = vec![format!(
                "Starting CyberForge Nmap 7.95 (Simulated Sandbox) — Range: {scan_env_name}"
            )];

            for hid in &matched_host_ids {
                if mark_host_discovered(state, scan_env_id, hid) {
                    discovered_now.push(hid.clone());
                }
                let scan_env = state.environments[&scan_env_id].clone();
                let host_opt = scan_env.hosts.iter().find(|h| h.id == *hid).cloned();
                let Some(h) = host_opt else { continue };

                lines.push(String::new());
                lines.push(format!("Nmap scan report for {} ({})", h.fqdn, h.ip));
                lines.push("Host is up (0.0012s simulated latency).".into());

                if !ping_only {
                    if let Some(env_mut) = state.environments.get_mut(&scan_env_id) {
                        if let Some(h_mut) = env_mut.hosts.iter_mut().find(|x| x.id == *hid) {
                            h_mut.ports_scanned = true;
                        }
                    }
                    let svc_list: Vec<_> = h
                        .services
                        .iter()
                        .filter(|s| {
                            port_filter
                                .as_ref()
                                .map(|pf| pf.contains(&s.port))
                                .unwrap_or(true)
                        })
                        .collect();

                    if svc_list.is_empty() {
                        lines.push("All scanned virtual ports are closed.".into());
                    } else {
                        lines.push(
                            if service_version {
                                "PORT      STATE    SERVICE      VERSION"
                            } else {
                                "PORT      STATE    SERVICE"
                            }
                            .into(),
                        );
                        for s in svc_list {
                            let eff = effective_port_state(&scan_env, &h, s.port, s.protocol);
                            let proto = match s.protocol {
                                Protocol::Tcp => "tcp",
                                Protocol::Udp => "udp",
                            };
                            let eff_str = match eff {
                                PortState::Open => "open",
                                PortState::Closed => "closed",
                                PortState::Filtered => "filtered",
                            };
                            let port_str = format!("{}/{proto}", s.port);
                            if service_version {
                                lines.push(format!(
                                    "{port_str:<9} {eff_str:<8} {:<12} {}",
                                    s.service, s.version
                                ));
                            } else {
                                lines.push(format!("{port_str:<9} {eff_str:<8} {}", s.service));
                            }
                            if eff == PortState::Open {
                                if let Some(ref vids) = s.vulnerability_ids {
                                    for vid in vids {
                                        if vid.contains("db")
                                            || vid.contains("ftp")
                                            || vid.contains("telnet")
                                            || vid.contains("mqtt")
                                        {
                                            discover_vulnerability(state, vid);
                                            found_vulns.push(vid.clone());
                                        }
                                    }
                                }
                                if s.port == 3306 || s.port == 5432 {
                                    db_probes.push((h.id.clone(), s.port, h.ip.clone(), h.fqdn.clone()));
                                }
                            }
                        }
                    }
                    if service_version {
                        lines.push(format!("OS guess (simulated): {} {}", h.os, h.os_version));
                    }
                }
            }

            for (hid, port, hip, hfqdn) in db_probes {
                emit_soc_event(
                    state,
                    SocEventInput {
                        env_id: scan_env_id,
                        source_ip: scan_attacker_ip.clone(),
                        dest_ip: hip.clone(),
                        dest_port: Some(port),
                        protocol: "TCP",
                        host_id: hid,
                        category: SocCategory::Database,
                        event_type: "DB_PORT_PROBE",
                        severity: Severity::High,
                        summary: format!("Direct database port {port} probed on {hfqdn}"),
                        raw_log: format!("ids: db_port_probe src={scan_attacker_ip} dst={hip}:{port}"),
                        suspicious: true,
                    },
                );
            }

            let first_host_id = matched_host_ids[0].clone();
            let first_host_fqdn = state.environments[&scan_env_id]
                .hosts
                .iter()
                .find(|h| h.id == first_host_id)
                .map(|h| h.fqdn.clone())
                .unwrap_or_else(|| scan_env_subnet.clone());

            emit_soc_event(
                state,
                SocEventInput {
                    env_id: scan_env_id,
                    source_ip: scan_attacker_ip.clone(),
                    dest_ip: target.to_string(),
                    dest_port: None,
                    protocol: if ping_only { "ICMP" } else { "TCP" },
                    host_id: first_host_id,
                    category: SocCategory::Network,
                    event_type: if ping_only { "HOST_SWEEP" } else { "PORT_SCAN" },
                    severity: if ping_only { Severity::Low } else { Severity::Medium },
                    summary: if ping_only {
                        format!(
                            "Host discovery sweep detected across {target} ({} hosts)",
                            matched_host_ids.len()
                        )
                    } else {
                        format!(
                            "TCP port scan detected targeting {target}{}",
                            if service_version { " with service probing" } else { "" }
                        )
                    },
                    raw_log: format!(
                        "ids_scan src={scan_attacker_ip} target={target} mode={} hosts={}",
                        if ping_only { "sn" } else if service_version { "sV" } else { "tcp" },
                        matched_host_ids.len()
                    ),
                    suspicious: true,
                },
            );

            push_attack_stage(
                state,
                scan_env_id,
                AttackStage::Network,
                if ping_only { "Virtual Subnet Discovery" } else { "Active Port & Service Scan" },
                &format!("nmap {}", args.join(" ")),
                if matched_host_ids.len() == 1 { &first_host_fqdn } else { &scan_env_subnet },
                "Active probes elicited ICMP/TCP replies from allowed services inside the virtual ACL.",
                &format!(
                    "SOC logged {} telemetry; {} host(s) synced to Network Explorer.",
                    if ping_only { "HOST_SWEEP" } else { "PORT_SCAN" },
                    matched_host_ids.len()
                ),
                "Restrict east-west visibility via VLAN firewall rules and alert on sequential port sweeps.",
                if ping_only { Severity::Low } else { Severity::Medium },
                false,
            );

            lines.push(String::new());
            lines.push(format!(
                "Nmap done: {} virtual host(s) up — Network Explorer updated.",
                matched_host_ids.len()
            ));

            Some(CommandResult {
                output: lines.join("\n"),
                exit_code: 0,
                clear_screen: None,
                is_isolation_block: None,
                hint: None,
                discovered_hosts: Some(discovered_now),
                discovered_vulns: Some(found_vulns),
                events_generated: Some(1),
                xp_earned: None,
            })
        }
        "tcpdump" => {
            let limit = get_flag_value(args, "-c")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(12);
            let entries: Vec<_> = state.captured_traffic.iter().take(limit).collect();
            if entries.is_empty() {
                return Some(CommandResult {
                    output: [
                        format!("tcpdump: listening on eth0 (simulated {})", active_env.subnet),
                        "No live HTTP packets captured yet. Try running \"curl http://web.nexbank.sim\" or interacting with NexBank/VulnShop!".into(),
                    ]
                    .join("\n"),
                    exit_code: 0,
                    clear_screen: None,
                    is_isolation_block: None,
                    hint: None,
                    discovered_hosts: None,
                    discovered_vulns: None,
                    events_generated: None,
                    xp_earned: None,
                });
            }
            let mut lines = vec!["tcpdump: verbose output suppressed, listening on eth0 (simulated)".to_string()];
            for e in entries {
                let ts = if e.timestamp.len() >= 19 { &e.timestamp[11..19] } else { &e.timestamp };
                let q = if e.query.is_empty() {
                    String::new()
                } else {
                    format!("?{}", e.query)
                };
                let flags = if e.flags.is_empty() {
                    String::new()
                } else {
                    format!(" [{}]", e.flags.join(", "))
                };
                lines.push(format!(
                    "{ts} IP {} > {}: HTTP {} {}{} -> {}{flags}",
                    e.source_ip, e.host, e.method, e.path, q, e.status
                ));
            }
            Some(CommandResult {
                output: lines.join("\n"),
                exit_code: 0,
                clear_screen: None,
                is_isolation_block: None,
                hint: None,
                discovered_hosts: None,
                discovered_vulns: None,
                events_generated: None,
                xp_earned: None,
            })
        }
        "wireshark" => {
            if let Some(read_file) = get_flag_value(args, "-r") {
                let cwd = state
                    .terminal_sessions
                    .get(session_id)
                    .map(|s| s.cwd.as_str())
                    .unwrap_or("/home/kali");
                let p = normalize_path(read_file, cwd);
                let Some(node) = state.vfs.get(&p).filter(|n| n.node_type == VfsNodeType::File) else {
                    return Some(CommandResult {
                        output: format!("wireshark: cannot read '{read_file}': No such file"),
                        exit_code: 1,
                        clear_screen: None,
                        is_isolation_block: None,
                        hint: None,
                        discovered_hosts: None,
                        discovered_vulns: None,
                        events_generated: None,
                        xp_earned: None,
                    });
                };
                return Some(CommandResult {
                    output: [
                        format!("CyberForge Packet Analyzer (Simulated tshark view) — Source: {p}"),
                        "-----------------------------------------------------------------".into(),
                        node.content.clone().unwrap_or_default(),
                    ]
                    .join("\n"),
                    exit_code: 0,
                    clear_screen: None,
                    is_isolation_block: None,
                    hint: None,
                    discovered_hosts: None,
                    discovered_vulns: None,
                    events_generated: None,
                    xp_earned: None,
                });
            }
            let entries: Vec<_> = state.captured_traffic.iter().take(15).collect();
            let mut lines = vec![
                "CyberForge Packet Analyzer — Live Virtual Capture Buffer".to_string(),
                "No.  Time      Source         Destination           Proto  Info".to_string(),
            ];
            if entries.is_empty() {
                lines.push("(Buffer empty — use \"wireshark -r ~/labs/packet_sample.log\" or browse NexBank/VulnShop.)".into());
            } else {
                for (idx, e) in entries.iter().enumerate() {
                    let ts = if e.timestamp.len() >= 19 { &e.timestamp[11..19] } else { &e.timestamp };
                    lines.push(format!(
                        "{:<4} {ts}  {:<14} {:<21} HTTP   {} {} ({})",
                        idx + 1,
                        e.source_ip,
                        e.host,
                        e.method,
                        e.path,
                        e.status
                    ));
                }
            }
            let _ = EnvironmentId::Corporate; // keep import cleanly used
            Some(CommandResult {
                output: lines.join("\n"),
                exit_code: 0,
                clear_screen: None,
                is_isolation_block: None,
                hint: None,
                discovered_hosts: None,
                discovered_vulns: None,
                events_generated: None,
                xp_earned: None,
            })
        }
        _ => None,
    }
}

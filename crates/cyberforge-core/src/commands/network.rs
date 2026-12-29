use crate::commands::parser::{get_flag_value, has_flag};
use crate::events::{emit_soc_event, push_attack_stage, SocEventInput};
use crate::http_sim::{simulate_http_request, SimHttpRequest};
use crate::network::{
    effective_port_state, extract_host_from_target, find_host_across_envs, format_whois,
    is_simulated_target, mark_host_discovered, resolve_dns,
};
use crate::types::{
    AttackStage, CommandResult, HostRole, PortState, Protocol, Severity, SimulationState,
    SocCategory,
};

pub fn isolation_block(target: &str) -> CommandResult {
    CommandResult {
        output: [
            format!("[ISOLATION GUARD] Refused target: \"{target}\""),
            "CyberForge operates in a strictly closed, offline simulation sandbox.".into(),
            "Real-world IP addresses and external domains cannot be contacted or scanned.".into(),
            String::new(),
            "Try an authorized virtual target instead:".into(),
            "  • Corporate : 10.42.0.0/24  (web01.meridian.sim, files01.meridian.sim, db01.meridian.sim)".into(),
            "  • NexBank   : 10.88.0.0/24  (web.nexbank.sim, portal.nexbank.sim, api.nexbank.sim)".into(),
            "  • HomeNet   : 192.168.100.0/24 (router-home.sim, cam-porch.sim)".into(),
            "  • VulnShop  : 10.55.0.0/24  (app.vulnshop.sim)".into(),
        ]
        .join("\n"),
        exit_code: 1,
        clear_screen: None,
        is_isolation_block: Some(true),
        hint: None,
        discovered_hosts: None,
        discovered_vulns: None,
        events_generated: None,
        xp_earned: None,
    }
}

fn ok(output: String, discovered_hosts: Option<Vec<String>>) -> CommandResult {
    CommandResult {
        output,
        exit_code: 0,
        clear_screen: None,
        is_isolation_block: None,
        hint: None,
        discovered_hosts,
        discovered_vulns: None,
        events_generated: None,
        xp_earned: None,
    }
}

fn err(output: impl Into<String>, exit_code: i32) -> CommandResult {
    CommandResult {
        output: output.into(),
        exit_code,
        clear_screen: None,
        is_isolation_block: None,
        hint: None,
        discovered_hosts: None,
        discovered_vulns: None,
        events_generated: None,
        xp_earned: None,
    }
}

pub fn run_network_command(
    state: &mut SimulationState,
    _session_id: &str,
    cmd: &str,
    args: &[String],
) -> Option<CommandResult> {
    let env = state.environments.get(&state.active_env_id)?.clone();
    let attacker = env
        .hosts
        .iter()
        .find(|h| h.role == HostRole::Attacker)
        .or_else(|| env.hosts.first())?;

    match cmd {
        "ip" => {
            let sub = args.first().map(String::as_str).unwrap_or("addr");
            if sub == "route" || sub == "r" {
                let gw = env
                    .hosts
                    .iter()
                    .find(|h| matches!(h.role, HostRole::Router | HostRole::Firewall));
                let gw_ip = gw
                    .map(|g| g.ip.clone())
                    .unwrap_or_else(|| env.subnet.replace(".0/24", ".1"));
                return Some(ok(
                    [
                        format!("default via {gw_ip} dev eth0 proto static"),
                        format!("{} dev eth0 proto kernel scope link src {}", env.subnet, env.attacker_ip),
                    ]
                    .join("\n"),
                    None,
                ));
            }
            let mut lines = vec![
                "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN".into(),
                "    inet 127.0.0.1/8 scope host lo".into(),
            ];
            let brd = env.subnet.replace(".0/24", ".255");
            for (i, iface) in attacker.interfaces.iter().enumerate() {
                lines.push(format!(
                    "{}: {}: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP",
                    i + 2,
                    iface.name
                ));
                lines.push(format!("    link/ether {} brd ff:ff:ff:ff:ff:ff", iface.mac));
                lines.push(format!(
                    "    inet {}/24 brd {brd} scope global {}",
                    iface.ip, iface.name
                ));
            }
            Some(ok(lines.join("\n"), None))
        }
        "ifconfig" => {
            let blocks: Vec<String> = attacker
                .interfaces
                .iter()
                .map(|iface| {
                    [
                        format!("{}: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500", iface.name),
                        format!("        inet {}  netmask {}", iface.ip, iface.subnet),
                        format!("        ether {}  txqueuelen 1000  (Simulated Ethernet)", iface.mac),
                    ]
                    .join("\n")
                })
                .collect();
            Some(ok(blocks.join("\n\n"), None))
        }
        "ping" => {
            let target = args
                .iter()
                .find(|a| !a.starts_with('-') && !a.chars().all(|c| c.is_ascii_digit()));
            let Some(target) = target else {
                return Some(err("Usage: ping [-c count] <virtual-host|ip>", 1));
            };
            if !is_simulated_target(target) {
                return Some(isolation_block(target));
            }
            let count = get_flag_value(args, "-c")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(3)
                .clamp(1, 5);
            let Some((m_env_id, m_host_id)) = find_host_across_envs(state, target) else {
                return Some(err(
                    format!("PING {target}: Destination Host Unreachable inside virtual range {}.", env.name),
                    1,
                ));
            };
            mark_host_discovered(state, m_env_id, &m_host_id);
            let host = state.environments[&m_env_id]
                .hosts
                .iter()
                .find(|h| h.id == m_host_id)
                .unwrap();
            let mut lines = vec![format!(
                "PING {} ({}) 56(84) bytes of data.",
                host.fqdn, host.ip
            )];
            for i in 1..=count {
                lines.push(format!(
                    "64 bytes from {}: icmp_seq={i} ttl=64 time={:.2} ms",
                    host.ip,
                    0.9 + (i as f64) * 0.14
                ));
            }
            lines.push(String::new());
            lines.push(format!("--- {} ping statistics ---", host.fqdn));
            lines.push(format!(
                "{count} packets transmitted, {count} received, 0% packet loss"
            ));
            Some(ok(lines.join("\n"), Some(vec![m_host_id])))
        }
        "traceroute" => {
            let Some(target) = args.iter().find(|a| !a.starts_with('-')) else {
                return Some(err("Usage: traceroute <virtual-host|ip>", 1));
            };
            if !is_simulated_target(target) {
                return Some(isolation_block(target));
            }
            let Some((m_env_id, m_host_id)) = find_host_across_envs(state, target) else {
                return Some(err(format!("traceroute: unknown virtual host {target}"), 1));
            };
            mark_host_discovered(state, m_env_id, &m_host_id);
            let (host_fqdn, host_ip, hop_infos) = {
                let m_env = &state.environments[&m_env_id];
                let host = m_env.hosts.iter().find(|h| h.id == m_host_id).unwrap();
                let hops: Vec<(String, String, String)> = m_env
                    .hosts
                    .iter()
                    .filter(|h| matches!(h.role, HostRole::Router | HostRole::Firewall) && h.id != m_host_id)
                    .map(|h| (h.id.clone(), h.fqdn.clone(), h.ip.clone()))
                    .collect();
                (host.fqdn.clone(), host.ip.clone(), hops)
            };
            let mut lines = vec![format!(
                "traceroute to {host_fqdn} ({host_ip}), 30 hops max, simulated packets"
            )];
            let mut hop_num = 1;
            for (hid, hfqdn, hip) in hop_infos {
                lines.push(format!(" {hop_num}  {hfqdn} ({hip})  0.84 ms  0.79 ms  0.82 ms"));
                hop_num += 1;
                mark_host_discovered(state, m_env_id, &hid);
            }
            lines.push(format!(" {hop_num}  {host_fqdn} ({host_ip})  1.42 ms  1.38 ms  1.40 ms"));
            Some(ok(lines.join("\n"), None))
        }
        "netstat" | "ss" => {
            let mut lines = vec![
                if cmd == "ss" {
                    "Netid  State    Local Address:Port      Peer Address:Port  Process".to_string()
                } else {
                    "Proto  Local Address:Port      Foreign Address:Port    State       PID/Program".to_string()
                },
                format!(
                    "tcp    {}:51204        0.0.0.0:*               LISTEN      1188/cyberforge-agent",
                    env.attacker_ip
                ),
            ];
            for h in env.hosts.iter().filter(|x| x.discovered && !x.services.is_empty()) {
                for s in &h.services {
                    if effective_port_state(&env, h, s.port, s.protocol) == PortState::Open {
                        let proto = match s.protocol {
                            Protocol::Tcp => "tcp",
                            Protocol::Udp => "udp",
                        };
                        lines.push(format!(
                            "{proto:<6} {}:{:<10} 0.0.0.0:*               LISTEN      {}",
                            h.ip, s.port, s.service
                        ));
                    }
                }
            }
            Some(ok(lines.join("\n"), None))
        }
        "dig" | "nslookup" => {
            let Some(target) = args.iter().find(|a| !a.starts_with('-')) else {
                return Some(err(format!("Usage: {cmd} <domain.sim>"), 1));
            };
            if !is_simulated_target(target) {
                return Some(isolation_block(target));
            }
            let Some(rec) = resolve_dns(state, target) else {
                return Some(err(
                    format!("{cmd}: NXDOMAIN — '{target}' not found in CyberForge virtual DNS."),
                    1,
                ));
            };
            if cmd == "nslookup" {
                Some(ok(
                    [
                        "Server:\t\t10.42.0.10 (CyberForge Virtual DNS)".into(),
                        "Address:\t10.42.0.10#53".into(),
                        String::new(),
                        format!("Name:\t{}", rec.fqdn),
                        format!("Address: {}", rec.ip),
                    ]
                    .join("\n"),
                    None,
                ))
            } else {
                Some(ok(
                    [
                        format!(";; <<>> CyberForge DiG (Simulated) <<>> {target}"),
                        ";; QUESTION SECTION:".into(),
                        format!(";{}.\t\tIN\t{}", rec.fqdn, rec.record_type),
                        String::new(),
                        ";; ANSWER SECTION:".into(),
                        format!("{}.\t{}\tIN\t{}\t{}", rec.fqdn, rec.ttl, rec.record_type, rec.ip),
                        String::new(),
                        format!(";; Simulated authoritative zone: {}", rec.zone),
                    ]
                    .join("\n"),
                    None,
                ))
            }
        }
        "whois" => {
            let Some(target) = args.first() else {
                return Some(err("Usage: whois <domain.sim>", 1));
            };
            if !is_simulated_target(target) {
                return Some(isolation_block(target));
            }
            Some(ok(format_whois(target), None))
        }
        "curl" => {
            let headers_only = has_flag(args, "-I");
            let method = get_flag_value(args, "-X").unwrap_or(if headers_only { "HEAD" } else { "GET" });
            let url = args.iter().enumerate().find_map(|(i, a)| {
                if !a.starts_with('-') && (i == 0 || (args[i - 1] != "-X" && args[i - 1] != "-d")) {
                    Some(a.as_str())
                } else {
                    None
                }
            });
            let Some(url) = url else {
                return Some(err("Usage: curl [-I] [-X METHOD] <http://host.sim/path>", 1));
            };
            let host = extract_host_from_target(url);
            if !is_simulated_target(&host) {
                return Some(isolation_block(&host));
            }
            let res = simulate_http_request(
                state,
                SimHttpRequest {
                    method,
                    url,
                    source_ip: Some(&env.attacker_ip),
                    request_headers: None,
                    request_body: None,
                    record_traffic: true,
                },
            );
            let mut header_lines = vec![format!("HTTP/1.1 {} {}", res.status, res.status_text)];
            for (k, v) in &res.headers {
                header_lines.push(format!("{k}: {v}"));
            }
            if headers_only {
                let missing: Vec<&String> =
                    res.flags.iter().filter(|f| f.starts_with("Missing")).collect();
                let note = if missing.is_empty() {
                    "\n\n[Security Note] Core HTTP security headers present.".to_string()
                } else {
                    let joined: Vec<&str> = missing.iter().map(|s| s.as_str()).collect();
                    format!("\n\n[Security Note] Absent headers: {}", joined.join(", "))
                };
                Some(ok(format!("{}{note}", header_lines.join("\n")), None))
            } else {
                Some(ok(format!("{}\n\n{}", header_lines.join("\n"), res.body), None))
            }
        }
        "ssh" => {
            let Some(target) = args.iter().find(|a| !a.starts_with('-')) else {
                return Some(err("Usage: ssh <user@virtual-host>", 1));
            };
            let (user_part, host_part) = match target.split_once('@') {
                Some((u, h)) => (u, h),
                None => ("kali", target.as_str()),
            };
            if !is_simulated_target(host_part) {
                return Some(isolation_block(host_part));
            }
            let Some((m_env_id, m_host_id)) = find_host_across_envs(state, host_part) else {
                return Some(err(format!("ssh: Could not resolve hostname {host_part}"), 1));
            };
            let (m_attacker_ip, host_ip, host_fqdn, banner, open) = {
                let m_env = &state.environments[&m_env_id];
                let h = m_env.hosts.iter().find(|x| x.id == m_host_id).unwrap();
                let ssh_svc = h.services.iter().find(|s| s.port == 22);
                let is_open = ssh_svc.is_some()
                    && effective_port_state(m_env, h, 22, Protocol::Tcp) == PortState::Open;
                (
                    m_env.attacker_ip.clone(),
                    h.ip.clone(),
                    h.fqdn.clone(),
                    ssh_svc.map(|s| s.banner.clone()).unwrap_or_default(),
                    is_open,
                )
            };
            if !open {
                return Some(err(
                    format!("ssh: connect to host {host_ip} port 22: Connection refused or filtered"),
                    255,
                ));
            }
            emit_soc_event(
                state,
                SocEventInput {
                    env_id: m_env_id,
                    source_ip: m_attacker_ip.clone(),
                    dest_ip: host_ip.clone(),
                    dest_port: Some(22),
                    protocol: "SSH",
                    host_id: m_host_id,
                    category: SocCategory::Auth,
                    event_type: "SSH_BRUTE_FORCE",
                    severity: Severity::Medium,
                    summary: format!("Simulated SSH auth attempt for user \"{user_part}\" on {host_fqdn}"),
                    raw_log: format!(
                        "sshd: Failed password for {user_part} from {m_attacker_ip} port 50214 ssh2 (sandbox demo)"
                    ),
                    suspicious: true,
                },
            );
            push_attack_stage(
                state,
                m_env_id,
                AttackStage::Service,
                "SSH Authentication Probe",
                &format!("ssh {user_part}@{host_part}"),
                &host_fqdn,
                "TCP port 22 is reachable; simulated server responded with its banner and rejected the unauthenticated session.",
                &format!("AUTH_FAILURE / SSH_BRUTE_FORCE event recorded in SIEM for {host_fqdn}."),
                "Disable password auth, restrict SSH by source IP/jump host, and enforce MFA/keys.",
                Severity::Medium,
                false,
            );
            Some(err(
                [
                    format!("[Simulated SSH] Connecting to {host_fqdn} ({host_ip}):22..."),
                    format!("Banner: {banner}"),
                    format!("{user_part}@{host_fqdn}: Permission denied (publickey,password) — sandbox never stores real SSH sessions."),
                    "[SOC Telemetry] Auth failure logged for analyst inspection.".into(),
                ]
                .join("\n"),
                255,
            ))
        }
        _ => None,
    }
}

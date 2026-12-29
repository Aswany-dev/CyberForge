use crate::types::{
    DifficultyLevel, EnvironmentId, FirewallAction, FirewallProtocol, FirewallRule, PortState,
    Protocol, SimulationState, VirtualEnvironment, VirtualHost,
};

const SIM_SUBNET_PREFIXES: [&str; 5] = [
    "10.42.0.",
    "10.88.0.",
    "10.55.0.",
    "192.168.100.",
    "127.0.0.",
];

pub fn extract_host_from_target(raw_target: &str) -> String {
    let mut s = raw_target.trim().to_string();
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("https://") {
        s = s[8..].to_string();
    } else if lower.starts_with("http://") {
        s = s[7..].to_string();
    } else if lower.starts_with("ftp://") {
        s = s[6..].to_string();
    }
    let s = s.split('/').next().unwrap_or("");
    let s = s.split('?').next().unwrap_or("");
    let s = s.split(':').next().unwrap_or("");
    s.to_ascii_lowercase().trim().to_string()
}

/// Strictly permits ONLY synthetic `.sim` domains, `localhost`, and designated isolated subnets.
pub fn is_simulated_target(raw_target: &str) -> bool {
    let trimmed = raw_target.trim();
    let mut s = trimmed;
    let lower_full = trimmed.to_ascii_lowercase();
    if lower_full.starts_with("https://") {
        s = &trimmed[8..];
    } else if lower_full.starts_with("http://") {
        s = &trimmed[7..];
    } else if lower_full.starts_with("ftp://") {
        s = &trimmed[6..];
    }
    let cleaned = s
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        return false;
    }
    if cleaned == "localhost" {
        return true;
    }
    if cleaned.ends_with(".sim") {
        return true;
    }
    if SIM_SUBNET_PREFIXES.iter().any(|p| cleaned.starts_with(p)) {
        return true;
    }
    let base_ip = cleaned.split('/').next().unwrap_or("");
    SIM_SUBNET_PREFIXES.iter().any(|p| base_ip.starts_with(p))
}

pub fn find_host_in_env<'a>(env: &'a VirtualEnvironment, target: &str) -> Option<&'a VirtualHost> {
    let clean = extract_host_from_target(target);
    env.hosts.iter().find(|h| {
        h.ip == clean
            || h.hostname.to_ascii_lowercase() == clean
            || h.fqdn.to_ascii_lowercase() == clean
            || h.id.to_ascii_lowercase() == clean
    })
}

pub fn find_host_across_envs(
    state: &SimulationState,
    target: &str,
) -> Option<(EnvironmentId, String)> {
    let active_id = state.active_env_id;
    if let Some(active_env) = state.environments.get(&active_id) {
        if let Some(h) = find_host_in_env(active_env, target) {
            return Some((active_id, h.id.clone()));
        }
    }
    for (env_id, env) in &state.environments {
        if let Some(h) = find_host_in_env(env, target) {
            return Some((*env_id, h.id.clone()));
        }
    }
    None
}

fn ip_matches_rule(ip: &str, pattern: &str) -> bool {
    let pat = pattern.trim().to_ascii_lowercase();
    if pat == "any" || pat == "*" {
        return true;
    }
    if pat == ip.to_ascii_lowercase() {
        return true;
    }
    if let Some(base) = pat.strip_suffix("/24") {
        let octets: Vec<&str> = base.split('.').collect();
        if octets.len() >= 3 {
            let prefix = format!("{}.{}.{}.", octets[0], octets[1], octets[2]);
            return ip.starts_with(&prefix);
        }
    }
    false
}

fn port_matches_rule(port: Option<u16>, rule_port: &str) -> bool {
    let pat = rule_port.trim().to_ascii_lowercase();
    if pat == "any" || pat == "*" {
        return true;
    }
    let Some(port) = port else {
        return false;
    };
    pat.split(',').map(str::trim).any(|p| {
        if let Some((a, b)) = p.split_once('-') {
            if let (Ok(lo), Ok(hi)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                return port >= lo && port <= hi;
            }
            return false;
        }
        p.parse::<u16>().ok() == Some(port)
    })
}

pub fn evaluate_firewall<'a>(
    rules: &'a [FirewallRule],
    src_ip: &str,
    dst_ip: &str,
    port: Option<u16>,
    protocol: FirewallProtocol,
) -> (FirewallAction, Option<&'a FirewallRule>) {
    let mut enabled: Vec<&FirewallRule> = rules.iter().filter(|r| r.enabled).collect();
    enabled.sort_by_key(|r| r.order);
    for rule in enabled {
        if rule.protocol != FirewallProtocol::Any && rule.protocol != protocol {
            continue;
        }
        if !ip_matches_rule(src_ip, &rule.src) {
            continue;
        }
        if !ip_matches_rule(dst_ip, &rule.dst) {
            continue;
        }
        if !port_matches_rule(port, &rule.port) {
            continue;
        }
        return (rule.action, Some(rule));
    }
    (FirewallAction::Allow, None)
}

pub fn effective_port_state(
    env: &VirtualEnvironment,
    host: &VirtualHost,
    port: u16,
    protocol: Protocol,
) -> PortState {
    let Some(svc) = host
        .services
        .iter()
        .find(|s| s.port == port && s.protocol == protocol)
    else {
        return PortState::Closed;
    };
    if svc.state == PortState::Closed {
        return PortState::Closed;
    }
    let fw_proto = match protocol {
        Protocol::Tcp => FirewallProtocol::Tcp,
        Protocol::Udp => FirewallProtocol::Udp,
    };
    let (action, _) = evaluate_firewall(&env.firewall_rules, &env.attacker_ip, &host.ip, Some(port), fw_proto);
    if action == FirewallAction::Deny {
        PortState::Filtered
    } else {
        svc.state
    }
}

pub fn mark_host_discovered(state: &mut SimulationState, env_id: EnvironmentId, host_id: &str) -> bool {
    let was_new = if let Some(env) = state.environments.get_mut(&env_id) {
        if let Some(host) = env.hosts.iter_mut().find(|h| h.id == host_id) {
            let prev = !host.discovered;
            host.discovered = true;
            prev
        } else {
            return false;
        }
    } else {
        return false;
    };
    let list = state.discovered_hosts_by_env.entry(env_id).or_default();
    if !list.iter().any(|x| x == host_id) {
        list.push(host_id.to_string());
    }
    was_new
}

pub fn expand_cidr_24(cidr_or_ip: &str, env: &VirtualEnvironment) -> Vec<String> {
    let clean = extract_host_from_target(cidr_or_ip);
    if cidr_or_ip.contains("/24") {
        let parts: Vec<&str> = clean.split('.').collect();
        if parts.len() >= 3 {
            let prefix = format!("{}.{}.{}.", parts[0], parts[1], parts[2]);
            return env
                .hosts
                .iter()
                .filter(|h| h.ip.starts_with(&prefix))
                .map(|h| h.id.clone())
                .collect();
        }
    }
    find_host_in_env(env, &clean)
        .map(|h| vec![h.id.clone()])
        .unwrap_or_default()
}

pub fn apply_environment_difficulty(env: &mut VirtualEnvironment, difficulty: DifficultyLevel) {
    env.difficulty = difficulty;
    match difficulty {
        DifficultyLevel::Beginner => {
            env.sqli_patched = false;
            env.idor_patched = false;
            env.xss_patched = false;
            env.csrf_patched = false;
            env.dev_endpoint_disabled = false;
            env.mfa_enabled = false;
            env.password_policy_strong = false;
            env.security_headers.csp = false;
            env.security_headers.hsts = false;
            env.security_headers.x_frame_options = false;
            env.security_headers.x_content_type_options = false;
            env.security_headers.referrer_policy = false;
        }
        DifficultyLevel::Standard => {
            env.security_headers.x_content_type_options = false;
            env.security_headers.csp = false;
            env.mfa_enabled = false;
        }
        DifficultyLevel::Hardened => {
            env.security_headers.csp = true;
            env.security_headers.hsts = true;
            env.security_headers.x_frame_options = true;
            env.security_headers.x_content_type_options = true;
            env.security_headers.referrer_policy = true;
            env.mfa_enabled = true;
            env.password_policy_strong = true;
            env.dev_endpoint_disabled = true;
            env.xss_patched = true;
            env.csrf_patched = true;
        }
    }
}

pub struct DnsRecord {
    pub fqdn: String,
    pub ip: String,
    pub record_type: &'static str,
    pub ttl: u32,
    pub zone: String,
}

pub fn resolve_dns(state: &SimulationState, query: &str) -> Option<DnsRecord> {
    let clean = extract_host_from_target(query);
    if let Some((env_id, host_id)) = find_host_across_envs(state, &clean) {
        let env = state.environments.get(&env_id)?;
        let host = env.hosts.iter().find(|h| h.id == host_id)?;
        return Some(DnsRecord {
            fqdn: host.fqdn.clone(),
            ip: host.ip.clone(),
            record_type: "A",
            ttl: 300,
            zone: env.domain.clone(),
        });
    }
    match clean.as_str() {
        "meridian.sim" => Some(DnsRecord {
            fqdn: "meridian.sim".into(),
            ip: "10.42.0.15".into(),
            record_type: "A",
            ttl: 300,
            zone: "meridian.sim".into(),
        }),
        "nexbank.sim" => Some(DnsRecord {
            fqdn: "nexbank.sim".into(),
            ip: "10.88.0.10".into(),
            record_type: "A",
            ttl: 300,
            zone: "nexbank.sim".into(),
        }),
        "vulnshop.sim" => Some(DnsRecord {
            fqdn: "vulnshop.sim".into(),
            ip: "10.55.0.10".into(),
            record_type: "A",
            ttl: 300,
            zone: "vulnshop.sim".into(),
        }),
        "homenet.sim" => Some(DnsRecord {
            fqdn: "homenet.sim".into(),
            ip: "192.168.100.1".into(),
            record_type: "A",
            ttl: 300,
            zone: "homenet.sim".into(),
        }),
        _ => None,
    }
}

pub fn format_whois(domain: &str) -> String {
    let clean = extract_host_from_target(domain);
    let (name, net, ns) = if clean.contains("nexbank") {
        (
            "NexBank Virtual Banking (Synthetic Training Org)",
            "10.88.0.0/24",
            "ns1.nexbank.sim",
        )
    } else if clean.contains("vulnshop") {
        (
            "VulnShop Web Application Lab (Synthetic)",
            "10.55.0.0/24",
            "ns1.vulnshop.sim",
        )
    } else if clean.contains("homenet") {
        (
            "Personal Device Training Network (Synthetic)",
            "192.168.100.0/24",
            "router-home.sim",
        )
    } else {
        (
            "Meridian Tech Corp (Synthetic Training Org)",
            "10.42.0.0/24",
            "dc01.meridian.sim",
        )
    };
    [
        format!("Domain Name: {}", clean.to_ascii_uppercase()),
        "Registry Status: SIMULATED-INTERNAL-ONLY".to_string(),
        format!("Registrant Organization: {name}"),
        format!("Allocated Virtual Range: {net}"),
        format!("Name Server: {ns}"),
        "Notice: Offline synthetic WHOIS record managed by CyberForge.".to_string(),
    ]
    .join("\n")
}

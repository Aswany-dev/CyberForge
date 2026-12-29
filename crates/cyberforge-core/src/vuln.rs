use crate::common::{iso_now, make_id};
use crate::events::{emit_soc_event, SocEventInput};
use crate::types::{
    AttackStage, AttackStageEvent, EnvironmentId, FirewallAction, FirewallDirection,
    FirewallProtocol, FirewallRule, HostStatus, PortState, RemediationResult, Severity,
    SimulationState, SocCategory, VulnStatus,
};

pub fn discover_vulnerability(state: &mut SimulationState, vuln_id: &str) {
    if let Some(v) = state.vulnerabilities.iter_mut().find(|x| x.id == vuln_id) {
        if v.status == VulnStatus::Open {
            v.status = VulnStatus::Discovered;
            v.discovered_at = Some(iso_now());
        }
    }
}

pub fn validate_vulnerability(state: &mut SimulationState, vuln_id: &str) {
    if let Some(v) = state.vulnerabilities.iter_mut().find(|x| x.id == vuln_id) {
        if v.status != VulnStatus::Remediated {
            v.status = VulnStatus::Validated;
            if v.discovered_at.is_none() {
                v.discovered_at = Some(iso_now());
            }
        }
    }
}

pub fn remediate_vulnerability(state: &mut SimulationState, vuln_id: &str) -> RemediationResult {
    let Some(idx) = state.vulnerabilities.iter().position(|x| x.id == vuln_id) else {
        return RemediationResult {
            ok: false,
            vuln: None,
            summary: "Vulnerability not found.".to_string(),
        };
    };

    if state.vulnerabilities[idx].status == VulnStatus::Remediated {
        let v = state.vulnerabilities[idx].clone();
        return RemediationResult {
            ok: true,
            vuln: Some(v),
            summary: "Already remediated.".to_string(),
        };
    }

    let now = iso_now();
    state.vulnerabilities[idx].status = VulnStatus::Remediated;
    state.vulnerabilities[idx].remediated_at = Some(now.clone());

    let v = state.vulnerabilities[idx].clone();
    let env_id = v.env_id;
    let host_id = v.host_id.clone();
    let action_id = v.remediation_action_id.clone();

    let mut attacker_ip = String::new();
    let mut env_subnet = String::new();
    let mut host_ip = None;
    let mut host_fqdn = None;

    if let Some(env) = state.environments.get_mut(&env_id) {
        attacker_ip = env.attacker_ip.clone();
        env_subnet = env.subnet.clone();

        match action_id.as_str() {
            "patch_sqli" => env.sqli_patched = true,
            "patch_idor" => env.idor_patched = true,
            "patch_xss" => env.xss_patched = true,
            "patch_csrf" => env.csrf_patched = true,
            "enable_security_headers" => {
                env.security_headers.csp = true;
                env.security_headers.hsts = true;
                env.security_headers.x_frame_options = true;
                env.security_headers.x_content_type_options = true;
                env.security_headers.referrer_policy = true;
            }
            "disable_dev_endpoints" => env.dev_endpoint_disabled = true,
            "enable_mfa" => {
                env.mfa_enabled = true;
                for c in &mut state.databases.nexbank.customers {
                    c.mfa_enabled = true;
                }
            }
            "harden_passwords" => {
                env.password_policy_strong = true;
                env.mfa_enabled = true;
                for c in &mut state.databases.nexbank.customers {
                    c.hash_algo = "bcrypt-sim".into();
                    c.mfa_enabled = true;
                    c.password_hash = format!("$2b$12$SYNT.remediated.{}", c.id);
                }
                for h in state.hashes.iter_mut().filter(|x| x.env_id == env_id) {
                    h.algorithm = "bcrypt-sim".into();
                    h.salted = true;
                    h.hash = format!("$2b$12$SYNT.upgraded.{}", h.account);
                    h.policy_note = "Remediated to salted adaptive bcrypt hash.".into();
                }
            }
            "disable_anon_ftp" => {
                env.anon_ftp_disabled = true;
                if let Some(host) = env.hosts.iter_mut().find(|h| h.id == host_id) {
                    if let Some(ftp) = host.services.iter_mut().find(|s| s.port == 21) {
                        ftp.state = PortState::Closed;
                    }
                }
                insert_top_rule(env, "any", "10.42.0.20", "21", "Auto-added remediation: block anonymous FTP");
            }
            "restrict_corp_db" => {
                insert_top_rule(env, "10.42.0.5", "10.42.0.25", "5432", "Remediation: restrict PostgreSQL 5432 to web01 only");
            }
            "restrict_nexbank_db" => {
                insert_top_rule(env, "10.88.0.5", "10.88.0.30", "3306", "Remediation: block direct MySQL access on customer DB");
            }
            "change_default_creds" => env.default_creds_changed = true,
            "harden_wifi" => {
                for ap in &mut env.wireless_aps {
                    if ap.encryption != "WPA3-SAE" && ap.encryption != "WPA2-CCMP" {
                        ap.encryption = "WPA3-SAE".into();
                    }
                    ap.wps_enabled = false;
                    ap.remediated = true;
                    ap.security_notes = "Hardened with strong encryption and WPS disabled.".into();
                }
                for other in state.vulnerabilities.iter_mut().filter(|x| {
                    x.env_id == EnvironmentId::Homenet && x.remediation_action_id == "harden_wifi"
                }) {
                    other.status = VulnStatus::Remediated;
                    other.remediated_at = Some(now.clone());
                }
            }
            "disable_iot_telnet" => {
                if let Some(host) = env.hosts.iter_mut().find(|h| h.id == host_id) {
                    if let Some(telnet) = host.services.iter_mut().find(|s| s.port == 23) {
                        telnet.state = PortState::Closed;
                    }
                }
                insert_top_rule(env, "any", "192.168.100.20", "23", "Remediation: block cleartext Telnet on IoT camera");
            }
            "harden_mqtt" => {
                if let Some(host) = env.hosts.iter_mut().find(|h| h.id == host_id) {
                    if let Some(mqtt) = host.services.iter_mut().find(|s| s.port == 1883) {
                        mqtt.port = 8883;
                        mqtt.service = "mqtts".into();
                        mqtt.encrypted = true;
                        mqtt.version = "Mosquitto 2.0 (TLS)".into();
                    }
                }
            }
            _ => {}
        }

        if let Some(host) = env.hosts.iter().find(|h| h.id == host_id) {
            host_ip = Some(host.ip.clone());
            host_fqdn = Some(host.fqdn.clone());
        }
    }

    let remaining_statuses: Vec<Severity> = state
        .vulnerabilities
        .iter()
        .filter(|x| x.env_id == env_id && x.host_id == host_id && x.status != VulnStatus::Remediated)
        .map(|x| x.severity)
        .collect();
    if let Some(env) = state.environments.get_mut(&env_id) {
        if let Some(host) = env.hosts.iter_mut().find(|h| h.id == host_id) {
            host.security_status = if remaining_statuses.is_empty() {
                HostStatus::Secure
            } else if remaining_statuses
                .iter()
                .any(|s| *s == Severity::Critical || *s == Severity::High)
            {
                HostStatus::Vulnerable
            } else {
                HostStatus::Warning
            };
        }
    }

    let target_label = host_fqdn.unwrap_or_else(|| host_id.clone());
    emit_soc_event(
        state,
        SocEventInput {
            env_id,
            source_ip: attacker_ip,
            dest_ip: host_ip.unwrap_or(env_subnet),
            dest_port: None,
            protocol: "SYSTEM",
            host_id: host_id.clone(),
            category: SocCategory::Defense,
            event_type: "VULN_REMEDIATED",
            severity: Severity::Info,
            summary: format!("Remediated: {}", v.title),
            raw_log: format!(
                "PATCH_APPLIED vuln={} host={} cwe={} action={}",
                v.id, target_label, v.cwe, action_id
            ),
            suspicious: false,
        },
    );

    state.attack_chain.push(AttackStageEvent {
        id: make_id("atk"),
        env_id,
        timestamp: now,
        stage: AttackStage::SocDetection,
        label: format!("Control Hardened: {}", v.title),
        command_or_action: format!("Remediate {}", v.id),
        target_host: target_label,
        why_it_worked: "Defensive engineering closed the underlying weakness or restricted exposure.".into(),
        evidence_created: format!("Audit record PATCH_APPLIED for {}", v.cwe),
        how_to_prevent: v
            .remediation_steps
            .first()
            .cloned()
            .unwrap_or_else(|| "Maintain hardened baselines.".into()),
        severity: Severity::Info,
        blocked: Some(true),
    });

    RemediationResult {
        ok: true,
        summary: format!("Remediated {}. Virtual controls updated immediately.", v.title),
        vuln: Some(v),
    }
}

fn insert_top_rule(
    env: &mut crate::types::VirtualEnvironment,
    src: &str,
    dst: &str,
    port: &str,
    comment: &str,
) {
    env.firewall_rules.insert(
        0,
        FirewallRule {
            id: make_id("fw"),
            env_id: env.id,
            order: 0,
            enabled: true,
            action: FirewallAction::Deny,
            direction: FirewallDirection::Inbound,
            src: src.into(),
            dst: dst.into(),
            port: port.into(),
            protocol: FirewallProtocol::Tcp,
            comment: comment.into(),
        },
    );
    for (idx, r) in env.firewall_rules.iter_mut().enumerate() {
        r.order = idx + 1;
    }
}

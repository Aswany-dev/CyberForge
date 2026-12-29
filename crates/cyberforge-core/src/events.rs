use crate::common::{iso_now, make_id};
use crate::types::{
    AttackStage, AttackStageEvent, DetectionRule, EnvironmentId, Severity, SimulationState,
    SocAlert, SocCategory, SocEvent,
};

pub fn create_default_detection_rules() -> Vec<DetectionRule> {
    vec![
        DetectionRule {
            id: "rule-port-scan".into(),
            name: "Network Port Scan / Host Sweep".into(),
            category: SocCategory::Network,
            severity: Severity::Medium,
            enabled: true,
            description: "Detects active TCP/UDP port sweeps or ICMP discovery bursts from a single source IP.".into(),
            match_event_types: vec!["PORT_SCAN".into(), "HOST_SWEEP".into()],
            threshold: 1,
            trigger_count: 0,
        },
        DetectionRule {
            id: "rule-auth-fail".into(),
            name: "Repeated Authentication Failures".into(),
            category: SocCategory::Auth,
            severity: Severity::High,
            enabled: true,
            description: "Flags failed login attempts or SSH brute-force activity against accounts.".into(),
            match_event_types: vec!["AUTH_FAILURE".into(), "SSH_BRUTE_FORCE".into()],
            threshold: 1,
            trigger_count: 0,
        },
        DetectionRule {
            id: "rule-sqli".into(),
            name: "SQL Injection Pattern Detected".into(),
            category: SocCategory::Database,
            severity: Severity::Critical,
            enabled: true,
            description: "Matches tautology, UNION SELECT, or SQLMap probes in HTTP query parameters and forms.".into(),
            match_event_types: vec!["SQL_INJECTION_ATTEMPT".into(), "SQL_INJECTION_SUCCESS".into()],
            threshold: 1,
            trigger_count: 0,
        },
        DetectionRule {
            id: "rule-dir-enum".into(),
            name: "Web Directory Brute-Force Burst".into(),
            category: SocCategory::Web,
            severity: Severity::Medium,
            enabled: true,
            description: "Detects automated directory enumeration tools such as gobuster or nikto scanning web paths.".into(),
            match_event_types: vec!["DIR_ENUMERATION".into(), "VULN_SCAN".into()],
            threshold: 1,
            trigger_count: 0,
        },
        DetectionRule {
            id: "rule-idor".into(),
            name: "IDOR Unauthorized Object Access".into(),
            category: SocCategory::Web,
            severity: Severity::High,
            enabled: true,
            description: "Detects cross-account numeric identifier probes on REST API endpoints.".into(),
            match_event_types: vec!["IDOR_ACCESS".into(), "ACCESS_CONTROL_VIOLATION".into()],
            threshold: 1,
            trigger_count: 0,
        },
        DetectionRule {
            id: "rule-xss".into(),
            name: "Cross-Site Scripting Payload".into(),
            category: SocCategory::Web,
            severity: Severity::High,
            enabled: true,
            description: "Flags script tags or event-handler payloads submitted to search or review forms.".into(),
            match_event_types: vec!["XSS_ATTEMPT".into()],
            threshold: 1,
            trigger_count: 0,
        },
        DetectionRule {
            id: "rule-dev-endpoint".into(),
            name: "Exposed Dev / Backup Endpoint Access".into(),
            category: SocCategory::Web,
            severity: Severity::High,
            enabled: true,
            description: "Alerts when sensitive development, debug, or backup directories are requested.".into(),
            match_event_types: vec!["DEV_ENDPOINT_ACCESS".into()],
            threshold: 1,
            trigger_count: 0,
        },
        DetectionRule {
            id: "rule-db-probe".into(),
            name: "Direct Database Port Probe".into(),
            category: SocCategory::Database,
            severity: Severity::High,
            enabled: true,
            description: "Flags unauthorized workstations probing TCP 3306 or 5432 directly.".into(),
            match_event_types: vec!["DB_PORT_PROBE".into()],
            threshold: 1,
            trigger_count: 0,
        },
        DetectionRule {
            id: "rule-perm-mod".into(),
            name: "Suspicious File / Permission Change".into(),
            category: SocCategory::Filesystem,
            severity: Severity::Medium,
            enabled: true,
            description: "Detects broad chmod/chown modifications or hidden staging files under /tmp.".into(),
            match_event_types: vec!["PERMISSION_CHANGE".into(), "FILE_MODIFICATION".into()],
            threshold: 1,
            trigger_count: 0,
        },
        DetectionRule {
            id: "rule-cleartext".into(),
            name: "Cleartext Protocol / Wireless Weakness".into(),
            category: SocCategory::Wireless,
            severity: Severity::Medium,
            enabled: true,
            description: "Alerts on anonymous FTP, Telnet, WEP/Open wireless discovery, or unencrypted MQTT traffic.".into(),
            match_event_types: vec!["CLEARTEXT_ACCESS".into(), "WIRELESS_AUDIT".into()],
            threshold: 1,
            trigger_count: 0,
        },
        DetectionRule {
            id: "rule-tamper".into(),
            name: "Evidence Preservation & Tampering Check".into(),
            category: SocCategory::Forensics,
            severity: Severity::Critical,
            enabled: true,
            description: "Tracks deletion attempts against logs or forensic evidence integrity checks.".into(),
            match_event_types: vec!["EVIDENCE_TAMPERING".into(), "LOG_DELETION".into()],
            threshold: 1,
            trigger_count: 0,
        },
    ]
}

pub struct SocEventInput {
    pub env_id: EnvironmentId,
    pub source_ip: String,
    pub dest_ip: String,
    pub dest_port: Option<u16>,
    pub protocol: &'static str,
    pub host_id: String,
    pub category: SocCategory,
    pub event_type: &'static str,
    pub severity: Severity,
    pub summary: String,
    pub raw_log: String,
    pub suspicious: bool,
}

pub fn emit_soc_event(state: &mut SimulationState, input: SocEventInput) {
    let ts = iso_now();
    let event_id = make_id("evt");
    let mut matched_rule_id = None;

    if input.suspicious {
        if let Some(matched) = state.detection_rules.iter_mut().find(|r| {
            r.enabled && r.match_event_types.iter().any(|t| t == input.event_type)
        }) {
            matched_rule_id = Some(matched.id.clone());
            matched.trigger_count += 1;
            let rule_id = matched.id.clone();
            let rule_name = matched.name.clone();

            if let Some(existing) = state.soc_alerts.iter_mut().find(|a| {
                a.env_id == input.env_id
                    && a.rule_id == rule_id
                    && a.target_host_id == input.host_id
                    && a.status == crate::types::AlertStatus::New
            }) {
                existing.count += 1;
                existing.event_ids.push(event_id.clone());
                existing.updated_at = ts.clone();
            } else {
                let (why, action) = alert_guidance(input.event_type);
                state.soc_alerts.insert(
                    0,
                    SocAlert {
                        id: make_id("alt"),
                        env_id: input.env_id,
                        rule_id,
                        rule_name: rule_name.clone(),
                        severity: input.severity,
                        status: crate::types::AlertStatus::New,
                        title: format!("{rule_name} ({})", input.dest_ip),
                        why_suspicious: why.to_string(),
                        recommended_action: action.to_string(),
                        source_ip: input.source_ip.clone(),
                        target_host_id: input.host_id.clone(),
                        created_at: ts.clone(),
                        updated_at: ts.clone(),
                        event_ids: vec![event_id.clone()],
                        count: 1,
                        analyst_note: None,
                    },
                );
                if state.soc_alerts.len() > 80 {
                    state.soc_alerts.truncate(80);
                }
            }
        }
    }

    state.soc_events.insert(
        0,
        SocEvent {
            id: event_id,
            env_id: input.env_id,
            timestamp: ts,
            source_ip: input.source_ip,
            dest_ip: input.dest_ip,
            dest_port: input.dest_port,
            protocol: input.protocol.to_string(),
            host_id: input.host_id,
            category: input.category,
            event_type: input.event_type.to_string(),
            severity: input.severity,
            summary: input.summary,
            raw_log: input.raw_log,
            suspicious: input.suspicious,
            matched_rule_id,
        },
    );
    if state.soc_events.len() > 200 {
        state.soc_events.truncate(200);
    }
}

#[allow(clippy::too_many_arguments)]
pub fn push_attack_stage(
    state: &mut SimulationState,
    env_id: EnvironmentId,
    stage: AttackStage,
    label: &str,
    command_or_action: &str,
    target_host: &str,
    why_it_worked: &str,
    evidence_created: &str,
    how_to_prevent: &str,
    severity: Severity,
    blocked: bool,
) {
    state.attack_chain.push(AttackStageEvent {
        id: make_id("atk"),
        env_id,
        timestamp: iso_now(),
        stage,
        label: label.to_string(),
        command_or_action: command_or_action.to_string(),
        target_host: target_host.to_string(),
        why_it_worked: why_it_worked.to_string(),
        evidence_created: evidence_created.to_string(),
        how_to_prevent: how_to_prevent.to_string(),
        severity,
        blocked: Some(blocked),
    });
    if state.attack_chain.len() > 60 {
        let excess = state.attack_chain.len() - 60;
        state.attack_chain.drain(0..excess);
    }
}

fn alert_guidance(event_type: &str) -> (&'static str, &'static str) {
    match event_type {
        "PORT_SCAN" | "HOST_SWEEP" => (
            "Multiple ports or hosts were probed sequentially from a single source IP, matching reconnaissance signatures.",
            "Verify whether the source IP is an authorized scanner; apply segmentation and rate limiting if unauthorized.",
        ),
        "SQL_INJECTION_ATTEMPT" | "SQL_INJECTION_SUCCESS" => (
            "Input contained SQL syntax operators (quotes, OR tautologies, or UNION SELECT) indicating query manipulation.",
            "Switch immediately to parameterized queries, revoke excessive DB privileges, and audit affected synthetic records.",
        ),
        "AUTH_FAILURE" | "SSH_BRUTE_FORCE" => (
            "Repeated invalid authentication attempts suggest password guessing or automated credential testing.",
            "Enable account lockout/rate limiting, enforce MFA, and disable password-based SSH logins.",
        ),
        "DIR_ENUMERATION" | "VULN_SCAN" => (
            "High frequency of requests to uncommon paths (/admin, /backup, .env) matches automated web scanners.",
            "Remove exposed backup/debug files from web root and monitor WAF/rate-limit thresholds.",
        ),
        "IDOR_ACCESS" => (
            "Sequential account/user IDs were accessed without matching session ownership verification.",
            "Implement strict server-side object authorization checks for every API endpoint.",
        ),
        "XSS_ATTEMPT" => (
            "HTML/script tokens were submitted inside user input fields capable of triggering client-side script execution.",
            "Apply contextual HTML encoding, set HttpOnly cookies, and enforce a Content-Security-Policy.",
        ),
        "DEV_ENDPOINT_ACCESS" => (
            "Diagnostic or backup endpoint returned internal environment metadata that should never be exposed.",
            "Disable debug routes in production and gate internal endpoints behind authenticated ACLs.",
        ),
        "DB_PORT_PROBE" => (
            "A non-application workstation opened a connection probe directly to a database service port (3306/5432).",
            "Restrict database firewall rules so only authorized application servers can reach DB ports.",
        ),
        "PERMISSION_CHANGE" | "FILE_MODIFICATION" => (
            "World-writable/executable permission shifts or hidden temp files often appear during misconfiguration or staging.",
            "Review file integrity logs, restore least-privilege permissions, and inspect process trees.",
        ),
        _ => (
            "Observed event deviated from normal baseline security posture.",
            "Investigate raw log entries, correlate source IP activity, and document findings.",
        ),
    }
}

pub fn create_initial_soc_telemetry() -> (Vec<SocEvent>, Vec<SocAlert>) {
    let ts = iso_now();
    let events = vec![
        SocEvent {
            id: "evt-seed-1".into(),
            env_id: EnvironmentId::Corporate,
            timestamp: ts.clone(),
            source_ip: "10.42.0.30".into(),
            dest_ip: "10.42.0.15".into(),
            dest_port: Some(22),
            protocol: "SSH".into(),
            host_id: "corp-web".into(),
            category: SocCategory::Auth,
            event_type: "SSH_BRUTE_FORCE".into(),
            severity: Severity::High,
            summary: "4 failed SSH login attempts from ws-alice (10.42.0.30) to web01".into(),
            raw_log: "sshd[1821]: Failed password for invalid user admin from 10.42.0.30 port 49112 ssh2 (repeated 4x)".into(),
            suspicious: true,
            matched_rule_id: Some("rule-auth-fail".into()),
        },
        SocEvent {
            id: "evt-seed-2".into(),
            env_id: EnvironmentId::Corporate,
            timestamp: ts.clone(),
            source_ip: "10.42.0.30".into(),
            dest_ip: "10.42.0.20".into(),
            dest_port: Some(21),
            protocol: "FTP".into(),
            host_id: "corp-files".into(),
            category: SocCategory::Network,
            event_type: "CLEARTEXT_ACCESS".into(),
            severity: Severity::Medium,
            summary: "Anonymous FTP session opened to files01.meridian.sim".into(),
            raw_log: "vsftpd[904]: OK LOGIN: Client \"10.42.0.30\" anon password \"guest@\"".into(),
            suspicious: true,
            matched_rule_id: Some("rule-cleartext".into()),
        },
        SocEvent {
            id: "evt-seed-3".into(),
            env_id: EnvironmentId::Nexbank,
            timestamp: ts.clone(),
            source_ip: "10.88.0.10".into(),
            dest_ip: "10.88.0.30".into(),
            dest_port: Some(3306),
            protocol: "MYSQL".into(),
            host_id: "nb-db-cust".into(),
            category: SocCategory::Database,
            event_type: "SYSTEM_AUDIT".into(),
            severity: Severity::Info,
            summary: "Scheduled synthetic ledger integrity check completed".into(),
            raw_log: "nexbank-audit: ledger_checksum=OK records=6 mode=training".into(),
            suspicious: false,
            matched_rule_id: None,
        },
    ];

    let alerts = vec![
        SocAlert {
            id: "alt-seed-1".into(),
            env_id: EnvironmentId::Corporate,
            rule_id: "rule-auth-fail".into(),
            rule_name: "Repeated Authentication Failures".into(),
            severity: Severity::High,
            status: crate::types::AlertStatus::New,
            title: "Repeated Authentication Failures (10.42.0.15)".into(),
            why_suspicious: "Multiple failed SSH login attempts originated from workstation ws-alice targeting web01.".into(),
            recommended_action: "Inspect /var/log/auth.log, investigate ws-alice in Digital Forensics, and disable password SSH auth.".into(),
            source_ip: "10.42.0.30".into(),
            target_host_id: "corp-web".into(),
            created_at: ts.clone(),
            updated_at: ts.clone(),
            event_ids: vec!["evt-seed-1".into()],
            count: 4,
            analyst_note: None,
        },
        SocAlert {
            id: "alt-seed-2".into(),
            env_id: EnvironmentId::Corporate,
            rule_id: "rule-cleartext".into(),
            rule_name: "Cleartext Protocol / Wireless Weakness".into(),
            severity: Severity::Medium,
            status: crate::types::AlertStatus::New,
            title: "Anonymous FTP Session (10.42.0.20)".into(),
            why_suspicious: "Cleartext FTP access allows unencrypted file staging and anonymous browsing.".into(),
            recommended_action: "Disable anonymous FTP and migrate file transfers to SFTP.".into(),
            source_ip: "10.42.0.30".into(),
            target_host_id: "corp-files".into(),
            created_at: ts.clone(),
            updated_at: ts,
            event_ids: vec!["evt-seed-2".into()],
            count: 1,
            analyst_note: None,
        },
    ];

    (events, alerts)
}

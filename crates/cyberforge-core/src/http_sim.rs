use regex::Regex;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::LazyLock;

use crate::common::{iso_now, make_id};
use crate::events::{emit_soc_event, push_attack_stage, SocEventInput};
use crate::network::{find_host_across_envs, mark_host_discovered};
use crate::sql_sim::looks_like_sqli;
use crate::types::{
    AttackStage, CapturedTrafficEntry, EnvironmentId, Severity, SimulationState, SocCategory,
};
use crate::vuln::discover_vulnerability;

pub struct SimHttpRequest<'a> {
    pub method: &'a str,
    pub url: &'a str,
    pub source_ip: Option<&'a str>,
    pub request_headers: Option<BTreeMap<String, String>>,
    pub request_body: Option<String>,
    pub record_traffic: bool,
}

pub struct SimHttpResponse {
    pub status: u16,
    pub status_text: &'static str,
    pub headers: BTreeMap<String, String>,
    pub body: String,
    pub flags: Vec<String>,
    pub env_id: EnvironmentId,
    pub host_id: String,
}

fn percent_decode(input: &str) -> String {
    let input = input.replace('+', " ");
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn simulate_http_request(state: &mut SimulationState, opts: SimHttpRequest<'_>) -> SimHttpResponse {
    static RE_NB_ACCT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^/api/v1/accounts/(\d+)").unwrap());
    static RE_VS_USER: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^/api/users/(\d+)").unwrap());

    let lower_url = opts.url.to_ascii_lowercase();
    let normalized_url = if lower_url.starts_with("http://") || lower_url.starts_with("https://") {
        opts.url.to_string()
    } else {
        format!("http://{}", opts.url)
    };
    let without_proto = if normalized_url.to_ascii_lowercase().starts_with("https://") {
        &normalized_url[8..]
    } else if normalized_url.to_ascii_lowercase().starts_with("http://") {
        &normalized_url[7..]
    } else {
        &normalized_url
    };
    let mut split = without_proto.splitn(2, '/');
    let host_port = split.next().unwrap_or("");
    let host_only = host_port.split(':').next().unwrap_or("");
    let rest = split.next().unwrap_or("");
    let path_and_query = format!("/{rest}");
    let (raw_path, raw_query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, q),
        None => (path_and_query.as_str(), ""),
    };
    let path = if raw_path.is_empty() { "/" } else { raw_path };

    let Some((env_id, host_id)) = find_host_across_envs(state, host_only) else {
        let mut headers = BTreeMap::new();
        headers.insert("Server".into(), "CyberForge-Sim".into());
        return SimHttpResponse {
            status: 404,
            status_text: "Host Not Found",
            headers,
            body: format!("No simulated HTTP server found for {host_only}."),
            flags: Vec::new(),
            env_id: state.active_env_id,
            host_id: "unknown".into(),
        };
    };

    mark_host_discovered(state, env_id, &host_id);
    let env = state.environments.get(&env_id).unwrap().clone();
    let host = env.hosts.iter().find(|h| h.id == host_id).unwrap().clone();
    let src_ip = opts
        .source_ip
        .map(str::to_string)
        .unwrap_or_else(|| env.attacker_ip.clone());

    let mut base_headers = BTreeMap::new();
    let server_ver = host
        .services
        .iter()
        .find(|s| matches!(s.port, 80 | 443 | 8000 | 8080))
        .map(|s| s.version.clone())
        .unwrap_or_else(|| "nginx/sim".into());
    base_headers.insert("Server".into(), server_ver);
    base_headers.insert("Content-Type".into(), "application/json; charset=utf-8".into());
    base_headers.insert(
        "Set-Cookie".into(),
        if env.csrf_patched {
            "cf_session=SYN_TOK_91a; HttpOnly; Secure; SameSite=Strict".into()
        } else {
            "cf_session=SYN_TOK_91a; Path=/".into()
        },
    );

    let mut missing_flags = Vec::new();
    if env.security_headers.csp {
        base_headers.insert(
            "Content-Security-Policy".into(),
            "default-src 'self'; frame-ancestors 'none'".into(),
        );
    } else {
        missing_flags.push("Missing CSP".to_string());
    }
    if env.security_headers.hsts {
        base_headers.insert(
            "Strict-Transport-Security".into(),
            "max-age=31536000; includeSubDomains".into(),
        );
    } else {
        missing_flags.push("Missing HSTS".to_string());
    }
    if env.security_headers.x_frame_options {
        base_headers.insert("X-Frame-Options".into(), "DENY".into());
    } else {
        missing_flags.push("Missing X-Frame-Options".to_string());
    }
    if env.security_headers.x_content_type_options {
        base_headers.insert("X-Content-Type-Options".into(), "nosniff".into());
    } else {
        missing_flags.push("Missing XCTO".to_string());
    }
    if env.security_headers.referrer_policy {
        base_headers.insert(
            "Referrer-Policy".into(),
            "strict-origin-when-cross-origin".into(),
        );
    }

    if !missing_flags.is_empty()
        && matches!(
            env_id,
            EnvironmentId::Nexbank | EnvironmentId::Vulnshop | EnvironmentId::Corporate
        )
    {
        let hdr_vuln_id = state
            .vulnerabilities
            .iter()
            .find(|v| v.env_id == env_id && v.remediation_action_id == "enable_security_headers")
            .map(|v| v.id.clone());
        if let Some(vid) = hdr_vuln_id {
            discover_vulnerability(state, &vid);
        }
    }

    let mut status = 200u16;
    let mut status_text = "OK";
    let body: String;
    let mut flags = missing_flags;

    if path.starts_with("/api/dev/debug") || path.starts_with("/debug") {
        if !env.dev_endpoint_disabled {
            flags.push("Dev Endpoint".into());
            discover_vulnerability(state, "nb-v-dev");
            emit_soc_event(
                state,
                SocEventInput {
                    env_id,
                    source_ip: src_ip.clone(),
                    dest_ip: host.ip.clone(),
                    dest_port: Some(8000),
                    protocol: "HTTP",
                    host_id: host.id.clone(),
                    category: SocCategory::Web,
                    event_type: "DEV_ENDPOINT_ACCESS",
                    severity: Severity::High,
                    summary: format!("Exposed debug endpoint accessed on {}", host.fqdn),
                    raw_log: format!("GET {path} 200 src={src_ip} exposure=internal_metadata"),
                    suspicious: true,
                },
            );
            body = serde_json::to_string_pretty(&json!({
                "warning": "EXPOSED_DEBUG_ENDPOINT (Simulated)",
                "service": "NexAPI v1.4",
                "environment": "staging-in-prod",
                "internalHosts": ["db-cust.nexbank.sim:3306", "db-tx.nexbank.sim:5432", "auth.nexbank.sim:8443"],
                "flags": {
                    "sqliParameterized": env.sqli_patched,
                    "idorAuthCheck": env.idor_patched,
                    "mfaEnforced": env.mfa_enabled
                }
            }))
            .unwrap_or_default();
        } else {
            status = 403;
            status_text = "Forbidden";
            body = serde_json::to_string_pretty(&json!({
                "error": "Debug endpoint disabled in hardened build."
            }))
            .unwrap_or_default();
        }
    } else if path.starts_with("/admin-backup") {
        if !env.dev_endpoint_disabled {
            flags.push("Backup Exposure".into());
            let vid = state
                .vulnerabilities
                .iter()
                .find(|x| x.env_id == env_id && x.id.ends_with("-backup"))
                .map(|x| x.id.clone());
            if let Some(vid) = vid {
                discover_vulnerability(state, &vid);
            }
            emit_soc_event(
                state,
                SocEventInput {
                    env_id,
                    source_ip: src_ip.clone(),
                    dest_ip: host.ip.clone(),
                    dest_port: Some(80),
                    protocol: "HTTP",
                    host_id: host.id.clone(),
                    category: SocCategory::Web,
                    event_type: "DEV_ENDPOINT_ACCESS",
                    severity: Severity::High,
                    summary: format!("Exposed backup path /admin-backup accessed on {}", host.fqdn),
                    raw_log: format!("GET {path} 200 src={src_ip} file=config.bak"),
                    suspicious: true,
                },
            );
            base_headers.insert("Content-Type".into(), "text/plain; charset=utf-8".into());
            body = "Index of /admin-backup/\n- config.bak (synthetic template)\n- schema_notes.sql.bak\n- deploy_checklist.txt\n".into();
        } else {
            status = 403;
            status_text = "Forbidden";
            body = "403 Forbidden — Backup path removed and access restricted.\n".into();
        }
    } else if let Some(caps) = RE_NB_ACCT.captures(path) {
        let id = &caps[1];
        let cust = state
            .databases
            .nexbank
            .customers
            .iter()
            .find(|c| c.id == id)
            .cloned();
        if !env.idor_patched {
            flags.push("IDOR".into());
            discover_vulnerability(state, "nb-v-idor");
            emit_soc_event(
                state,
                SocEventInput {
                    env_id: EnvironmentId::Nexbank,
                    source_ip: src_ip.clone(),
                    dest_ip: host.ip.clone(),
                    dest_port: Some(8000),
                    protocol: "HTTP",
                    host_id: host.id.clone(),
                    category: SocCategory::Web,
                    event_type: "IDOR_ACCESS",
                    severity: Severity::High,
                    summary: format!("Unverified object lookup on /api/v1/accounts/{id}"),
                    raw_log: format!("idor_probe src={src_ip} path={path} owner_check=false"),
                    suspicious: true,
                },
            );
            push_attack_stage(
                state,
                EnvironmentId::Nexbank,
                AttackStage::Vulnerability,
                "IDOR Account Enumeration",
                &format!("GET {path}"),
                &host.fqdn,
                "API trusted caller-supplied account ID without checking authenticated session ownership.",
                "HIGH IDOR_ACCESS alert logged in NexSIEM.",
                "Verify record.ownerId === session.userId on every endpoint and prefer opaque UUIDs.",
                Severity::High,
                false,
            );
            if let Some(c) = cust {
                body = serde_json::to_string_pretty(&json!({
                    "id": c.id,
                    "name": c.name,
                    "email": c.email,
                    "accountNumber": c.account_number,
                    "tier": c.tier,
                    "balance": c.balance,
                    "note": "SYNTHETIC TRAINING RECORD — IDOR EXPOSED"
                }))
                .unwrap_or_default();
            } else {
                status = 404;
                status_text = "Not Found";
                body = json!({ "error": "Account not found" }).to_string();
            }
        } else {
            let current = state.web_app_state.nexbank_user.clone();
            if current.as_ref().map(|u| u.id.as_str()) != Some(id) {
                status = 403;
                status_text = "Forbidden";
                body = serde_json::to_string_pretty(&json!({
                    "error": "403 Forbidden: Object-level authorization denied access to another customer account."
                }))
                .unwrap_or_default();
            } else {
                body = serde_json::to_string_pretty(&json!({
                    "id": cust.as_ref().map(|c| &c.id),
                    "name": cust.as_ref().map(|c| &c.name),
                    "accountNumber": cust.as_ref().map(|c| &c.account_number),
                    "balance": cust.as_ref().map(|c| c.balance),
                    "authCheck": "verified"
                }))
                .unwrap_or_default();
            }
        }
    } else if let Some(caps) = RE_VS_USER.captures(path) {
        let id = caps[1].parse::<u32>().unwrap_or(0);
        let user = state
            .databases
            .vulnshop
            .users
            .iter()
            .find(|u| u.id == id)
            .cloned();
        if !env.idor_patched {
            flags.push("IDOR".into());
            discover_vulnerability(state, "vs-v-idor");
            emit_soc_event(
                state,
                SocEventInput {
                    env_id: EnvironmentId::Vulnshop,
                    source_ip: src_ip.clone(),
                    dest_ip: host.ip.clone(),
                    dest_port: Some(80),
                    protocol: "HTTP",
                    host_id: host.id.clone(),
                    category: SocCategory::Web,
                    event_type: "IDOR_ACCESS",
                    severity: Severity::High,
                    summary: format!("VulnShop IDOR lookup on /api/users/{id}"),
                    raw_log: format!("GET {path} 200 src={src_ip} missing_authz=true"),
                    suspicious: true,
                },
            );
            if let Some(u) = user {
                let mut v = serde_json::to_value(u).unwrap_or_else(|_| json!({}));
                if let Some(map) = v.as_object_mut() {
                    map.insert("note".into(), json!("SYNTHETIC RECORD — Missing ownership check"));
                }
                body = serde_json::to_string_pretty(&v).unwrap_or_default();
            } else {
                status = 404;
                status_text = "Not Found";
                body = "{\"error\":\"Not found\"}".into();
            }
        } else {
            status = 403;
            status_text = "Forbidden";
            body = serde_json::to_string_pretty(&json!({
                "error": "Forbidden — IDOR protection active."
            }))
            .unwrap_or_default();
        }
    } else if path.starts_with("/api/transactions") || path.starts_with("/search") {
        let decoded = percent_decode(raw_query);
        if looks_like_sqli(&decoded) {
            if !env.sqli_patched {
                flags.push("SQLi".into());
                let vid = if env_id == EnvironmentId::Nexbank {
                    "nb-v-sqli"
                } else {
                    "vs-v-sqli"
                };
                discover_vulnerability(state, vid);
                emit_soc_event(
                    state,
                    SocEventInput {
                        env_id,
                        source_ip: src_ip.clone(),
                        dest_ip: host.ip.clone(),
                        dest_port: Some(80),
                        protocol: "HTTP/SQL",
                        host_id: host.id.clone(),
                        category: SocCategory::Database,
                        event_type: "SQL_INJECTION_SUCCESS",
                        severity: Severity::Critical,
                        summary: format!("SQLi probe succeeded via HTTP {path} on {}", host.fqdn),
                        raw_log: format!("GET {path}?{raw_query} 200 sqli=true"),
                        suspicious: true,
                    },
                );
                body = serde_json::to_string_pretty(&if env_id == EnvironmentId::Nexbank {
                    json!({ "vulnerable": true, "leakedSyntheticRows": state.databases.nexbank.transactions })
                } else {
                    json!({ "vulnerable": true, "leakedSyntheticUsers": state.databases.vulnshop.users })
                })
                .unwrap_or_default();
            } else {
                flags.push("SQLi Blocked".into());
                body = serde_json::to_string_pretty(&json!({
                    "vulnerable": false,
                    "message": "Parameterized query neutralized SQL syntax."
                }))
                .unwrap_or_default();
            }
        } else {
            body = serde_json::to_string_pretty(&if env_id == EnvironmentId::Nexbank {
                let slice: Vec<_> = state.databases.nexbank.transactions.iter().take(3).collect();
                json!({ "transactions": slice })
            } else {
                json!({ "products": state.databases.vulnshop.products })
            })
            .unwrap_or_default();
        }
    } else if path == "/robots.txt" {
        base_headers.insert("Content-Type".into(), "text/plain".into());
        body = "User-agent: *\nDisallow: /admin-backup/\nDisallow: /api/dev/debug\n".into();
    } else {
        base_headers.insert("Content-Type".into(), "text/html; charset=utf-8".into());
        body = format!(
            "<!doctype html><html><head><title>{}</title></head><body><h1>{}</h1><p>Host: {} ({}) — CyberForge Simulated Web Service</p></body></html>",
            host.fqdn, env.name, host.fqdn, host.ip
        );
    }

    if opts.record_traffic {
        let mut req_headers = BTreeMap::new();
        req_headers.insert("Host".into(), host.fqdn.clone());
        req_headers.insert("User-Agent".into(), "CyberForge-SimClient/2.0".into());
        req_headers.insert("Accept".into(), "*/*".into());
        if let Some(extra) = opts.request_headers {
            for (k, v) in extra {
                req_headers.insert(k, v);
            }
        }
        let preview: String = body.chars().take(400).collect();
        state.captured_traffic.insert(
            0,
            CapturedTrafficEntry {
                id: make_id("pkt"),
                env_id,
                timestamp: iso_now(),
                method: opts.method.to_ascii_uppercase(),
                url: normalized_url,
                host: host.fqdn,
                path: path.to_string(),
                query: raw_query.to_string(),
                status,
                source_ip: src_ip,
                request_headers: req_headers,
                response_headers: base_headers.clone(),
                request_body: opts.request_body,
                response_preview: preview,
                flags: flags.clone(),
            },
        );
        if state.captured_traffic.len() > 100 {
            state.captured_traffic.truncate(100);
        }
    }

    SimHttpResponse {
        status,
        status_text,
        headers: base_headers,
        body,
        flags,
        env_id,
        host_id,
    }
}

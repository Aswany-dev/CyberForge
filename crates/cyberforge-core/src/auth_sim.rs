use serde_json::{json, Value};

use crate::events::{emit_soc_event, push_attack_stage, SocEventInput};
use crate::sql_sim::looks_like_sqli;
use crate::types::{
    AttackStage, EnvironmentId, NexBankSessionUser, Severity, SimulationState, SocCategory,
    VulnShopSessionUser,
};
use crate::vuln::discover_vulnerability;

pub fn simulate_nexbank_login(
    state: &mut SimulationState,
    email: &str,
    password: &str,
    source_ip: &str,
) -> Value {
    let (sqli_patched, mfa_enabled) = state
        .environments
        .get(&EnvironmentId::Nexbank)
        .map(|e| (e.sqli_patched, e.mfa_enabled))
        .unwrap_or((false, false));
    let clean_email = email.trim().to_ascii_lowercase();

    if looks_like_sqli(&clean_email) && !sqli_patched {
        discover_vulnerability(state, "nb-v-sqli");
        let c = state.databases.nexbank.customers[0].clone();
        let user = NexBankSessionUser {
            id: c.id,
            name: c.name.clone(),
            email: c.email,
            role: c.role,
            account_number: c.account_number.clone(),
        };
        state.web_app_state.nexbank_user = Some(user.clone());
        emit_soc_event(
            state,
            SocEventInput {
                env_id: EnvironmentId::Nexbank,
                source_ip: source_ip.to_string(),
                dest_ip: "10.88.0.25".into(),
                dest_port: Some(8443),
                protocol: "HTTP/AUTH",
                host_id: "nb-auth".into(),
                category: SocCategory::Auth,
                event_type: "SQL_INJECTION_SUCCESS",
                severity: Severity::Critical,
                summary: "NexBank login bypassed via simulated SQL injection".into(),
                raw_log: format!(
                    "auth_bypass user_input=\"{clean_email}\" matched_account={}",
                    c.account_number
                ),
                suspicious: true,
            },
        );
        return json!({
            "ok": true,
            "user": user,
            "message": format!(
                "Simulated SQLi authentication bypass logged you into synthetic account {} ({}). Patch SQLi to block this!",
                c.account_number, c.name
            )
        });
    }

    let expected = match clean_email.as_str() {
        "nadia.mansour@nexbank.sim" => Some("nexbank123"),
        "tariq.hassan@nexbank.sim" => Some("welcome1"),
        "elena.vance@nexbank.sim" => Some("letmein"),
        "omar.khalil@nexbank.sim" => Some("K9#vQ2!mLp8$tR4z"),
        _ => None,
    };

    if let Some(matched) = state
        .databases
        .nexbank
        .customers
        .iter()
        .find(|c| c.email.to_ascii_lowercase() == clean_email)
        .cloned()
    {
        if expected == Some(password) {
            let user = NexBankSessionUser {
                id: matched.id,
                name: matched.name.clone(),
                email: matched.email.clone(),
                role: matched.role,
                account_number: matched.account_number.clone(),
            };
            let mfa = mfa_enabled || matched.mfa_enabled;
            state.web_app_state.nexbank_user = Some(user.clone());
            emit_soc_event(
                state,
                SocEventInput {
                    env_id: EnvironmentId::Nexbank,
                    source_ip: source_ip.to_string(),
                    dest_ip: "10.88.0.25".into(),
                    dest_port: Some(8443),
                    protocol: "HTTPS",
                    host_id: "nb-auth".into(),
                    category: SocCategory::Auth,
                    event_type: "AUTH_SUCCESS",
                    severity: Severity::Info,
                    summary: format!("NexBank synthetic login succeeded for {}", matched.email),
                    raw_log: format!("auth_ok account={} mfa={mfa}", matched.account_number),
                    suspicious: false,
                },
            );
            return json!({
                "ok": true,
                "user": user,
                "mfaPrompt": mfa,
                "message": if mfa {
                    format!("Signed in as {} (MFA verification enforced).", matched.name)
                } else {
                    format!("Signed in as {}. Warning: MFA is currently disabled for this synthetic account.", matched.name)
                }
            });
        }
    }

    emit_soc_event(
        state,
        SocEventInput {
            env_id: EnvironmentId::Nexbank,
            source_ip: source_ip.to_string(),
            dest_ip: "10.88.0.25".into(),
            dest_port: Some(8443),
            protocol: "HTTPS",
            host_id: "nb-auth".into(),
            category: SocCategory::Auth,
            event_type: "AUTH_FAILURE",
            severity: Severity::Medium,
            summary: format!(
                "Failed NexBank login for {}",
                if clean_email.is_empty() { "(empty)" } else { &clean_email }
            ),
            raw_log: format!("auth_fail email=\"{clean_email}\" src={source_ip}"),
            suspicious: true,
        },
    );
    json!({
        "ok": false,
        "message": "Invalid synthetic credentials. Try demo account nadia.mansour@nexbank.sim / nexbank123."
    })
}

pub fn simulate_vulnshop_login(
    state: &mut SimulationState,
    username: &str,
    password: &str,
    source_ip: &str,
) -> Value {
    let sqli_patched = state
        .environments
        .get(&EnvironmentId::Vulnshop)
        .map(|e| e.sqli_patched)
        .unwrap_or(false);

    if looks_like_sqli(username) && !sqli_patched {
        discover_vulnerability(state, "vs-v-sqli");
        let admin = state.databases.vulnshop.users[2].clone();
        let user = VulnShopSessionUser {
            id: admin.id,
            username: admin.username,
            email: admin.email,
            role: admin.role,
        };
        state.web_app_state.vulnshop_user = Some(user.clone());
        emit_soc_event(
            state,
            SocEventInput {
                env_id: EnvironmentId::Vulnshop,
                source_ip: source_ip.to_string(),
                dest_ip: "10.55.0.10".into(),
                dest_port: Some(80),
                protocol: "HTTP/AUTH",
                host_id: "vs-app".into(),
                category: SocCategory::Auth,
                event_type: "SQL_INJECTION_SUCCESS",
                severity: Severity::Critical,
                summary: "VulnShop admin login bypassed via SQL injection".into(),
                raw_log: format!("vulnshop_sqli_login user=\"{username}\" bypassed_to=admin_store"),
                suspicious: true,
            },
        );
        push_attack_stage(
            state,
            EnvironmentId::Vulnshop,
            AttackStage::AuthDb,
            "Login Bypass via SQLi",
            &format!("username={username}"),
            "app.vulnshop.sim",
            "Injected tautology forced SQL login query to return the first/admin user row.",
            "Critical SQL_INJECTION_SUCCESS event logged.",
            "Use prepared statements and compare salted password hashes server-side.",
            Severity::Critical,
            false,
        );
        return json!({
            "ok": true,
            "user": user,
            "message": "SQLi login bypass succeeded — authenticated as synthetic admin_store!"
        });
    }

    let trimmed = username.trim();
    let expected = match trimmed {
        "guest_buyer" => Some("shopper123"),
        "sara.mod" => Some("modpass2025"),
        "admin_store" => Some("admin123"),
        _ => None,
    };
    if let Some(found) = state
        .databases
        .vulnshop
        .users
        .iter()
        .find(|u| u.username == trimmed)
        .cloned()
    {
        if expected == Some(password) {
            let user = VulnShopSessionUser {
                id: found.id,
                username: found.username.clone(),
                email: found.email,
                role: found.role.clone(),
            };
            state.web_app_state.vulnshop_user = Some(user.clone());
            return json!({
                "ok": true,
                "user": user,
                "message": format!("Signed in as {} ({}).", found.username, found.role)
            });
        }
    }

    emit_soc_event(
        state,
        SocEventInput {
            env_id: EnvironmentId::Vulnshop,
            source_ip: source_ip.to_string(),
            dest_ip: "10.55.0.10".into(),
            dest_port: Some(80),
            protocol: "HTTP",
            host_id: "vs-app".into(),
            category: SocCategory::Auth,
            event_type: "AUTH_FAILURE",
            severity: Severity::Medium,
            summary: format!(
                "Failed VulnShop login for {}",
                if username.is_empty() { "(empty)" } else { username }
            ),
            raw_log: format!("vulnshop_auth_fail user=\"{username}\" src={source_ip}"),
            suspicious: true,
        },
    );
    json!({
        "ok": false,
        "message": "Invalid credentials. Demo shopper: guest_buyer / shopper123."
    })
}

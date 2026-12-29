use regex::Regex;
use serde_json::{json, Value};
use std::sync::LazyLock;

use crate::events::{emit_soc_event, push_attack_stage, SocEventInput};
use crate::hash::md5_hex;
use crate::hash::sha256_hex;
use crate::types::{
    AttackStage, CorporateAsset, CorporateDb, CorporateEmployee, EnvironmentId, NexBankAuditLog,
    NexBankDb, Severity, ShopOrder, SimulationDatabases, SimulationState, SocCategory,
    SyntheticCustomer, SyntheticProduct, SyntheticReview, SyntheticShopUser, SyntheticTransaction,
    VulnShopDb,
};
use crate::vuln::discover_vulnerability;

pub fn create_seed_databases() -> SimulationDatabases {
    let customers = vec![
        SyntheticCustomer {
            id: "1001".into(),
            name: "Nadia Mansour".into(),
            email: "nadia.mansour@nexbank.sim".into(),
            account_number: "SYN-NB-1001".into(),
            tier: "Premier".into(),
            balance: 24850.4,
            password_hash: md5_hex("nexbank123"),
            hash_algo: "MD5".into(),
            mfa_enabled: false,
            role: "customer".into(),
            last_login: "2026-12-28T07:55:00.000Z".into(),
        },
        SyntheticCustomer {
            id: "1002".into(),
            name: "Tariq Hassan".into(),
            email: "tariq.hassan@nexbank.sim".into(),
            account_number: "SYN-NB-1002".into(),
            tier: "Business".into(),
            balance: 118420.0,
            password_hash: md5_hex("welcome1"),
            hash_algo: "MD5".into(),
            mfa_enabled: false,
            role: "customer".into(),
            last_login: "2026-12-27T19:22:00.000Z".into(),
        },
        SyntheticCustomer {
            id: "1003".into(),
            name: "Elena Vance".into(),
            email: "elena.vance@nexbank.sim".into(),
            account_number: "SYN-NB-1003".into(),
            tier: "Standard".into(),
            balance: 6412.75,
            password_hash: md5_hex("letmein"),
            hash_algo: "MD5".into(),
            mfa_enabled: false,
            role: "employee".into(),
            last_login: "2026-12-28T08:10:00.000Z".into(),
        },
        SyntheticCustomer {
            id: "1004".into(),
            name: "Omar Khalil".into(),
            email: "omar.khalil@nexbank.sim".into(),
            account_number: "SYN-NB-1004".into(),
            tier: "Premier".into(),
            balance: 54900.15,
            password_hash: sha256_hex("K9#vQ2!mLp8$tR4z"),
            hash_algo: "SHA256".into(),
            mfa_enabled: true,
            role: "admin".into(),
            last_login: "2026-12-28T08:01:00.000Z".into(),
        },
    ];

    let transactions = vec![
        SyntheticTransaction { id: "tx-501".into(), account_number: "SYN-NB-1001".into(), merchant: "Cairo Coffee Roasters (Sim)".into(), category: "Dining".into(), amount: 18.5, direction: "debit".into(), status: "completed".into(), date: "2026-12-27".into(), reference: "REF-88410".into() },
        SyntheticTransaction { id: "tx-502".into(), account_number: "SYN-NB-1001".into(), merchant: "Meridian Payroll Deposit (Sim)".into(), category: "Income".into(), amount: 4200.0, direction: "credit".into(), status: "completed".into(), date: "2026-12-25".into(), reference: "REF-88312".into() },
        SyntheticTransaction { id: "tx-503".into(), account_number: "SYN-NB-1001".into(), merchant: "CloudLab Hosting (Sim)".into(), category: "Software".into(), amount: 49.0, direction: "debit".into(), status: "completed".into(), date: "2026-12-22".into(), reference: "REF-88205".into() },
        SyntheticTransaction { id: "tx-504".into(), account_number: "SYN-NB-1002".into(), merchant: "Atlas Logistics Wire (Sim)".into(), category: "Commercial".into(), amount: 14500.0, direction: "debit".into(), status: "flagged".into(), date: "2026-12-28".into(), reference: "REF-88901".into() },
        SyntheticTransaction { id: "tx-505".into(), account_number: "SYN-NB-1002".into(), merchant: "Horizon Trade Settlement (Sim)".into(), category: "Income".into(), amount: 28000.0, direction: "credit".into(), status: "completed".into(), date: "2026-12-24".into(), reference: "REF-88299".into() },
        SyntheticTransaction { id: "tx-506".into(), account_number: "SYN-NB-1003".into(), merchant: "Metro Rail Pass (Sim)".into(), category: "Transit".into(), amount: 65.0, direction: "debit".into(), status: "completed".into(), date: "2026-12-26".into(), reference: "REF-88355".into() },
        SyntheticTransaction { id: "tx-507".into(), account_number: "SYN-NB-1004".into(), merchant: "CyberForge Security Audit Retainer (Sim)".into(), category: "Compliance".into(), amount: 9200.0, direction: "debit".into(), status: "pending".into(), date: "2026-12-28".into(), reference: "REF-88950".into() },
    ];

    let audit_logs = vec![
        NexBankAuditLog { id: "aud-1".into(), timestamp: "2026-12-28T07:55:00.000Z".into(), actor: "nadia.mansour".into(), action: "LOGIN".into(), detail: "Authenticated via password (MFA not enabled)".into() },
        NexBankAuditLog { id: "aud-2".into(), timestamp: "2026-12-28T08:05:12.000Z".into(), actor: "api-gateway".into(), action: "DEV_ROUTE_ACTIVE".into(), detail: "/api/dev/debug responded 200 OK (misconfiguration)".into() },
        NexBankAuditLog { id: "aud-3".into(), timestamp: "2026-12-28T08:08:40.000Z".into(), actor: "tx-service".into(), action: "FLAGGED_TX".into(), detail: "TX tx-504 marked for routine compliance review".into() },
    ];

    let users = vec![
        SyntheticShopUser { id: 1, username: "guest_buyer".into(), email: "buyer@vulnshop.sim".into(), role: "shopper".into(), password_hash: md5_hex("shopper123"), membership: "Standard".into() },
        SyntheticShopUser { id: 2, username: "sara.mod".into(), email: "sara.mod@vulnshop.sim".into(), role: "moderator".into(), password_hash: md5_hex("modpass2025"), membership: "Staff".into() },
        SyntheticShopUser { id: 3, username: "admin_store".into(), email: "admin@vulnshop.sim".into(), role: "admin".into(), password_hash: md5_hex("admin123"), membership: "Administrator".into() },
    ];

    let products = vec![
        SyntheticProduct { id: 1, sku: "CF-101".into(), name: "Encrypted USB Key (Sim)".into(), category: "Hardware".into(), price: 49.99, stock: 24, description: "Fictional hardware security token for FIDO2 education.".into() },
        SyntheticProduct { id: 2, sku: "CF-102".into(), name: "Hardened Field Jacket".into(), category: "Apparel".into(), price: 119.0, stock: 12, description: "Utility jacket with RF-shielded pocket demonstration.".into() },
        SyntheticProduct { id: 3, sku: "CF-103".into(), name: "Packet Analysis Handbook".into(), category: "Books".into(), price: 38.5, stock: 45, description: "Structured reference on TCP/IP headers and Wireshark filters.".into() },
        SyntheticProduct { id: 4, sku: "CF-104".into(), name: "HomeLab Firewall Appliance".into(), category: "Networking".into(), price: 199.0, stock: 7, description: "Simulated compact gateway supporting VLAN segmentation.".into() },
    ];

    let reviews = vec![
        SyntheticReview { id: 1, product_id: 1, author: "guest_buyer".into(), rating: 5, comment: "Great training demo for learning MFA concepts.".into(), created_at: "2026-12-20T12:00:00.000Z".into(), contains_xss: None },
        SyntheticReview { id: 2, product_id: 3, author: "sara.mod".into(), rating: 4, comment: "Clear TCP handshake diagrams.".into(), created_at: "2026-12-22T15:30:00.000Z".into(), contains_xss: None },
    ];

    let orders = vec![
        ShopOrder { id: "ORD-701".into(), user_id: 1, item: "Packet Analysis Handbook".into(), total: 38.5, status: "Shipped".into() },
        ShopOrder { id: "ORD-702".into(), user_id: 2, item: "Encrypted USB Key (Sim)".into(), total: 49.99, status: "Processing".into() },
    ];

    let employees = vec![
        CorporateEmployee { id: 1, name: "Alice Morgan".into(), dept: "Finance".into(), role: "Analyst".into(), email: "alice.morgan@meridian.sim".into(), cleared: true },
        CorporateEmployee { id: 2, name: "Bob Chen".into(), dept: "Engineering".into(), role: "Developer".into(), email: "bob.chen@meridian.sim".into(), cleared: true },
        CorporateEmployee { id: 3, name: "Priya Nair".into(), dept: "Security".into(), role: "SOC Lead".into(), email: "priya.nair@meridian.sim".into(), cleared: true },
        CorporateEmployee { id: 4, name: "David Ross".into(), dept: "IT Ops".into(), role: "Backup Admin".into(), email: "david.ross@meridian.sim".into(), cleared: false },
    ];

    let assets = vec![
        CorporateAsset { id: "AST-01".into(), host: "web01.meridian.sim".into(), owner: "Engineering".into(), classification: "Internal".into() },
        CorporateAsset { id: "AST-02".into(), host: "files01.meridian.sim".into(), owner: "IT Ops".into(), classification: "Confidential".into() },
        CorporateAsset { id: "AST-03".into(), host: "db01.meridian.sim".into(), owner: "Data Team".into(), classification: "Restricted".into() },
    ];

    SimulationDatabases {
        nexbank: NexBankDb { customers, transactions, audit_logs },
        vulnshop: VulnShopDb { users, products, reviews, orders },
        corporate: CorporateDb { employees, assets },
    }
}

pub fn looks_like_sqli(input: &str) -> bool {
    static RE1: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"('\s*or\s*'?\d*'?\s*=\s*'?\d*)").unwrap());
    static RE2: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(\bor\b\s+1\s*=\s*1)").unwrap());
    static RE3: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"union\s+select").unwrap());
    static RE4: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"--\s*$").unwrap());
    static RE5: LazyLock<Regex> = LazyLock::new(|| Regex::new(r";\s*drop\s+table").unwrap());
    static RE6: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"'\s*or\s*true").unwrap());

    let s = input.to_ascii_lowercase();
    RE1.is_match(&s)
        || RE2.is_match(&s)
        || RE3.is_match(&s)
        || RE4.is_match(&s)
        || RE5.is_match(&s)
        || RE6.is_match(&s)
        || (s.contains('\'') && (s.contains(" or ") || s.contains("select ")))
}

pub fn looks_like_xss(input: &str) -> bool {
    static RE_XSS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)<script|onerror=|onload=|javascript:|<img\s").unwrap()
    });
    RE_XSS.is_match(input)
}

pub fn query_nexbank_transactions(
    state: &mut SimulationState,
    search_query: &str,
    account_number: &str,
    source_ip: &str,
) -> Value {
    let sqli_patched = state
        .environments
        .get(&EnvironmentId::Nexbank)
        .map(|e| e.sqli_patched)
        .unwrap_or(false);
    let q = search_query.trim();
    let is_sqli = looks_like_sqli(q);

    if is_sqli && !sqli_patched {
        let sql_executed = format!(
            "SELECT * FROM transactions WHERE account = '{account_number}' AND merchant LIKE '%{q}%'"
        );
        state.web_app_state.last_sql_query = sql_executed.clone();
        discover_vulnerability(state, "nb-v-sqli");
        let row_count = state.databases.nexbank.transactions.len();
        emit_soc_event(
            state,
            SocEventInput {
                env_id: EnvironmentId::Nexbank,
                source_ip: source_ip.to_string(),
                dest_ip: "10.88.0.35".into(),
                dest_port: Some(5432),
                protocol: "HTTP/SQL",
                host_id: "nb-web".into(),
                category: SocCategory::Database,
                event_type: "SQL_INJECTION_SUCCESS",
                severity: Severity::Critical,
                summary: format!("SQL injection leaked all {row_count} synthetic transactions"),
                raw_log: format!(
                    "sqli_alert host=web.nexbank.sim query=\"{sql_executed}\" rows_returned={row_count}"
                ),
                suspicious: true,
            },
        );
        push_attack_stage(
            state,
            EnvironmentId::Nexbank,
            AttackStage::AuthDb,
            "SQL Injection Data Exposure (Synthetic)",
            &format!("Search: {q}"),
            "db-tx.nexbank.sim",
            "Raw string interpolation allowed the injected OR/UNION logic to alter the SQL WHERE clause.",
            &format!("CRITICAL SQL_INJECTION_SUCCESS logged in SIEM; {row_count} synthetic rows returned."),
            "Replace string concatenation with parameterized queries (prepared statements) and least-privilege DB users.",
            Severity::Critical,
            false,
        );
        return json!({
            "rows": state.databases.nexbank.transactions,
            "sqlExecuted": sql_executed,
            "sqliTriggered": true,
            "blockedByPatch": false,
            "message": "Simulated SQL injection succeeded: cross-account synthetic transactions returned because input was not parameterized."
        });
    }

    if is_sqli && sqli_patched {
        let sql_executed = format!(
            "SELECT * FROM transactions WHERE account = $1 AND merchant ILIKE $2  -- params: [$1=\"{account_number}\", $2=\"%{q}%\"]"
        );
        state.web_app_state.last_sql_query = sql_executed.clone();
        emit_soc_event(
            state,
            SocEventInput {
                env_id: EnvironmentId::Nexbank,
                source_ip: source_ip.to_string(),
                dest_ip: "10.88.0.10".into(),
                dest_port: Some(443),
                protocol: "HTTP/SQL",
                host_id: "nb-web".into(),
                category: SocCategory::Database,
                event_type: "SQL_INJECTION_ATTEMPT",
                severity: Severity::Medium,
                summary: "SQL injection payload safely neutralized by parameterized query".into(),
                raw_log: format!(
                    "sqli_blocked host=web.nexbank.sim payload=\"{q}\" control=prepared_statement"
                ),
                suspicious: true,
            },
        );
        push_attack_stage(
            state,
            EnvironmentId::Nexbank,
            AttackStage::SocDetection,
            "SQL Injection Neutralized",
            &format!("Search: {q}"),
            "web.nexbank.sim",
            "Prepared statements bound the input as literal text, preventing query alteration.",
            "Attempt logged in SIEM with zero cross-account data returned.",
            "Parameterized queries plus SIEM alerting provide defense in depth.",
            Severity::Medium,
            true,
        );
        return json!({
            "rows": [],
            "sqlExecuted": sql_executed,
            "sqliTriggered": false,
            "blockedByPatch": true,
            "message": "Blocked safely! Parameterized queries treated your input as literal search text with zero data exposure."
        });
    }

    let sql_executed = if sqli_patched {
        "SELECT * FROM transactions WHERE account = $1 AND merchant ILIKE $2  -- safe".to_string()
    } else {
        format!(
            "SELECT * FROM transactions WHERE account = '{account_number}' AND merchant LIKE '%{q}%'"
        )
    };
    state.web_app_state.last_sql_query = sql_executed.clone();
    let ql = q.to_ascii_lowercase();
    let rows: Vec<&SyntheticTransaction> = state
        .databases
        .nexbank
        .transactions
        .iter()
        .filter(|t| {
            t.account_number == account_number
                && (q.is_empty()
                    || t.merchant.to_ascii_lowercase().contains(&ql)
                    || t.category.to_ascii_lowercase().contains(&ql))
        })
        .collect();
    json!({
        "rows": rows,
        "sqlExecuted": sql_executed,
        "sqliTriggered": false,
        "blockedByPatch": false,
        "message": format!("Returned {} synthetic record(s).", rows.len())
    })
}

pub fn search_vulnshop_products(
    state: &mut SimulationState,
    query: &str,
    source_ip: &str,
) -> Value {
    let (sqli_patched, xss_patched) = state
        .environments
        .get(&EnvironmentId::Vulnshop)
        .map(|e| (e.sqli_patched, e.xss_patched))
        .unwrap_or((false, false));
    let q = query.trim();
    let is_sqli = looks_like_sqli(q);
    let is_xss = looks_like_xss(q);

    if is_xss {
        discover_vulnerability(state, "vs-v-xss");
        emit_soc_event(
            state,
            SocEventInput {
                env_id: EnvironmentId::Vulnshop,
                source_ip: source_ip.to_string(),
                dest_ip: "10.55.0.10".into(),
                dest_port: Some(80),
                protocol: "HTTP",
                host_id: "vs-app".into(),
                category: SocCategory::Web,
                event_type: "XSS_ATTEMPT",
                severity: if xss_patched { Severity::Low } else { Severity::High },
                summary: if xss_patched {
                    "XSS payload safely escaped in VulnShop search".into()
                } else {
                    "Reflected XSS payload triggered sandbox warning in VulnShop".into()
                },
                raw_log: format!("http_search host=app.vulnshop.sim q=\"{q}\" encoded={xss_patched}"),
                suspicious: true,
            },
        );
        if !xss_patched {
            state.web_app_state.last_xss_warning = Some(format!(
                "Sandbox XSS Simulation: The unencoded payload \"{q}\" would execute in a vulnerable browser lacking output encoding and CSP."
            ));
            return json!({
                "products": state.databases.vulnshop.products,
                "sqlExecuted": format!("SELECT * FROM products WHERE name LIKE '%{q}%'"),
                "sqliTriggered": false,
                "xssTriggered": true,
                "blockedByPatch": false,
                "message": "Reflected XSS detected! CyberForge safely simulated the script alert without executing raw HTML."
            });
        }
        state.web_app_state.last_xss_warning = None;
        return json!({
            "products": [],
            "sqlExecuted": "SELECT * FROM products WHERE name ILIKE $1  -- output HTML-encoded",
            "sqliTriggered": false,
            "xssTriggered": false,
            "blockedByPatch": true,
            "message": "XSS neutralized: Output encoding and CSP prevented script interpretation."
        });
    }

    if is_sqli && !sqli_patched {
        let sql_executed = format!("SELECT * FROM products WHERE name LIKE '%{q}%'");
        state.web_app_state.last_sql_query = sql_executed.clone();
        discover_vulnerability(state, "vs-v-sqli");
        let leaked_count = state.databases.vulnshop.users.len();
        emit_soc_event(
            state,
            SocEventInput {
                env_id: EnvironmentId::Vulnshop,
                source_ip: source_ip.to_string(),
                dest_ip: "10.55.0.10".into(),
                dest_port: Some(80),
                protocol: "HTTP/SQL",
                host_id: "vs-app".into(),
                category: SocCategory::Database,
                event_type: "SQL_INJECTION_SUCCESS",
                severity: Severity::Critical,
                summary: "SQL injection leaked VulnShop synthetic users table".into(),
                raw_log: format!(
                    "sqli_alert host=app.vulnshop.sim query=\"{sql_executed}\" leaked_users={leaked_count}"
                ),
                suspicious: true,
            },
        );
        push_attack_stage(
            state,
            EnvironmentId::Vulnshop,
            AttackStage::AuthDb,
            "Storefront SQL Injection",
            q,
            "app.vulnshop.sim",
            "Unparameterized product search allowed union/tautology injection against the mock database.",
            "CRITICAL SQL_INJECTION_SUCCESS alert generated; synthetic user rows exposed.",
            "Use prepared statements and restrict DB user permissions.",
            Severity::Critical,
            false,
        );
        return json!({
            "products": state.databases.vulnshop.products,
            "usersLeaked": state.databases.vulnshop.users,
            "sqlExecuted": sql_executed,
            "sqliTriggered": true,
            "xssTriggered": false,
            "blockedByPatch": false,
            "message": "Simulated SQL injection succeeded: synthetic user table leaked alongside product catalog!"
        });
    }

    if is_sqli && sqli_patched {
        let sql_executed = "SELECT * FROM products WHERE name ILIKE $1  -- parameterized".to_string();
        state.web_app_state.last_sql_query = sql_executed.clone();
        emit_soc_event(
            state,
            SocEventInput {
                env_id: EnvironmentId::Vulnshop,
                source_ip: source_ip.to_string(),
                dest_ip: "10.55.0.10".into(),
                dest_port: Some(80),
                protocol: "HTTP/SQL",
                host_id: "vs-app".into(),
                category: SocCategory::Database,
                event_type: "SQL_INJECTION_ATTEMPT",
                severity: Severity::Medium,
                summary: "SQL injection blocked by parameterized query on VulnShop".into(),
                raw_log: format!("sqli_blocked host=app.vulnshop.sim payload=\"{q}\""),
                suspicious: true,
            },
        );
        return json!({
            "products": [],
            "sqlExecuted": sql_executed,
            "sqliTriggered": false,
            "xssTriggered": false,
            "blockedByPatch": true,
            "message": "SQL injection blocked safely by prepared statements!"
        });
    }

    let sql_executed = if sqli_patched {
        "SELECT * FROM products WHERE name ILIKE $1".to_string()
    } else {
        format!("SELECT * FROM products WHERE name LIKE '%{q}%'")
    };
    state.web_app_state.last_sql_query = sql_executed.clone();
    let ql = q.to_ascii_lowercase();
    let products: Vec<&SyntheticProduct> = state
        .databases
        .vulnshop
        .products
        .iter()
        .filter(|p| {
            q.is_empty()
                || p.name.to_ascii_lowercase().contains(&ql)
                || p.category.to_ascii_lowercase().contains(&ql)
        })
        .collect();
    json!({
        "products": products,
        "sqlExecuted": sql_executed,
        "sqliTriggered": false,
        "xssTriggered": false,
        "blockedByPatch": false,
        "message": format!("Found {} item(s).", products.len())
    })
}

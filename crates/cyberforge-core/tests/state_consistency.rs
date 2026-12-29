use cyberforge_core::{
    AttackStage, CyberForgeEngine, DifficultyLevel, EnvironmentId, FirewallAction,
    FirewallDirection, FirewallProtocol, NewFirewallRule,
};
use regex::Regex;
use std::collections::BTreeMap;

fn map_of(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

#[test]
fn syncs_nmap_discovery_to_network_soc_and_attack_chain() {
    let mut engine = CyberForgeEngine::new();
    let sid = engine.get_state().active_session_id.clone();
    let initial_disc = engine.get_state().discovered_hosts_by_env[&EnvironmentId::Corporate].len();
    let initial_alerts = engine.get_state().soc_alerts.len();

    let res = engine.exec_command(&sid, "nmap -sn 10.42.0.0/24");
    assert_eq!(res.exit_code, 0);
    assert!(
        engine.get_state().discovered_hosts_by_env[&EnvironmentId::Corporate].len() > initial_disc
    );
    assert!(engine.get_state().soc_alerts.len() > initial_alerts);
    assert!(engine
        .get_state()
        .attack_chain
        .iter()
        .any(|a| a.stage == AttackStage::Network));
}

#[test]
fn reflects_firewall_deny_rules_immediately_in_nmap() {
    let mut engine = CyberForgeEngine::new();
    let sid = engine.get_state().active_session_id.clone();

    let re_open = Regex::new(r"5432/tcp\s+open").unwrap();
    let re_filt = Regex::new(r"5432/tcp\s+filtered").unwrap();
    assert!(re_open.is_match(&engine.exec_command(&sid, "nmap -sV 10.42.0.25").output));

    engine
        .add_firewall_rule(
            EnvironmentId::Corporate,
            NewFirewallRule {
                enabled: true,
                action: FirewallAction::Deny,
                direction: FirewallDirection::Inbound,
                src: "10.42.0.5".into(),
                dst: "10.42.0.25".into(),
                port: "5432".into(),
                protocol: FirewallProtocol::Tcp,
                comment: "Block DB direct probe".into(),
            },
        )
        .unwrap();
    assert!(re_filt.is_match(&engine.exec_command(&sid, "nmap -sV 10.42.0.25").output));
}

#[test]
fn nexbank_sqli_leaks_then_blocks_after_remediation() {
    let mut engine = CyberForgeEngine::new();
    let sid = engine.get_state().active_session_id.clone();

    let before = engine.nexbank_action("search_transactions", &map_of(&[("query", "' OR '1'='1")]));
    assert_eq!(before["sqliTriggered"], true);
    assert!(before["rows"].as_array().unwrap().len() > 3);
    assert!(engine
        .get_state()
        .soc_alerts
        .iter()
        .any(|a| a.rule_id == "rule-sqli"));

    let patch = engine.apply_remediation("nb-v-sqli");
    assert!(patch.ok);

    let after = engine.nexbank_action("search_transactions", &map_of(&[("query", "' OR '1'='1")]));
    assert_eq!(after["blockedByPatch"], true);
    assert_eq!(after["rows"].as_array().unwrap().len(), 0);

    let sqlmap_after = engine.exec_command(
        &sid,
        "sqlmap -u http://web.nexbank.sim/api/transactions?q=test --dbs",
    );
    assert!(sqlmap_after.output.contains("NOT VULNERABLE"));
}

#[test]
fn captures_webapp_clicks_in_burpsuite_and_tcpdump() {
    let mut engine = CyberForgeEngine::new();
    let sid = engine.get_state().active_session_id.clone();

    engine.nexbank_action("debug_endpoint", &BTreeMap::new());
    assert!(engine
        .exec_command(&sid, "burpsuite --list")
        .output
        .contains("/api/dev/debug"));
    assert!(engine
        .exec_command(&sid, "tcpdump -n")
        .output
        .contains("api.nexbank.sim"));
}

#[test]
fn audits_weak_hashes_while_showing_bcrypt_resistance() {
    let mut engine = CyberForgeEngine::new();
    let sid = engine.get_state().active_session_id.clone();
    let out = engine
        .exec_command(&sid, "john ~/labs/corp_hashes.txt --wordlist=~/wordlists/common.txt")
        .output;
    assert!(out.contains("[WEAK/MATCH]"));
    assert!(out.contains("[RESISTANT]"));
    assert!(out.contains("a.patel"));
}

#[test]
fn handles_vulnshop_xss_and_difficulty_presets() {
    let mut engine = CyberForgeEngine::new();
    let xss = engine.vulnshop_action(
        "search",
        &map_of(&[("query", "<script>alert(1)</script>")]),
    );
    assert_eq!(xss["xssTriggered"], true);

    engine.set_difficulty(EnvironmentId::Vulnshop, DifficultyLevel::Hardened);
    let xss_hardened = engine.vulnshop_action(
        "search",
        &map_of(&[("query", "<script>alert(1)</script>")]),
    );
    assert_eq!(xss_hardened["blockedByPatch"], true);
}

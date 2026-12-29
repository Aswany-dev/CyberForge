use cyberforge_core::{
    mission_catalog, AlertStatus, CyberForgeEngine, ForensicReportInput, MissionStatus,
};
use std::collections::BTreeMap;

#[test]
fn completes_all_7_missions_to_100_percent_and_issues_master_certificate() {
    let mut engine = CyberForgeEngine::new();
    let sid = engine.get_state().active_session_id.clone();

    // Mission 1
    engine.begin_mission("m1-network-assessment");
    engine.exec_command(&sid, "ip addr");
    engine.exec_command(&sid, "nmap -sn 10.42.0.0/24");
    engine.exec_command(&sid, "nmap -sV 10.42.0.20");
    engine.exec_command(&sid, "nmap -sV 10.42.0.25");
    engine.exec_command(&sid, "ufw status");
    let r1 = engine
        .submit_mission(
            "m1-network-assessment",
            "Restrict PostgreSQL 5432 with firewall VLAN segmentation and migrate anonymous FTP to SFTP.",
        )
        .unwrap();
    assert!(r1.score >= 80, "m1 score was {}", r1.score);
    assert_eq!(
        engine.get_state().progression.mission_progress["m1-network-assessment"].status,
        MissionStatus::Completed
    );

    // Mission 2
    engine.begin_mission("m2-vuln-web");
    engine.exec_command(&sid, "curl -I http://app.vulnshop.sim");
    engine.exec_command(&sid, "gobuster dir -u http://app.vulnshop.sim");
    engine.exec_command(&sid, "burpsuite --list");
    let mut vs_q = BTreeMap::new();
    vs_q.insert("query".into(), "' OR '1'='1".into());
    engine.vulnshop_action("search", &vs_q);
    engine.apply_remediation("vs-v-sqli");
    let r2 = engine
        .submit_mission(
            "m2-vuln-web",
            "Use parameterized prepared statements, output encode HTML, add CSP header, HttpOnly cookies, anti-CSRF tokens, and fix IDOR authorization.",
        )
        .unwrap();
    assert!(r2.score >= 80, "m2 score was {}", r2.score);
    assert_eq!(
        engine.get_state().progression.mission_progress["m2-vuln-web"].status,
        MissionStatus::Completed
    );

    // Mission 3
    engine.begin_mission("m3-nexbank-assessment");
    engine.exec_command(&sid, "nmap -sn 10.88.0.0/24");
    engine.exec_command(&sid, "curl http://api.nexbank.sim/api/dev/debug");
    engine.exec_command(&sid, "curl http://api.nexbank.sim/api/v1/accounts/1002");
    engine.exec_command(
        &sid,
        "sqlmap -u http://web.nexbank.sim/api/transactions?q=coffee --dbs",
    );
    engine.exec_command(&sid, "john ~/labs/nexbank_hashes.txt");
    engine.apply_remediation("nb-v-sqli");
    let r3 = engine
        .submit_mission(
            "m3-nexbank-assessment",
            "Use parameterized queries, server-side IDOR authorization, disable debug endpoints, migrate to bcrypt + MFA, restrict MySQL 3306, and add security headers.",
        )
        .unwrap();
    assert!(r3.score >= 80, "m3 score was {}", r3.score);
    assert_eq!(
        engine.get_state().progression.mission_progress["m3-nexbank-assessment"].status,
        MissionStatus::Completed
    );

    // Mission 4
    engine.begin_mission("m4-password-audit");
    engine.exec_command(&sid, "cat ~/labs/corp_hashes.txt");
    engine.exec_command(
        &sid,
        "john ~/labs/corp_hashes.txt --wordlist=~/wordlists/common.txt",
    );
    engine.exec_command(
        &sid,
        "hashcat -m 0 ~/labs/nexbank_hashes.txt ~/wordlists/common.txt",
    );
    engine.apply_remediation("corp-v-ssh");
    let r4 = engine
        .submit_mission(
            "m4-password-audit",
            "Replace unsalted MD5 with salted bcrypt or Argon2id, enforce >=12 length policy, lockout rules, and MFA.",
        )
        .unwrap();
    assert!(r4.score >= 80, "m4 score was {}", r4.score);
    assert_eq!(
        engine.get_state().progression.mission_progress["m4-password-audit"].status,
        MissionStatus::Completed
    );

    // Mission 5
    engine.begin_mission("m5-wireless-lab");
    engine.exec_command(&sid, "airodump-ng wlan0mon");
    engine.exec_command(&sid, "nmap -sn 192.168.100.0/24");
    engine.exec_command(&sid, "nmap -sV 192.168.100.20");
    engine.apply_remediation("hn-v-wep");
    let r5 = engine
        .submit_mission(
            "m5-wireless-lab",
            "Upgrade to WPA3-SAE or WPA2-CCMP, disable WPS, isolate IoT VLAN, disable Telnet, use TLS for MQTT, and rotate default router password.",
        )
        .unwrap();
    assert!(r5.score >= 80, "m5 score was {}", r5.score);
    assert_eq!(
        engine.get_state().progression.mission_progress["m5-wireless-lab"].status,
        MissionStatus::Completed
    );

    // Mission 6
    engine.begin_mission("m6-digital-forensics");
    engine.exec_command(&sid, "grep Failed /var/log/auth.log");
    engine.exec_command(&sid, "ps aux");
    engine.exec_command(&sid, "sha256sum /tmp/.cache_export.tar");
    engine
        .forensic_collect("case-ws-alice", "ev-c1-cron", None)
        .unwrap();
    engine
        .forensic_collect("case-ws-alice", "ev-c1-auth", None)
        .unwrap();
    engine
        .forensic_collect("case-ws-alice", "ev-c1-archive", None)
        .unwrap();
    engine.forensic_submit_report(
        "case-ws-alice",
        ForensicReportInput {
            executive_summary: "Workstation ws-alice showed SSH brute force against svc_backup, suspicious cron job, and staged archive.".into(),
            root_cause: "Weak SSH password and missing MFA allowed unauthorized access and persistence via /tmp/.sync_agent.".into(),
            impact_assessment: "Synthetic archive staged for anonymous FTP drop.".into(),
            containment_actions: "Disabled svc_backup, isolated ws-alice, preserved SHA-256 hashed artifacts.".into(),
            prevention_recommendations: "Enforce MFA, key-only SSH, disable anonymous FTP, and verify file hash integrity.".into(),
        },
    );
    let r6 = engine
        .submit_mission(
            "m6-digital-forensics",
            "Removed suspicious cron persistence /tmp/.sync_agent, preserved SHA-256 hash chain of custody, rotated svc_backup SSH credentials with MFA, and disabled FTP.",
        )
        .unwrap();
    assert!(r6.score >= 80, "m6 score was {}", r6.score);
    assert_eq!(
        engine.get_state().progression.mission_progress["m6-digital-forensics"].status,
        MissionStatus::Completed
    );

    // Mission 7
    engine.begin_mission("m7-advanced-incident");
    engine.exec_command(&sid, "wireshark -r ~/labs/packet_sample.log");
    let alert_ids: Vec<String> = engine
        .get_state()
        .soc_alerts
        .iter()
        .filter(|a| a.status == AlertStatus::New)
        .take(2)
        .map(|a| a.id.clone())
        .collect();
    for id in alert_ids {
        engine.update_alert_status(&id, AlertStatus::Resolved, Some("Investigated during Mission 7"));
    }
    engine
        .forensic_collect("case-meridian-breach", "ev-c2-web", None)
        .unwrap();
    engine
        .forensic_collect("case-meridian-breach", "ev-c2-db", None)
        .unwrap();
    engine
        .forensic_collect("case-meridian-breach", "ev-c2-ftp", None)
        .unwrap();
    engine.forensic_submit_report(
        "case-meridian-breach",
        ForensicReportInput {
            executive_summary: "Multi-host breach exploited backup disclosure, SQL injection, direct postgres 5432 access, anonymous FTP, and attempted log tamper.".into(),
            root_cause: "Lack of VLAN segmentation, unparameterized SQL, weak credentials, and exposed backup path.".into(),
            impact_assessment: "Synthetic employee table queried; SIEM forwarding prevented log deletion.".into(),
            containment_actions: "Blocked FTP 21 and PostgreSQL 5432, rotated service credentials.".into(),
            prevention_recommendations: "Apply firewall segmentation, least privilege, SIEM append-only forwarding, and remove backup routes.".into(),
        },
    );
    engine.apply_remediation("corp-v-ftp");
    engine.apply_remediation("corp-v-db");
    let r7 = engine
        .submit_mission(
            "m7-advanced-incident",
            "Remove /admin-backup, fix SQL injection, apply firewall segmentation on 5432, enforce least privilege, disable FTP, and protect SIEM from log tampering.",
        )
        .unwrap();
    assert!(r7.score >= 80, "m7 score was {}", r7.score);
    assert_eq!(
        engine.get_state().progression.mission_progress["m7-advanced-incident"].status,
        MissionStatus::Completed
    );

    assert!(mission_catalog().iter().all(|m| {
        engine.get_state().progression.mission_progress[&m.id].status == MissionStatus::Completed
    }));
    assert!(engine
        .get_state()
        .progression
        .certificates
        .iter()
        .any(|c| c.id == "cert-master"));
}

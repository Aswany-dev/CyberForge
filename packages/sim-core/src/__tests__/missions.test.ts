import { describe, it, expect } from 'vitest';
import { CyberForgeEngine } from '../engine.js';
import { MISSION_CATALOG } from '../missions/catalog.js';

describe('All 7 Missions End-to-End Playthrough', () => {
  it('completes every single mission to 100% and generates a valid completion report', () => {
    const engine = new CyberForgeEngine();
    const sid = engine.getState().activeSessionId;

    // Mission 1: First Network Assessment
    engine.beginMission('m1-network-assessment');
    engine.execCommand(sid, 'ip addr');
    engine.execCommand(sid, 'nmap -sn 10.42.0.0/24');
    engine.execCommand(sid, 'nmap -sV 10.42.0.20');
    engine.execCommand(sid, 'nmap -sV 10.42.0.25');
    engine.execCommand(sid, 'ufw status');
    const r1 = engine.submitMission('m1-network-assessment', 'Restrict PostgreSQL 5432 with firewall VLAN segmentation and migrate anonymous FTP to SFTP.');
    expect(r1?.score).toBeGreaterThanOrEqual(80);
    expect(engine.getState().progression.missionProgress['m1-network-assessment'].status).toBe('completed');

    // Mission 2: Vulnerable Web Application
    engine.beginMission('m2-vuln-web');
    engine.execCommand(sid, 'curl -I http://app.vulnshop.sim');
    engine.execCommand(sid, 'gobuster dir -u http://app.vulnshop.sim');
    engine.execCommand(sid, 'burpsuite --list');
    engine.vulnshopAction('search', { query: "' OR '1'='1" });
    engine.applyRemediation('vs-v-sqli');
    const r2 = engine.submitMission('m2-vuln-web', 'Use parameterized prepared statements, output encode HTML, add CSP header, HttpOnly cookies, anti-CSRF tokens, and fix IDOR authorization.');
    expect(r2?.score).toBeGreaterThanOrEqual(80);
    expect(engine.getState().progression.missionProgress['m2-vuln-web'].status).toBe('completed');

    // Mission 3: NexBank Security Assessment
    engine.beginMission('m3-nexbank-assessment');
    engine.execCommand(sid, 'nmap -sn 10.88.0.0/24');
    engine.execCommand(sid, 'curl http://api.nexbank.sim/api/dev/debug');
    engine.execCommand(sid, 'curl http://api.nexbank.sim/api/v1/accounts/1002');
    engine.execCommand(sid, 'sqlmap -u http://web.nexbank.sim/api/transactions?q=coffee --dbs');
    engine.execCommand(sid, 'john ~/labs/nexbank_hashes.txt');
    engine.applyRemediation('nb-v-sqli');
    const r3 = engine.submitMission('m3-nexbank-assessment', 'Use parameterized queries, server-side IDOR authorization, disable debug endpoints, migrate to bcrypt + MFA, restrict MySQL 3306, and add security headers.');
    expect(r3?.score).toBeGreaterThanOrEqual(80);
    expect(engine.getState().progression.missionProgress['m3-nexbank-assessment'].status).toBe('completed');

    // Mission 4: Password Security Investigation
    engine.beginMission('m4-password-audit');
    engine.execCommand(sid, 'cat ~/labs/corp_hashes.txt');
    engine.execCommand(sid, 'john ~/labs/corp_hashes.txt --wordlist=~/wordlists/common.txt');
    engine.execCommand(sid, 'hashcat -m 0 ~/labs/nexbank_hashes.txt ~/wordlists/common.txt');
    engine.applyRemediation('corp-v-ssh');
    const r4 = engine.submitMission('m4-password-audit', 'Replace unsalted MD5 with salted bcrypt or Argon2id, enforce >=12 length policy, lockout rules, and MFA.');
    expect(r4?.score).toBeGreaterThanOrEqual(80);
    expect(engine.getState().progression.missionProgress['m4-password-audit'].status).toBe('completed');

    // Mission 5: Wireless Security Lab
    engine.beginMission('m5-wireless-lab');
    engine.execCommand(sid, 'airodump-ng wlan0mon');
    engine.execCommand(sid, 'nmap -sn 192.168.100.0/24');
    engine.execCommand(sid, 'nmap -sV 192.168.100.20');
    engine.applyRemediation('hn-v-wep');
    const r5 = engine.submitMission('m5-wireless-lab', 'Upgrade to WPA3-SAE or WPA2-CCMP, disable WPS, isolate IoT VLAN, disable Telnet, use TLS for MQTT, and rotate default router password.');
    expect(r5?.score).toBeGreaterThanOrEqual(80);
    expect(engine.getState().progression.missionProgress['m5-wireless-lab'].status).toBe('completed');

    // Mission 6: Digital Forensics
    engine.beginMission('m6-digital-forensics');
    engine.execCommand(sid, 'grep Failed /var/log/auth.log');
    engine.execCommand(sid, 'ps aux');
    engine.execCommand(sid, 'sha256sum /tmp/.cache_export.tar');
    engine.forensicCollect('case-ws-alice', 'ev-c1-cron');
    engine.forensicCollect('case-ws-alice', 'ev-c1-auth');
    engine.forensicCollect('case-ws-alice', 'ev-c1-archive');
    engine.forensicSubmitReport('case-ws-alice', {
      executiveSummary: 'Workstation ws-alice showed SSH brute force against svc_backup, suspicious cron job, and staged archive.',
      rootCause: 'Weak SSH password and missing MFA allowed unauthorized access and persistence via /tmp/.sync_agent.',
      impactAssessment: 'Synthetic archive staged for anonymous FTP drop.',
      containmentActions: 'Disabled svc_backup, isolated ws-alice, preserved SHA-256 hashed artifacts.',
      preventionRecommendations: 'Enforce MFA, key-only SSH, disable anonymous FTP, and verify file hash integrity.',
    });
    const r6 = engine.submitMission('m6-digital-forensics', 'Removed suspicious cron persistence /tmp/.sync_agent, preserved SHA-256 hash chain of custody, rotated svc_backup SSH credentials with MFA, and disabled FTP.');
    expect(r6?.score).toBeGreaterThanOrEqual(80);
    expect(engine.getState().progression.missionProgress['m6-digital-forensics'].status).toBe('completed');

    // Mission 7: Advanced Incident Investigation
    engine.beginMission('m7-advanced-incident');
    engine.execCommand(sid, 'wireshark -r ~/labs/packet_sample.log');
    const alerts = engine.getState().socAlerts.slice(0, 2);
    for (const a of alerts) engine.updateAlertStatus(a.id, 'resolved', 'Investigated during Mission 7');
    engine.forensicCollect('case-meridian-breach', 'ev-c2-web');
    engine.forensicCollect('case-meridian-breach', 'ev-c2-db');
    engine.forensicCollect('case-meridian-breach', 'ev-c2-ftp');
    engine.forensicSubmitReport('case-meridian-breach', {
      executiveSummary: 'Multi-host breach exploited backup disclosure, SQL injection, direct postgres 5432 access, anonymous FTP, and attempted log tamper.',
      rootCause: 'Lack of VLAN segmentation, unparameterized SQL, weak credentials, and exposed backup path.',
      impactAssessment: 'Synthetic employee table queried; SIEM forwarding prevented log deletion.',
      containmentActions: 'Blocked FTP 21 and PostgreSQL 5432, rotated service credentials.',
      preventionRecommendations: 'Apply firewall segmentation, least privilege, SIEM append-only forwarding, and remove backup routes.',
    });
    engine.applyRemediation('corp-v-ftp');
    engine.applyRemediation('corp-v-db');
    const r7 = engine.submitMission('m7-advanced-incident', 'Remove /admin-backup, fix SQL injection, apply firewall segmentation on 5432, enforce least privilege, disable FTP, and protect SIEM from log tampering.');
    expect(r7?.score).toBeGreaterThanOrEqual(80);
    expect(engine.getState().progression.missionProgress['m7-advanced-incident'].status).toBe('completed');

    const completedAll = MISSION_CATALOG.every(
      (m) => engine.getState().progression.missionProgress[m.id]?.status === 'completed'
    );
    expect(completedAll).toBe(true);
    expect(engine.getState().progression.certificates.some((c) => c.id === 'cert-master')).toBe(true);
  });
});

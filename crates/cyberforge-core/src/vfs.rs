use std::collections::BTreeMap;

use regex::Regex;

use crate::common::iso_now;
use crate::hash::{md5_hex, sha1_hex, sha256_hex};
use crate::types::{SimProcess, VfsNode, VfsNodeType};
use crate::CYBERFORGE_VERSION;

pub fn normalize_path(path: &str, cwd: &str) -> String {
    let mut raw = path.trim().to_string();
    if raw.is_empty() || raw == "~" {
        return "/home/kali".to_string();
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        raw = format!("/home/kali/{rest}");
    }
    let base = if raw.starts_with('/') {
        raw
    } else {
        format!("{cwd}/{raw}")
    };
    let mut resolved: Vec<&str> = Vec::new();
    for part in base.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            resolved.pop();
        } else {
            resolved.push(part);
        }
    }
    format!("/{}", resolved.join("/"))
}

pub fn parent_dir(path: &str) -> String {
    let norm = normalize_path(path, "/");
    if norm == "/" {
        return "/".to_string();
    }
    match norm.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(idx) => norm[..idx].to_string(),
    }
}

pub fn base_name(path: &str) -> String {
    let norm = normalize_path(path, "/");
    if norm == "/" {
        return "/".to_string();
    }
    match norm.rfind('/') {
        Some(idx) => norm[idx + 1..].to_string(),
        None => norm,
    }
}

pub fn list_dir<'a>(
    vfs: &'a BTreeMap<String, VfsNode>,
    dir_path: &str,
    include_hidden: bool,
) -> Vec<&'a VfsNode> {
    let norm = normalize_path(dir_path, "/");
    let prefix = if norm == "/" {
        "/".to_string()
    } else {
        format!("{norm}/")
    };
    let mut results: Vec<&VfsNode> = vfs
        .values()
        .filter(|node| {
            if node.path == norm {
                return false;
            }
            let Some(rest) = node.path.strip_prefix(&prefix) else {
                return false;
            };
            if rest.contains('/') {
                return false;
            }
            if !include_hidden && (rest.starts_with('.') || node.hidden.unwrap_or(false)) {
                return false;
            }
            true
        })
        .collect();
    results.sort_by(|a, b| a.path.cmp(&b.path));
    results
}

pub fn make_dir(
    vfs: &mut BTreeMap<String, VfsNode>,
    path: &str,
    owner: &str,
) -> Result<(), String> {
    let norm = normalize_path(path, "/");
    if vfs.contains_key(&norm) {
        return Err(format!("mkdir: cannot create directory '{path}': File exists"));
    }
    let parent = parent_dir(&norm);
    match vfs.get(&parent) {
        Some(n) if n.node_type == VfsNodeType::Dir => {}
        _ => {
            return Err(format!(
                "mkdir: cannot create directory '{path}': No such file or directory"
            ))
        }
    }
    let now = iso_now();
    vfs.insert(
        norm.clone(),
        VfsNode {
            path: norm,
            node_type: VfsNodeType::Dir,
            permissions: "0755".to_string(),
            owner: owner.to_string(),
            group: owner.to_string(),
            content: None,
            size: 4096,
            created_at: now.clone(),
            modified_at: now.clone(),
            accessed_at: now,
            hidden: None,
            forensic_tag: None,
        },
    );
    Ok(())
}

pub fn ensure_dir_recursive(vfs: &mut BTreeMap<String, VfsNode>, path: &str, owner: &str) {
    let norm = normalize_path(path, "/");
    if norm == "/" {
        if !vfs.contains_key("/") {
            let now = iso_now();
            vfs.insert(
                "/".to_string(),
                VfsNode {
                    path: "/".to_string(),
                    node_type: VfsNodeType::Dir,
                    permissions: "0755".to_string(),
                    owner: owner.to_string(),
                    group: owner.to_string(),
                    content: None,
                    size: 4096,
                    created_at: now.clone(),
                    modified_at: now.clone(),
                    accessed_at: now,
                    hidden: None,
                    forensic_tag: None,
                },
            );
        }
        return;
    }
    ensure_dir_recursive(vfs, "/", "root");
    let mut cur = String::new();
    let now = iso_now();
    for part in norm.split('/').filter(|p| !p.is_empty()) {
        cur.push('/');
        cur.push_str(part);
        if !vfs.contains_key(&cur) {
            vfs.insert(
                cur.clone(),
                VfsNode {
                    path: cur.clone(),
                    node_type: VfsNodeType::Dir,
                    permissions: "0755".to_string(),
                    owner: owner.to_string(),
                    group: owner.to_string(),
                    content: None,
                    size: 4096,
                    created_at: now.clone(),
                    modified_at: now.clone(),
                    accessed_at: now.clone(),
                    hidden: None,
                    forensic_tag: None,
                },
            );
        }
    }
}

pub fn write_file(
    vfs: &mut BTreeMap<String, VfsNode>,
    path: &str,
    content: &str,
    append: bool,
    owner: &str,
    permissions: Option<&str>,
) -> Result<(), String> {
    let norm = normalize_path(path, "/");
    if let Some(existing) = vfs.get(&norm) {
        if existing.node_type == VfsNodeType::Dir {
            return Err(format!("{path}: Is a directory"));
        }
    }
    let parent = parent_dir(&norm);
    match vfs.get(&parent) {
        Some(n) if n.node_type == VfsNodeType::Dir => {}
        _ => return Err(format!("{path}: No such file or directory")),
    }
    let now = iso_now();
    if let Some(existing) = vfs.get_mut(&norm) {
        let next = if append {
            format!("{}{}", existing.content.as_deref().unwrap_or(""), content)
        } else {
            content.to_string()
        };
        existing.size = next.len();
        existing.content = Some(next);
        existing.modified_at = now.clone();
        existing.accessed_at = now;
    } else {
        let hidden = base_name(&norm).starts_with('.');
        vfs.insert(
            norm.clone(),
            VfsNode {
                path: norm,
                node_type: VfsNodeType::File,
                permissions: permissions.unwrap_or("0644").to_string(),
                owner: owner.to_string(),
                group: owner.to_string(),
                content: Some(content.to_string()),
                size: content.len(),
                created_at: now.clone(),
                modified_at: now.clone(),
                accessed_at: now,
                hidden: Some(hidden),
                forensic_tag: None,
            },
        );
    }
    Ok(())
}

pub fn format_permissions(node: &VfsNode) -> String {
    const MAP: [&str; 8] = ["---", "--x", "-w-", "-wx", "r--", "r-x", "rw-", "rwx"];
    let padded = format!("{:0>4}", node.permissions);
    let oct = &padded[padded.len().saturating_sub(3)..];
    let prefix = if node.node_type == VfsNodeType::Dir {
        'd'
    } else {
        '-'
    };
    let mut out = String::with_capacity(10);
    out.push(prefix);
    for ch in oct.chars() {
        let idx = ch.to_digit(8).unwrap_or(0) as usize;
        out.push_str(MAP[idx]);
    }
    out
}

pub fn apply_chmod(current_octal: &str, mode: &str) -> Option<String> {
    if (mode.len() == 3 || mode.len() == 4) && mode.chars().all(|c| ('0'..='7').contains(&c)) {
        return Some(format!("{:0>4}", mode));
    }
    let re = Regex::new(r"^([ugoa]*)([+\-=])([rwx]+)$").ok()?;
    let caps = re.captures(mode)?;
    let who = if caps[1].is_empty() { "a" } else { &caps[1] };
    let op = &caps[2];
    let perms = &caps[3];

    let padded = format!("{:0>4}", current_octal);
    let tail: Vec<u8> = padded[padded.len().saturating_sub(3)..]
        .chars()
        .map(|c| c.to_digit(8).unwrap_or(0) as u8)
        .collect();
    let mut u = tail[0];
    let mut g = tail[1];
    let mut o = tail[2];

    let mut bits = 0u8;
    if perms.contains('r') {
        bits |= 4;
    }
    if perms.contains('w') {
        bits |= 2;
    }
    if perms.contains('x') {
        bits |= 1;
    }

    let update = |val: u8| -> u8 {
        match op {
            "+" => val | bits,
            "-" => val & !bits,
            _ => bits,
        }
    };
    if who.contains('u') || who.contains('a') {
        u = update(u);
    }
    if who.contains('g') || who.contains('a') {
        g = update(g);
    }
    if who.contains('o') || who.contains('a') {
        o = update(o);
    }

    Some(format!("0{u}{g}{o}"))
}

pub fn find_nodes(
    vfs: &BTreeMap<String, VfsNode>,
    root_path: &str,
    name_pattern: Option<&str>,
    node_type: Option<VfsNodeType>,
) -> Vec<String> {
    let norm = normalize_path(root_path, "/");
    let prefix = if norm == "/" {
        "/".to_string()
    } else {
        format!("{norm}/")
    };
    let regex = name_pattern.and_then(|pat| {
        let mut expr = String::from("(?i)^");
        for ch in pat.chars() {
            match ch {
                '*' => expr.push_str(".*"),
                '?' => expr.push('.'),
                '.' | '+' | '^' | '$' | '{' | '}' | '(' | ')' | '|' | '[' | ']' | '\\' => {
                    expr.push('\\');
                    expr.push(ch);
                }
                _ => expr.push(ch),
            }
        }
        expr.push('$');
        Regex::new(&expr).ok()
    });

    let mut out: Vec<String> = vfs
        .values()
        .filter(|n| n.path == norm || n.path.starts_with(&prefix))
        .filter(|n| {
            if let Some(t) = node_type {
                if n.node_type != t {
                    return false;
                }
            }
            if let Some(ref re) = regex {
                if !re.is_match(&base_name(&n.path)) {
                    return false;
                }
            }
            true
        })
        .map(|n| n.path.clone())
        .collect();
    out.sort();
    out
}

#[allow(clippy::too_many_arguments)]
fn file_node(
    path: &str,
    content: String,
    owner: &str,
    group: &str,
    permissions: &str,
    modified_at: Option<&str>,
    hidden: Option<bool>,
    forensic_tag: Option<&str>,
) -> VfsNode {
    let name = path.rsplit('/').next().unwrap_or("");
    let ts = modified_at.unwrap_or("2026-12-28T08:15:00.000Z").to_string();
    let size = content.len();
    VfsNode {
        path: path.to_string(),
        node_type: VfsNodeType::File,
        permissions: permissions.to_string(),
        owner: owner.to_string(),
        group: group.to_string(),
        content: Some(content),
        size,
        created_at: "2026-12-20T09:00:00.000Z".to_string(),
        modified_at: ts.clone(),
        accessed_at: ts,
        hidden: Some(hidden.unwrap_or_else(|| name.starts_with('.'))),
        forensic_tag: forensic_tag.map(str::to_string),
    }
}

pub fn create_seed_vfs() -> BTreeMap<String, VfsNode> {
    let mut vfs = BTreeMap::new();
    let dirs = [
        "/",
        "/home/kali",
        "/home/kali/notes",
        "/home/kali/labs",
        "/home/kali/wordlists",
        "/home/kali/reports",
        "/home/kali/evidence",
        "/etc",
        "/var/log",
        "/var/log/forensics",
        "/tmp",
        "/opt/cyberforge",
        "/usr/share/wordlists",
    ];
    for d in dirs {
        ensure_dir_recursive(&mut vfs, d, if d.starts_with("/home/kali") { "kali" } else { "root" });
    }

    let files = vec![
        file_node(
            "/home/kali/README.txt",
            [
                "==========================================================",
                " CyberForge Kali Workstation (Isolated Simulation Sandbox)",
                " Tagline: Learn. Explore. Simulate. Secure.",
                "==========================================================",
                "",
                "Notice: Every target IP, domain (.sim), credential, and database",
                "record inside this environment is 100% synthetic.",
                "",
                "Active virtual ranges:",
                "  corporate : 10.42.0.0/24   (Meridian Tech Corp)",
                "  nexbank   : 10.88.0.0/24   (NexBank Virtual Banking)",
                "  homenet   : 192.168.100.0/24 (Personal Device Lab)",
                "  vulnshop  : 10.55.0.0/24   (VulnShop Web App Lab)",
                "",
                "Start exploring with: nmap -sn 10.42.0.0/24",
                "View all labs: ls ~/labs",
                "Type \"help\" or \"man nmap\" for contextual guidance.",
            ]
            .join("\n"),
            "kali",
            "kali",
            "0644",
            None,
            None,
            None,
        ),
        file_node(
            "/home/kali/notes/scope.txt",
            [
                "Authorized Assessment Scope (Simulated)",
                "----------------------------------------",
                "- Meridian Tech Corp: 10.42.0.0/24 (*.meridian.sim)",
                "- NexBank Virtual Banking: 10.88.0.0/24 (*.nexbank.sim)",
                "- HomeNet Wireless Lab: 192.168.100.0/24 (*.sim)",
                "- VulnShop Web Lab: 10.55.0.0/24 (*.vulnshop.sim)",
                "",
                "Out of scope: All public IPs and external domains.",
                "The CyberForge Isolation Guard enforces this boundary.",
            ]
            .join("\n"),
            "kali",
            "kali",
            "0644",
            None,
            None,
            None,
        ),
        file_node(
            "/home/kali/labs/nexbank_scope.txt",
            [
                "NexBank Security Assessment Brief",
                "Client: NexBank (Fictional Training Institution)",
                "Subnet: 10.88.0.0/24",
                "Primary Targets:",
                "  10.88.0.10  web.nexbank.sim     (Public banking site)",
                "  10.88.0.15  portal.nexbank.sim  (Employee portal)",
                "  10.88.0.20  api.nexbank.sim     (Internal JSON API)",
                "  10.88.0.25  auth.nexbank.sim    (Authentication service)",
                "  10.88.0.30  db-cust.nexbank.sim (Customer database)",
                "  10.88.0.35  db-tx.nexbank.sim   (Transaction database)",
                "  10.88.0.40  siem.nexbank.sim    (Security monitoring)",
            ]
            .join("\n"),
            "kali",
            "kali",
            "0644",
            None,
            None,
            None,
        ),
        file_node(
            "/home/kali/labs/corp_hashes.txt",
            [
                "# Meridian Tech Corp — Legacy Synthetic Password Audit Dump".to_string(),
                format!("svc_backup:{}", md5_hex("backup2024")),
                format!("j.carter:{}", md5_hex("Summer2025!")),
                format!("m.lin:{}", md5_hex("password123")),
                format!("helpdesk:{}", sha1_hex("meridian1")),
                format!("dev_stage:{}", md5_hex("qwerty123")),
                "a.patel:$2b$12$SYNT.7K9mPq2xV8nR4cW1eStrongSaltedExampleHash".to_string(),
            ]
            .join("\n"),
            "kali",
            "kali",
            "0644",
            None,
            None,
            Some("password-audit"),
        ),
        file_node(
            "/home/kali/labs/nexbank_hashes.txt",
            [
                "# NexBank Synthetic Customer Hash Sample".to_string(),
                format!("nadia.mansour:{}", md5_hex("nexbank123")),
                format!("tariq.hassan:{}", md5_hex("welcome1")),
                format!("elena.vance:{}", md5_hex("letmein")),
                format!("omar.khalil:{}", sha256_hex("K9#vQ2!mLp8$tR4z")),
            ]
            .join("\n"),
            "kali",
            "kali",
            "0644",
            None,
            None,
            Some("password-audit"),
        ),
        file_node(
            "/home/kali/wordlists/common.txt",
            [
                "password",
                "password123",
                "123456",
                "admin",
                "admin123",
                "qwerty123",
                "welcome1",
                "letmein",
                "backup2024",
                "Summer2025!",
                "meridian1",
                "nexbank123",
                "cyberforge",
                "root",
                "changeme",
                "spring2026",
                "dragon",
                "football",
            ]
            .join("\n"),
            "kali",
            "kali",
            "0644",
            None,
            None,
            None,
        ),
        file_node(
            "/home/kali/wordlists/dirs.txt",
            [
                "admin",
                "admin-backup",
                "api",
                "api/dev/debug",
                "api/v1/accounts",
                "backup",
                "config",
                "dashboard",
                "debug",
                "docs",
                "employee",
                "health",
                "login",
                "portal",
                "robots.txt",
                "server-status",
                "uploads",
                ".env",
                ".git",
            ]
            .join("\n"),
            "kali",
            "kali",
            "0644",
            None,
            None,
            None,
        ),
        file_node(
            "/home/kali/labs/packet_sample.log",
            [
                "08:11:02.104211 IP 10.42.0.30.51422 > 10.42.0.25.5432: Flags [S], seq 100231, win 64240, length 0",
                "08:11:02.105004 IP 10.42.0.25.5432 > 10.42.0.30.51422: Flags [S.], seq 992102, ack 100232, length 0",
                "08:11:04.220190 IP 10.42.0.5.44812 > 10.42.0.15.80: HTTP GET /admin-backup/config.bak",
                "08:11:04.224810 IP 10.42.0.15.80 > 10.42.0.5.44812: HTTP/1.1 200 OK (length 842)",
                "08:12:19.004120 IP 10.42.0.30.40918 > 10.42.0.20.21: FTP USER anonymous",
                "08:12:19.018412 IP 10.42.0.20.21 > 10.42.0.30.40918: 230 Anonymous access granted",
                "08:14:01.918200 IP 10.42.0.30.59201 > 10.42.0.15.22: SSH-2.0-OpenSSH_8.2p1 Failed password for admin",
            ]
            .join("\n"),
            "kali",
            "kali",
            "0644",
            None,
            None,
            None,
        ),
        file_node(
            "/home/kali/labs/.secret_hint.txt",
            "Hidden dotfile check succeeded! Use \"ls -la\" to inspect hidden files during recon and forensics.\n".to_string(),
            "kali",
            "kali",
            "0644",
            None,
            Some(true),
            None,
        ),
        file_node(
            "/usr/share/wordlists/rockyou-mini.txt",
            "123456\npassword\npassword123\nadmin123\nqwerty123\nwelcome1\nletmein\nbackup2024\nSummer2025!\nmeridian1\nnexbank123\n".to_string(),
            "kali",
            "kali",
            "0644",
            None,
            None,
            None,
        ),
        file_node(
            "/etc/hosts",
            [
                "127.0.0.1       localhost kali.cyberforge.sim",
                "10.42.0.1       rtr-core.meridian.sim",
                "10.42.0.15      web01.meridian.sim",
                "10.42.0.20      files01.meridian.sim",
                "10.42.0.25      db01.meridian.sim",
                "10.42.0.30      ws-alice.meridian.sim",
                "10.88.0.10      web.nexbank.sim",
                "10.88.0.15      portal.nexbank.sim",
                "10.88.0.20      api.nexbank.sim",
                "10.55.0.10      app.vulnshop.sim",
            ]
            .join("\n"),
            "root",
            "root",
            "0644",
            None,
            None,
            None,
        ),
        file_node(
            "/etc/passwd",
            [
                "root:x:0:0:root:/root:/bin/bash",
                "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
                "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin",
                "postgres:x:114:120:PostgreSQL administrator:/var/lib/postgresql:/bin/bash",
                "kali:x:1000:1000:CyberForge Analyst:/home/kali:/bin/bash",
                "svc_backup:x:1001:1001:Legacy Backup Agent:/opt/backup:/bin/bash",
            ]
            .join("\n"),
            "root",
            "root",
            "0644",
            None,
            None,
            None,
        ),
        file_node(
            "/var/log/syslog",
            [
                "Dec 28 08:00:01 kali systemd[1]: Started CyberForge Isolated Simulation Kernel.",
                "Dec 28 08:01:14 kali NetworkManager[412]: eth0 assigned virtual IP 10.42.0.5/24",
                "Dec 28 08:02:00 kali cron[518]: (root) CMD (synthetic-log-rotate --quiet)",
                "Dec 28 08:14:32 ws-alice svc-updater-tmp[2844]: WARNING outbound beacon simulated to 10.42.0.20:21",
                "Dec 28 08:15:10 ws-alice sudo[2901]: alice : TTY=pts/1 ; COMMAND=/bin/cat /etc/shadow",
            ]
            .join("\n"),
            "root",
            "adm",
            "0644",
            None,
            None,
            None,
        ),
        file_node(
            "/var/log/auth.log",
            [
                "Dec 28 08:09:11 web01 sshd[1821]: Failed password for invalid user admin from 10.42.0.30 port 49112 ssh2",
                "Dec 28 08:09:14 web01 sshd[1821]: Failed password for invalid user admin from 10.42.0.30 port 49113 ssh2",
                "Dec 28 08:09:17 web01 sshd[1821]: Failed password for invalid user root from 10.42.0.30 port 49114 ssh2",
                "Dec 28 08:09:20 web01 sshd[1821]: Failed password for svc_backup from 10.42.0.30 port 49115 ssh2",
                "Dec 28 08:09:24 web01 sshd[1825]: Accepted password for svc_backup from 10.42.0.30 port 49120 ssh2",
                "Dec 28 08:11:40 db01 postgres[902]: FATAL: password authentication failed for user \"postgres\"",
                "Dec 28 08:12:04 db01 postgres[908]: connection authorized: user=readonly database=meridian_corp",
            ]
            .join("\n"),
            "root",
            "adm",
            "0640",
            None,
            None,
            None,
        ),
        file_node(
            "/var/log/forensics/ws_alice_cron.txt",
            [
                "# /etc/cron.d/sys_cache_sync (Captured Forensic Copy)",
                "*/15 * * * * root /tmp/.sync_agent --archive /home/alice/projects --dest ftp://10.42.0.20/drop",
                "# Suspicious: non-standard hidden binary in /tmp executing every 15 minutes",
            ]
            .join("\n"),
            "root",
            "root",
            "0644",
            Some("2026-12-28T08:10:44.000Z"),
            None,
            Some("persistence-sim"),
        ),
        file_node(
            "/tmp/.cache_export.tar",
            "SYNTHETIC_ARCHIVE_HEADER::employees_q4.csv::projects_roadmap.pdf::sha256_marker=cf-ws-alice-001".to_string(),
            "alice",
            "alice",
            "0644",
            Some("2026-12-28T08:13:20.000Z"),
            Some(true),
            Some("staging"),
        ),
        file_node(
            "/opt/cyberforge/banner.txt",
            format!("CyberForge Isolated Range Engine v{CYBERFORGE_VERSION} — Strictly Synthetic Training Sandbox\n"),
            "root",
            "root",
            "0644",
            None,
            None,
            None,
        ),
    ];

    for f in files {
        vfs.insert(f.path.clone(), f);
    }
    vfs
}

pub fn create_seed_processes() -> Vec<SimProcess> {
    vec![
        SimProcess {
            pid: 1,
            user: "root".into(),
            cpu: 0.1,
            mem: 0.4,
            tty: "?".into(),
            stat: "Ss".into(),
            start: "08:00".into(),
            command: "/sbin/init --sim-sandbox".into(),
            suspicious: None,
        },
        SimProcess {
            pid: 412,
            user: "root".into(),
            cpu: 0.2,
            mem: 0.7,
            tty: "?".into(),
            stat: "Ssl".into(),
            start: "08:01".into(),
            command: "/usr/sbin/NetworkManager --virtual".into(),
            suspicious: None,
        },
        SimProcess {
            pid: 518,
            user: "root".into(),
            cpu: 0.0,
            mem: 0.2,
            tty: "?".into(),
            stat: "Ss".into(),
            start: "08:02".into(),
            command: "/usr/sbin/cron -f".into(),
            suspicious: None,
        },
        SimProcess {
            pid: 690,
            user: "postgres".into(),
            cpu: 0.6,
            mem: 2.1,
            tty: "?".into(),
            stat: "Ss".into(),
            start: "08:02".into(),
            command: "postgres: simulated cluster 16/main".into(),
            suspicious: None,
        },
        SimProcess {
            pid: 742,
            user: "www-data".into(),
            cpu: 0.4,
            mem: 1.5,
            tty: "?".into(),
            stat: "S".into(),
            start: "08:03".into(),
            command: "nginx: worker process (cyberforge-sim)".into(),
            suspicious: None,
        },
        SimProcess {
            pid: 1024,
            user: "kali".into(),
            cpu: 1.2,
            mem: 1.8,
            tty: "pts/0".into(),
            stat: "Ss".into(),
            start: "08:05".into(),
            command: "/bin/zsh -l (isolated)".into(),
            suspicious: None,
        },
        SimProcess {
            pid: 1188,
            user: "kali".into(),
            cpu: 0.3,
            mem: 0.9,
            tty: "pts/0".into(),
            stat: "S".into(),
            start: "08:06".into(),
            command: "cyberforge-agent --range-monitor".into(),
            suspicious: None,
        },
        SimProcess {
            pid: 2844,
            user: "alice".into(),
            cpu: 3.8,
            mem: 1.1,
            tty: "?".into(),
            stat: "Rl".into(),
            start: "08:14".into(),
            command: "/tmp/.sync_agent --watch /home/alice/projects".into(),
            suspicious: Some(true),
        },
    ]
}

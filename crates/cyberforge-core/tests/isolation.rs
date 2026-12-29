use cyberforge_core::CyberForgeEngine;
use std::fs;
use std::path::{Path, PathBuf};

const FORBIDDEN_PATTERNS: &[&str] = &[
    "std::process",
    "Command::new",
    "std::net",
    "TcpStream",
    "UdpSocket",
    "std::fs",
    "OpenOptions",
    "tokio::",
    "reqwest",
    "unsafe {",
];

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read src dir") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

#[test]
fn core_source_has_zero_host_io_process_network_or_unsafe_code() {
    let src_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect_rs_files(&src_dir, &mut files);
    assert!(files.len() > 10, "expected >10 Rust source files");

    for file in files {
        let content = fs::read_to_string(&file).expect("read rs file");
        for pat in FORBIDDEN_PATTERNS {
            assert!(
                !content.contains(pat),
                "Forbidden host I/O / unsafe pattern `{pat}` found in {}",
                file.display()
            );
        }
    }
}

#[test]
fn blocks_external_real_world_ips_and_domains_across_all_network_tools() {
    let mut engine = CyberForgeEngine::new();
    let sid = engine.get_state().active_session_id.clone();

    let blocked = [
        "ping 8.8.8.8",
        "nmap -sV 1.1.1.1",
        "curl https://google.com",
        "dig example.com",
        "whois github.com",
        "ssh admin@8.8.4.4",
        "gobuster dir -u https://example.org",
        "nikto -h http://realbank.com",
        "sqlmap -u http://example.com/search?q=1",
        "traceroute 9.9.9.9",
        "msfconsole -x \"set RHOSTS 8.8.8.8\"",
    ];

    for cmd in blocked {
        let res = engine.exec_command(&sid, cmd);
        assert_eq!(
            res.is_isolation_block,
            Some(true),
            "Expected isolation block for `{cmd}`, got: {}",
            res.output
        );
        assert!(
            res.output.contains("[ISOLATION GUARD]"),
            "Expected [ISOLATION GUARD] message for `{cmd}`, got: {}",
            res.output
        );
    }
}

#[test]
fn simulated_filesystem_commands_never_touch_host_os() {
    let probe = "/tmp/cf_rust_host_isolation_probe_do_not_create";
    let _ = fs::remove_file(probe);

    let mut engine = CyberForgeEngine::new();
    let sid = engine.get_state().active_session_id.clone();
    engine.exec_command(&sid, &format!("touch {probe}"));
    engine.exec_command(&sid, &format!("echo sandboxed > {probe}"));
    assert!(
        !Path::new(probe).exists(),
        "Simulated command must NEVER write to the real host filesystem!"
    );

    let cat_res = engine.exec_command(&sid, &format!("cat {probe}"));
    assert!(cat_res.output.contains("sandboxed"));
    engine.exec_command(&sid, &format!("rm {probe}"));
    assert!(!Path::new(probe).exists());
}

use cyberforge_core::{command_catalog, md5_hex, sha1_hex, sha256_hex, CyberForgeEngine};

#[test]
fn supports_linux_utilities_pipes_redirects_chmod_chown_find_grep_and_man() {
    let mut engine = CyberForgeEngine::new();
    let sid = engine.get_state().active_session_id.clone();

    assert_eq!(engine.exec_command(&sid, "pwd").output, "/home/kali");
    assert_eq!(engine.exec_command(&sid, "whoami").output, "kali");
    assert_eq!(engine.exec_command(&sid, "mkdir ~/testdir").exit_code, 0);
    assert_eq!(
        engine
            .exec_command(&sid, "echo \"alpha beta\" > ~/testdir/note.txt")
            .exit_code,
        0
    );
    assert!(engine
        .exec_command(&sid, "cat ~/testdir/note.txt")
        .output
        .contains("alpha beta"));
    assert_eq!(
        engine
            .exec_command(&sid, "cat /var/log/auth.log | grep Failed | head -n 2")
            .output
            .lines()
            .count(),
        2
    );
    assert!(engine
        .exec_command(&sid, "find /home/kali -name \"*.txt\"")
        .output
        .contains("README.txt"));
    assert!(engine
        .exec_command(&sid, "chmod 0600 ~/testdir/note.txt")
        .output
        .contains("0600"));
    assert!(engine
        .exec_command(&sid, "chmod u+x ~/testdir/note.txt")
        .output
        .contains("0700"));
    assert!(engine
        .exec_command(&sid, "chown root:adm ~/testdir/note.txt")
        .output
        .contains("root:adm"));
    assert_eq!(
        engine
            .exec_command(&sid, "cp ~/testdir/note.txt ~/testdir/copy.txt")
            .exit_code,
        0
    );
    assert_eq!(
        engine
            .exec_command(&sid, "mv ~/testdir/copy.txt ~/testdir/moved.txt")
            .exit_code,
        0
    );
    assert!(engine
        .exec_command(&sid, "stat ~/testdir/moved.txt")
        .output
        .contains("moved.txt"));
    assert!(engine
        .exec_command(&sid, "tail -n 2 /var/log/auth.log")
        .output
        .contains("postgres"));
    assert!(engine
        .exec_command(&sid, "ps aux")
        .output
        .contains(".sync_agent"));
    assert!(engine.exec_command(&sid, "top").output.contains("PID"));
    assert!(engine
        .exec_command(&sid, "ls -la ~/labs")
        .output
        .contains(".secret_hint.txt"));
    assert!(engine
        .exec_command(&sid, "man nmap")
        .output
        .contains("NMAP(1)"));
    assert!(engine
        .exec_command(&sid, "sudo id")
        .output
        .contains("uid=0(root)"));
    assert_eq!(engine.exec_command(&sid, "rm /var/log/auth.log").exit_code, 1);
    assert!(engine
        .get_state()
        .soc_alerts
        .iter()
        .any(|a| a.rule_id == "rule-tamper"));
}

#[test]
fn computes_deterministic_sha256_sha1_and_md5_vectors() {
    assert_eq!(
        sha256_hex("abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(md5_hex("abc"), "900150983cd24fb0d6963f7d28e17f72");
    assert_eq!(
        sha1_hex("abc"),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
}

#[test]
fn provides_autocomplete_and_syntax_hints() {
    let engine = CyberForgeEngine::new();
    let sid = engine.get_state().active_session_id.clone();

    let ac = engine.autocomplete(&sid, "nm");
    assert!(ac.suggestions.contains(&"nmap".to_string()));
    assert!(engine
        .autocomplete(&sid, "nmap -")
        .suggestions
        .contains(&"-sV".to_string()));
    assert!(!engine.autocomplete(&sid, "unknowncmd").validation.valid);
    assert!(command_catalog().len() >= 35);
}

#[test]
fn supports_simulated_msfconsole_without_real_exploits() {
    let mut engine = CyberForgeEngine::new();
    let sid = engine.get_state().active_session_id.clone();
    let res = engine.exec_command(
        &sid,
        "msfconsole -x \"use auxiliary/scanner/http/http_header_audit; set RHOSTS 10.88.0.10; check\"",
    );
    assert_eq!(res.exit_code, 0);
    assert!(res.output.contains("Safe Validation Complete"));
    assert!(res.output.contains("10.88.0.10"));
}

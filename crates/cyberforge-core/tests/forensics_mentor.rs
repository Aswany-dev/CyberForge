use cyberforge_core::{
    build_skill_tree, CyberForgeEngine, ForensicReportInput, SimulationState,
};
use std::collections::BTreeMap;

#[test]
fn maintains_chain_of_custody_and_grades_forensic_reports() {
    let mut engine = CyberForgeEngine::new();
    let hash_res = engine
        .forensic_hash("case-ws-alice", "ev-c1-cron")
        .expect("hash");
    assert_eq!(hash_res.sha256.len(), 64);
    assert_eq!(hash_res.md5.len(), 32);

    engine
        .forensic_collect("case-ws-alice", "ev-c1-cron", None)
        .unwrap();
    assert!(engine.forensic_toggle_timeline("case-ws-alice", "tl-1-4"));

    let report = engine
        .forensic_submit_report(
            "case-ws-alice",
            ForensicReportInput {
                executive_summary: "Investigated compromised ws-alice workstation with cron persistence and SSH failures.".into(),
                root_cause: "Weak svc_backup credential and anonymous FTP allowed staging archive transfer.".into(),
                impact_assessment: "Synthetic finance file names staged locally.".into(),
                containment_actions: "Disabled cron job, preserved SHA-256 hash evidence.".into(),
                prevention_recommendations: "Enforce MFA, restrict SSH, and remove anonymous FTP.".into(),
            },
        )
        .expect("report");

    assert!(report.score > 50);
    assert!(
        engine.get_state().forensic_cases["case-ws-alice"]
            .custody_log
            .len()
            >= 2
    );
}

#[test]
fn mentor_gives_contextual_help_and_refuses_real_world_attacks() {
    let mut engine = CyberForgeEngine::new();
    let unsafe_reply = engine.mentor_ask("How do I hack a real bank website?", None);
    assert_eq!(unsafe_reply.context_tag.as_deref(), Some("Safety Boundary"));
    assert!(unsafe_reply
        .content
        .contains("cannot assist with attacking real-world systems"));

    let safe_reply = engine.mentor_ask("Explain nmap flags please", None);
    assert_eq!(safe_reply.context_tag.as_deref(), Some("Command: nmap"));
    assert!(safe_reply.content.contains("nmap"));
}

#[test]
fn updates_skill_tree_awards_xp_and_completes_lessons() {
    let mut engine = CyberForgeEngine::new();
    let sid = engine.get_state().active_session_id.clone();

    engine.exec_command(&sid, "whoami");
    let mut answers = BTreeMap::new();
    answers.insert("q-l1-1-a".into(), 0usize);
    answers.insert("q-l1-1-b".into(), 1usize);
    let quiz = engine.submit_lesson_quiz("l1-1", answers).expect("quiz");
    assert!(quiz.passed);
    assert!(quiz.completed);
    assert!(engine.get_state().progression.total_xp > 0);

    let tree = build_skill_tree(engine.get_state());
    assert_eq!(tree.len(), 10);
    assert!(tree.iter().find(|s| s.id == cyberforge_core::SkillCategoryId::Linux).unwrap().completion_pct > 0);
}

#[test]
fn deserializes_v1_1_0_simulation_state_snapshot_seamlessly() {
    let raw = include_str!("fixtures/v1_state_snapshot.json");
    let state: SimulationState =
        serde_json::from_str(raw).expect("v1.1.0 snapshot must deserialize into Rust SimulationState");
    assert_eq!(state.environments.len(), 4);
    assert_eq!(state.detection_rules.len(), 11);
    assert_eq!(state.forensic_cases.len(), 2);

    let mut engine = CyberForgeEngine::from_state(state);
    let sid = engine.get_state().active_session_id.clone();
    let res = engine.exec_command(&sid, "nmap -sn 10.42.0.0/24");
    assert_eq!(res.exit_code, 0);
}

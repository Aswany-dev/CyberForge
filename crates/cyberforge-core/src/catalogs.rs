use std::collections::BTreeMap;
use std::sync::LazyLock;

use crate::types::{
    CommandDoc, CurriculumLevel, EnvironmentId, ForensicCase, KaliToolDoc, MissionDefinition,
    SyntheticHashRecord, VirtualEnvironment, VulnerabilityRecord,
};

static COMMANDS: LazyLock<Vec<CommandDoc>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../data/commands.json"))
        .expect("embedded commands.json must deserialize cleanly")
});

static CURRICULUM: LazyLock<Vec<CurriculumLevel>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../data/curriculum.json"))
        .expect("embedded curriculum.json must deserialize cleanly")
});

static KALI_TOOLS: LazyLock<Vec<KaliToolDoc>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../data/kali_tools.json"))
        .expect("embedded kali_tools.json must deserialize cleanly")
});

static MISSIONS: LazyLock<Vec<MissionDefinition>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../data/missions.json"))
        .expect("embedded missions.json must deserialize cleanly")
});

static ENVIRONMENTS: LazyLock<BTreeMap<EnvironmentId, VirtualEnvironment>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../data/environments.json"))
        .expect("embedded environments.json must deserialize cleanly")
});

static VULNERABILITIES: LazyLock<Vec<VulnerabilityRecord>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../data/vulnerabilities.json"))
        .expect("embedded vulnerabilities.json must deserialize cleanly")
});

static HASHES: LazyLock<Vec<SyntheticHashRecord>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../data/hashes.json"))
        .expect("embedded hashes.json must deserialize cleanly")
});

static FORENSIC_CASES: LazyLock<BTreeMap<String, ForensicCase>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../data/forensic_cases.json"))
        .expect("embedded forensic_cases.json must deserialize cleanly")
});

pub fn command_catalog() -> &'static [CommandDoc] {
    &COMMANDS
}

pub fn get_command_doc(name: &str) -> Option<&'static CommandDoc> {
    let lower = name.to_ascii_lowercase();
    COMMANDS.iter().find(|c| c.name == lower)
}

pub fn curriculum_levels() -> &'static [CurriculumLevel] {
    &CURRICULUM
}

pub fn kali_tool_docs() -> &'static [KaliToolDoc] {
    &KALI_TOOLS
}

pub fn mission_catalog() -> &'static [MissionDefinition] {
    &MISSIONS
}

pub fn seed_environments() -> BTreeMap<EnvironmentId, VirtualEnvironment> {
    ENVIRONMENTS.clone()
}

pub fn seed_vulnerabilities() -> Vec<VulnerabilityRecord> {
    VULNERABILITIES.clone()
}

pub fn seed_hashes() -> Vec<SyntheticHashRecord> {
    HASHES.clone()
}

pub fn seed_forensic_cases() -> BTreeMap<String, ForensicCase> {
    FORENSIC_CASES.clone()
}

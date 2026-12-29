use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EnvironmentId {
    Corporate,
    Nexbank,
    Homenet,
    Vulnshop,
}

impl EnvironmentId {
    pub fn as_str(&self) -> &'static str {
        match self {
            EnvironmentId::Corporate => "corporate",
            EnvironmentId::Nexbank => "nexbank",
            EnvironmentId::Homenet => "homenet",
            EnvironmentId::Vulnshop => "vulnshop",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "corporate" => Some(Self::Corporate),
            "nexbank" => Some(Self::Nexbank),
            "homenet" => Some(Self::Homenet),
            "vulnshop" => Some(Self::Vulnshop),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DifficultyLevel {
    Beginner,
    Standard,
    Hardened,
}

impl DifficultyLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Beginner => "beginner",
            Self::Standard => "standard",
            Self::Hardened => "hardened",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HostRole {
    Attacker,
    Router,
    Firewall,
    Dc,
    Web,
    Api,
    Auth,
    Files,
    Database,
    Workstation,
    Siem,
    Ap,
    Phone,
    Iot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HostStatus {
    Secure,
    Warning,
    Vulnerable,
    Compromised,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallProtocol {
    Tcp,
    Udp,
    Icmp,
    Any,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PortState {
    Open,
    Closed,
    Filtered,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkZone {
    External,
    Dmz,
    Internal,
    Data,
    Management,
    Iot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallAction {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallDirection {
    Inbound,
    Outbound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VulnStatus {
    Open,
    Discovered,
    Validated,
    Remediated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VfsNodeType {
    File,
    Dir,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SocCategory {
    Network,
    Auth,
    Web,
    Database,
    Filesystem,
    Wireless,
    Forensics,
    Defense,
    System,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertStatus {
    New,
    Investigating,
    Resolved,
    FalsePositive,
}

impl AlertStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Investigating => "investigating",
            Self::Resolved => "resolved",
            Self::FalsePositive => "false_positive",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttackStage {
    Attacker,
    Network,
    Service,
    Vulnerability,
    AuthDb,
    SocDetection,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkillCategoryId {
    Linux,
    Networking,
    Recon,
    Web,
    Database,
    Authentication,
    Pentest,
    Forensics,
    IncidentResponse,
    Defense,
}

impl SkillCategoryId {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Networking => "networking",
            Self::Recon => "recon",
            Self::Web => "web",
            Self::Database => "database",
            Self::Authentication => "authentication",
            Self::Pentest => "pentest",
            Self::Forensics => "forensics",
            Self::IncidentResponse => "incident_response",
            Self::Defense => "defense",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MissionStatus {
    NotStarted,
    InProgress,
    Completed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WorkspaceLayoutPreset {
    KaliTarget,
    KaliNetwork,
    KaliNexbank,
    RedBlue,
    MultiTerminal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ActivityCategory {
    Lesson,
    Terminal,
    Mission,
    Soc,
    Forensics,
    Defense,
    Achievement,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CertificateCategory {
    Academy,
    Mission,
    Forensics,
    Range,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkInterface {
    pub name: String,
    pub ip: String,
    pub subnet: String,
    pub mac: String,
    pub up: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortService {
    pub port: u16,
    pub protocol: Protocol,
    pub state: PortState,
    pub service: String,
    pub version: String,
    pub banner: String,
    pub encrypted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vulnerability_ids: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VirtualHost {
    pub id: String,
    pub env_id: EnvironmentId,
    pub hostname: String,
    pub fqdn: String,
    pub ip: String,
    pub role: HostRole,
    pub os: String,
    pub os_version: String,
    pub zone: NetworkZone,
    pub interfaces: Vec<NetworkInterface>,
    pub services: Vec<PortService>,
    pub security_status: HostStatus,
    pub discovered: bool,
    pub ports_scanned: bool,
    pub x: f64,
    pub y: f64,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkLink {
    pub id: String,
    pub from_host_id: String,
    pub to_host_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallRule {
    pub id: String,
    pub env_id: EnvironmentId,
    pub order: usize,
    pub enabled: bool,
    pub action: FirewallAction,
    pub direction: FirewallDirection,
    pub src: String,
    pub dst: String,
    pub port: String,
    pub protocol: FirewallProtocol,
    pub comment: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewFirewallRule {
    pub enabled: bool,
    pub action: FirewallAction,
    pub direction: FirewallDirection,
    pub src: String,
    pub dst: String,
    pub port: String,
    pub protocol: FirewallProtocol,
    pub comment: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WirelessAp {
    pub id: String,
    pub env_id: EnvironmentId,
    pub bssid: String,
    pub ssid: String,
    pub channel: u32,
    pub frequency: String,
    pub encryption: String,
    pub wps_enabled: bool,
    pub signal_dbm: i32,
    pub clients: u32,
    pub hidden: bool,
    pub security_notes: String,
    pub remediated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityHeaders {
    pub csp: bool,
    pub hsts: bool,
    pub x_frame_options: bool,
    pub x_content_type_options: bool,
    pub referrer_policy: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VirtualEnvironment {
    pub id: EnvironmentId,
    pub name: String,
    pub short_name: String,
    pub tagline: String,
    pub description: String,
    pub subnet: String,
    pub domain: String,
    pub difficulty: DifficultyLevel,
    pub attacker_ip: String,
    pub hosts: Vec<VirtualHost>,
    pub links: Vec<NetworkLink>,
    pub firewall_rules: Vec<FirewallRule>,
    pub wireless_aps: Vec<WirelessAp>,
    pub security_headers: SecurityHeaders,
    pub mfa_enabled: bool,
    pub password_policy_strong: bool,
    pub sqli_patched: bool,
    pub idor_patched: bool,
    pub xss_patched: bool,
    pub csrf_patched: bool,
    pub dev_endpoint_disabled: bool,
    pub default_creds_changed: bool,
    pub anon_ftp_disabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VulnerabilityRecord {
    pub id: String,
    pub env_id: EnvironmentId,
    pub host_id: String,
    pub title: String,
    pub category: String,
    pub severity: Severity,
    pub cvss: f64,
    pub cwe: String,
    pub status: VulnStatus,
    pub description: String,
    pub impact: String,
    pub remediation_steps: Vec<String>,
    pub remediation_action_id: String,
    pub detection_hint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovered_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediated_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VfsNode {
    pub path: String,
    #[serde(rename = "type")]
    pub node_type: VfsNodeType,
    pub permissions: String,
    pub owner: String,
    pub group: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    pub size: usize,
    pub created_at: String,
    pub modified_at: String,
    pub accessed_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hidden: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forensic_tag: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimProcess {
    pub pid: u32,
    pub user: String,
    pub cpu: f64,
    pub mem: f64,
    pub tty: String,
    pub stat: String,
    pub start: String,
    pub command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suspicious: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SocEvent {
    pub id: String,
    pub env_id: EnvironmentId,
    pub timestamp: String,
    pub source_ip: String,
    pub dest_ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dest_port: Option<u16>,
    pub protocol: String,
    pub host_id: String,
    pub category: SocCategory,
    pub event_type: String,
    pub severity: Severity,
    pub summary: String,
    pub raw_log: String,
    pub suspicious: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_rule_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SocAlert {
    pub id: String,
    pub env_id: EnvironmentId,
    pub rule_id: String,
    pub rule_name: String,
    pub severity: Severity,
    pub status: AlertStatus,
    pub title: String,
    pub why_suspicious: String,
    pub recommended_action: String,
    pub source_ip: String,
    pub target_host_id: String,
    pub created_at: String,
    pub updated_at: String,
    pub event_ids: Vec<String>,
    pub count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analyst_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DetectionRule {
    pub id: String,
    pub name: String,
    pub category: SocCategory,
    pub severity: Severity,
    pub enabled: bool,
    pub description: String,
    pub match_event_types: Vec<String>,
    pub threshold: u32,
    pub trigger_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttackStageEvent {
    pub id: String,
    pub env_id: EnvironmentId,
    pub timestamp: String,
    pub stage: AttackStage,
    pub label: String,
    pub command_or_action: String,
    pub target_host: String,
    pub why_it_worked: String,
    pub evidence_created: String,
    pub how_to_prevent: String,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapturedTrafficEntry {
    pub id: String,
    pub env_id: EnvironmentId,
    pub timestamp: String,
    pub method: String,
    pub url: String,
    pub host: String,
    pub path: String,
    pub query: String,
    pub status: u16,
    pub source_ip: String,
    pub request_headers: BTreeMap<String, String>,
    pub response_headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_body: Option<String>,
    pub response_preview: String,
    pub flags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyntheticCustomer {
    pub id: String,
    pub name: String,
    pub email: String,
    pub account_number: String,
    pub tier: String,
    pub balance: f64,
    pub password_hash: String,
    pub hash_algo: String,
    pub mfa_enabled: bool,
    pub role: String,
    pub last_login: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyntheticTransaction {
    pub id: String,
    pub account_number: String,
    pub merchant: String,
    pub category: String,
    pub amount: f64,
    pub direction: String,
    pub status: String,
    pub date: String,
    pub reference: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NexBankAuditLog {
    pub id: String,
    pub timestamp: String,
    pub actor: String,
    pub action: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyntheticShopUser {
    pub id: u32,
    pub username: String,
    pub email: String,
    pub role: String,
    pub password_hash: String,
    pub membership: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyntheticProduct {
    pub id: u32,
    pub sku: String,
    pub name: String,
    pub category: String,
    pub price: f64,
    pub stock: u32,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyntheticReview {
    pub id: i64,
    pub product_id: u32,
    pub author: String,
    pub rating: u8,
    pub comment: String,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contains_xss: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShopOrder {
    pub id: String,
    pub user_id: u32,
    pub item: String,
    pub total: f64,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CorporateEmployee {
    pub id: u32,
    pub name: String,
    pub dept: String,
    pub role: String,
    pub email: String,
    pub cleared: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CorporateAsset {
    pub id: String,
    pub host: String,
    pub owner: String,
    pub classification: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NexBankDb {
    pub customers: Vec<SyntheticCustomer>,
    pub transactions: Vec<SyntheticTransaction>,
    pub audit_logs: Vec<NexBankAuditLog>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VulnShopDb {
    pub users: Vec<SyntheticShopUser>,
    pub products: Vec<SyntheticProduct>,
    pub reviews: Vec<SyntheticReview>,
    pub orders: Vec<ShopOrder>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CorporateDb {
    pub employees: Vec<CorporateEmployee>,
    pub assets: Vec<CorporateAsset>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimulationDatabases {
    pub nexbank: NexBankDb,
    pub vulnshop: VulnShopDb,
    pub corporate: CorporateDb,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyntheticHashRecord {
    pub id: String,
    pub env_id: EnvironmentId,
    pub account: String,
    pub algorithm: String,
    pub hash: String,
    pub salted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plaintext: Option<String>,
    pub cracked: bool,
    pub policy_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandFlagDoc {
    pub flag: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandExample {
    pub cmd: String,
    pub explanation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandDoc {
    pub name: String,
    pub category: String,
    pub description: String,
    pub syntax: String,
    pub flags: Vec<CommandFlagDoc>,
    pub examples: Vec<CommandExample>,
    pub expected_output: String,
    pub common_mistakes: Vec<String>,
    pub security_relevance: String,
    pub man_page: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TerminalEntry {
    pub id: String,
    pub timestamp: String,
    pub cwd: String,
    pub command: String,
    pub output: String,
    pub exit_code: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_error: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_isolation_block: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MsfState {
    pub active: bool,
    #[serde(default)]
    pub module: Option<String>,
    pub rhosts: String,
    pub rport: String,
    pub target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TerminalSessionState {
    pub id: String,
    pub title: String,
    pub cwd: String,
    pub user: String,
    pub host: String,
    pub env_id: EnvironmentId,
    pub history: Vec<String>,
    pub entries: Vec<TerminalEntry>,
    pub msf: MsfState,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandResult {
    pub output: String,
    pub exit_code: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clear_screen: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_isolation_block: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovered_hosts: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovered_vulns: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub events_generated: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xp_earned: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MissionObjective {
    pub id: String,
    pub title: String,
    pub description: String,
    pub hint: String,
    #[serde(rename = "type")]
    pub obj_type: String,
    pub xp: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MissionDefinition {
    pub id: String,
    pub number: u32,
    pub title: String,
    pub env_id: EnvironmentId,
    pub difficulty: String,
    pub estimated_minutes: u32,
    pub story: String,
    pub briefing: String,
    pub learning_objectives: Vec<String>,
    pub available_tools: Vec<String>,
    pub starting_conditions: Vec<String>,
    pub recommended_layout: WorkspaceLayoutPreset,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forensic_case_id: Option<String>,
    pub objectives: Vec<MissionObjective>,
    pub hints: Vec<String>,
    pub xp_reward: u32,
    pub recommendation_prompt: String,
    pub key_recommendation_terms: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MissionReport {
    pub mission_id: String,
    pub mission_title: String,
    pub completed_at: String,
    pub score: u32,
    pub objectives_completed: usize,
    pub total_objectives: usize,
    pub hints_used: usize,
    pub findings_summary: Vec<String>,
    pub user_recommendations: String,
    pub recommended_best_practices: Vec<String>,
    pub xp_earned: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MissionProgress {
    pub mission_id: String,
    pub status: MissionStatus,
    pub completed_objective_ids: Vec<String>,
    pub hints_revealed: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_recommendations: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<MissionReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagramSpec {
    #[serde(rename = "type")]
    pub diagram_type: String,
    pub title: String,
    pub caption: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuizQuestion {
    pub id: String,
    pub question: String,
    pub options: Vec<String>,
    pub correct_index: usize,
    pub explanation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandExercise {
    pub prompt: String,
    pub suggested_command: String,
    pub validation_hint: String,
    pub match_regex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_env_id: Option<EnvironmentId>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LessonSection {
    pub heading: String,
    pub body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_block: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Lesson {
    pub id: String,
    pub level_number: u32,
    pub title: String,
    pub duration_minutes: u32,
    pub skill_category: SkillCategoryId,
    pub summary: String,
    pub sections: Vec<LessonSection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagram: Option<DiagramSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_commands: Option<Vec<String>>,
    pub exercise: CommandExercise,
    pub quiz: Vec<QuizQuestion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked_mission_id: Option<String>,
    pub linked_env_id: EnvironmentId,
    pub xp_reward: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CurriculumLevel {
    pub number: u32,
    pub title: String,
    pub description: String,
    pub skill_category: SkillCategoryId,
    pub badge: String,
    pub lessons: Vec<Lesson>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolExample {
    pub cmd: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KaliToolDoc {
    pub id: String,
    pub name: String,
    pub command: String,
    pub category: String,
    pub purpose: String,
    pub introduction: String,
    pub syntax: String,
    pub arguments: Vec<CommandFlagDoc>,
    pub examples: Vec<ToolExample>,
    pub common_errors: Vec<String>,
    pub defensive_considerations: Vec<String>,
    pub sample_env_id: EnvironmentId,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MacbTimestamps {
    pub modified: String,
    pub accessed: String,
    pub changed: String,
    pub born: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ForensicEvidenceItem {
    pub id: String,
    pub name: String,
    pub path: String,
    pub host_id: String,
    #[serde(rename = "type")]
    pub item_type: String,
    pub size_bytes: usize,
    pub content: String,
    pub macb: MacbTimestamps,
    pub owner: String,
    pub permissions: String,
    pub sha256: String,
    pub md5: String,
    pub suspicious: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suspicious_reason: Option<String>,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineEntry {
    pub id: String,
    pub timestamp: String,
    pub host_id: String,
    pub source: String,
    pub event: String,
    pub severity: Severity,
    pub suspicious: bool,
    pub flagged_by_user: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustodyLogEntry {
    pub id: String,
    pub evidence_id: String,
    pub evidence_name: String,
    pub action: String,
    pub actor: String,
    pub timestamp: String,
    pub sha256: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ForensicReport {
    pub case_id: String,
    pub case_title: String,
    pub executive_summary: String,
    pub root_cause: String,
    pub impact_assessment: String,
    pub containment_actions: String,
    pub prevention_recommendations: String,
    pub submitted_at: String,
    pub score: u32,
    pub feedback: Vec<String>,
    pub evidence_collected_count: usize,
    pub timeline_flagged_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ForensicCase {
    pub id: String,
    pub code: String,
    pub title: String,
    pub env_id: EnvironmentId,
    pub difficulty: String,
    pub summary: String,
    pub compromised_hosts: Vec<String>,
    pub evidence_items: Vec<ForensicEvidenceItem>,
    pub timeline: Vec<TimelineEntry>,
    pub custody_log: Vec<CustodyLogEntry>,
    pub collected_evidence_ids: Vec<String>,
    pub notes: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<ForensicReport>,
    pub expected_keywords: Vec<String>,
    pub xp_reward: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SkillNode {
    pub id: SkillCategoryId,
    pub name: String,
    pub description: String,
    pub xp: u32,
    pub level: u32,
    pub completion_pct: u32,
    pub prerequisites: Vec<SkillCategoryId>,
    pub linked_lesson_ids: Vec<String>,
    pub linked_mission_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Achievement {
    pub id: String,
    pub title: String,
    pub description: String,
    pub category: String,
    pub xp_bonus: u32,
    pub unlocked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unlocked_at: Option<String>,
    pub progress: u32,
    pub target: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DailyChallenge {
    pub id: String,
    pub title: String,
    pub description: String,
    pub env_id: EnvironmentId,
    pub suggested_command: String,
    pub xp_reward: u32,
    pub completed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivityEntry {
    pub id: String,
    pub timestamp: String,
    pub category: ActivityCategory,
    pub title: String,
    pub detail: String,
    pub xp_delta: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LessonProgress {
    pub lesson_id: String,
    pub exercise_passed: bool,
    pub quiz_answers: BTreeMap<String, usize>,
    pub quiz_passed: bool,
    pub completed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificateRecord {
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub issued_at: String,
    pub recipient: String,
    pub verification_code: String,
    pub category: CertificateCategory,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DailyActivityBucket {
    pub date: String,
    pub minutes: u32,
    pub xp: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecentLab {
    pub env_id: EnvironmentId,
    pub opened_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserProgression {
    pub username: String,
    pub rank_title: String,
    pub total_xp: u32,
    pub level: u32,
    pub streak_days: u32,
    pub last_active_date: String,
    pub learning_minutes: u32,
    pub commands_executed: u32,
    pub successful_commands: u32,
    pub daily_activity_minutes: Vec<DailyActivityBucket>,
    pub lesson_progress: BTreeMap<String, LessonProgress>,
    pub mission_progress: BTreeMap<String, MissionProgress>,
    pub skill_xp: BTreeMap<SkillCategoryId, u32>,
    pub achievements: Vec<Achievement>,
    pub daily_challenges: Vec<DailyChallenge>,
    pub certificates: Vec<CertificateRecord>,
    pub recent_labs: Vec<RecentLab>,
    pub activity_log: Vec<ActivityEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedWorkspaceLayout {
    pub id: String,
    pub name: String,
    pub preset: WorkspaceLayoutPreset,
    pub env_id: EnvironmentId,
    pub split_ratio: u32,
    pub show_attack_chain: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserSettings {
    pub theme: String,
    pub high_contrast: bool,
    pub reduced_motion: bool,
    pub terminal_font: String,
    pub terminal_font_size: u32,
    pub assistance_mode: String,
    pub sound_enabled: bool,
    pub show_line_numbers: bool,
    pub default_layout: WorkspaceLayoutPreset,
    pub learner_name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserSettingsPatch {
    pub theme: Option<String>,
    pub high_contrast: Option<bool>,
    pub reduced_motion: Option<bool>,
    pub terminal_font: Option<String>,
    pub terminal_font_size: Option<u32>,
    pub assistance_mode: Option<String>,
    pub sound_enabled: Option<bool>,
    pub show_line_numbers: Option<bool>,
    pub default_layout: Option<WorkspaceLayoutPreset>,
    pub learner_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MentorMessage {
    pub id: String,
    pub role: String,
    pub content: String,
    pub timestamp: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggestions: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MentorContext {
    pub active_page: Option<String>,
    pub active_lesson_id: Option<String>,
    pub active_mission_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NexBankSessionUser {
    pub id: String,
    pub name: String,
    pub email: String,
    pub role: String,
    pub account_number: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VulnShopSessionUser {
    pub id: u32,
    pub username: String,
    pub email: String,
    pub role: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebAppState {
    #[serde(default)]
    pub nexbank_user: Option<NexBankSessionUser>,
    #[serde(default)]
    pub vulnshop_user: Option<VulnShopSessionUser>,
    pub last_sql_query: String,
    #[serde(default)]
    pub last_xss_warning: Option<String>,
    #[serde(default)]
    pub last_csrf_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimulationState {
    pub version: u32,
    pub active_env_id: EnvironmentId,
    pub active_session_id: String,
    pub environments: BTreeMap<EnvironmentId, VirtualEnvironment>,
    pub vfs: BTreeMap<String, VfsNode>,
    pub processes: Vec<SimProcess>,
    pub vulnerabilities: Vec<VulnerabilityRecord>,
    pub captured_traffic: Vec<CapturedTrafficEntry>,
    pub soc_events: Vec<SocEvent>,
    pub soc_alerts: Vec<SocAlert>,
    pub detection_rules: Vec<DetectionRule>,
    pub attack_chain: Vec<AttackStageEvent>,
    pub databases: SimulationDatabases,
    pub hashes: Vec<SyntheticHashRecord>,
    pub terminal_sessions: BTreeMap<String, TerminalSessionState>,
    pub forensic_cases: BTreeMap<String, ForensicCase>,
    pub progression: UserProgression,
    pub settings: UserSettings,
    pub saved_workspaces: Vec<SavedWorkspaceLayout>,
    pub mentor_history: Vec<MentorMessage>,
    pub discovered_hosts_by_env: BTreeMap<EnvironmentId, Vec<String>>,
    pub inspected_alerts_count: u32,
    pub commands_history_global: Vec<String>,
    pub web_app_state: WebAppState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyntaxValidation {
    pub valid: bool,
    pub command_recognized: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AutocompleteResponse {
    pub suggestions: Vec<String>,
    pub validation: SyntaxValidation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemediationResult {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vuln: Option<VulnerabilityRecord>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuizResult {
    pub passed: bool,
    pub correct_count: usize,
    pub total: usize,
    pub completed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ForensicReportInput {
    #[serde(default)]
    pub executive_summary: String,
    #[serde(default)]
    pub root_cause: String,
    #[serde(default)]
    pub impact_assessment: String,
    #[serde(default)]
    pub containment_actions: String,
    #[serde(default)]
    pub prevention_recommendations: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ForensicHashes {
    pub sha256: String,
    pub md5: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogsPayload {
    pub commands_count: usize,
    pub missions: Vec<MissionDefinition>,
    pub curriculum: Vec<CurriculumLevel>,
    pub tools: Vec<KaliToolDoc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HydratedPayload {
    pub state: SimulationState,
    pub skill_tree: Vec<SkillNode>,
    pub catalogs: CatalogsPayload,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MutationPayload {
    pub state: SimulationState,
    pub skill_tree: Vec<SkillNode>,
}

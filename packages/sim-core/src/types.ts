export type EnvironmentId = 'corporate' | 'nexbank' | 'homenet' | 'vulnshop';

export type DifficultyLevel = 'beginner' | 'standard' | 'hardened';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type HostRole =
  | 'attacker'
  | 'router'
  | 'firewall'
  | 'dc'
  | 'web'
  | 'api'
  | 'auth'
  | 'files'
  | 'database'
  | 'workstation'
  | 'siem'
  | 'ap'
  | 'phone'
  | 'iot';

export type HostStatus = 'secure' | 'warning' | 'vulnerable' | 'compromised';

export interface NetworkInterface {
  name: string;
  ip: string;
  subnet: string;
  mac: string;
  up: boolean;
}

export interface PortService {
  port: number;
  protocol: 'tcp' | 'udp';
  state: 'open' | 'closed' | 'filtered';
  service: string;
  version: string;
  banner: string;
  encrypted: boolean;
  vulnerabilityIds?: string[];
}

export interface VirtualHost {
  id: string;
  envId: EnvironmentId;
  hostname: string;
  fqdn: string;
  ip: string;
  role: HostRole;
  os: string;
  osVersion: string;
  zone: 'external' | 'dmz' | 'internal' | 'data' | 'management' | 'iot';
  interfaces: NetworkInterface[];
  services: PortService[];
  securityStatus: HostStatus;
  discovered: boolean;
  portsScanned: boolean;
  x: number;
  y: number;
  description: string;
  owner?: string;
}

export interface NetworkLink {
  id: string;
  fromHostId: string;
  toHostId: string;
  label?: string;
  encrypted?: boolean;
}

export interface FirewallRule {
  id: string;
  envId: EnvironmentId;
  order: number;
  enabled: boolean;
  action: 'allow' | 'deny';
  direction: 'inbound' | 'outbound';
  src: string; // 'any' | IP | CIDR prefix
  dst: string; // 'any' | host IP | CIDR prefix
  port: string; // 'any' | '5432' | '80,443'
  protocol: 'tcp' | 'udp' | 'icmp' | 'any';
  comment: string;
}

export interface WirelessAP {
  id: string;
  envId: EnvironmentId;
  bssid: string;
  ssid: string;
  channel: number;
  frequency: '2.4 GHz' | '5 GHz';
  encryption: 'OPEN' | 'WEP' | 'WPA2-CCMP' | 'WPA3-SAE';
  wpsEnabled: boolean;
  signalDbm: number;
  clients: number;
  hidden: boolean;
  securityNotes: string;
  remediated: boolean;
}

export interface VirtualEnvironment {
  id: EnvironmentId;
  name: string;
  shortName: string;
  tagline: string;
  description: string;
  subnet: string;
  domain: string;
  difficulty: DifficultyLevel;
  attackerIp: string;
  hosts: VirtualHost[];
  links: NetworkLink[];
  firewallRules: FirewallRule[];
  wirelessAps: WirelessAP[];
  securityHeaders: {
    csp: boolean;
    hsts: boolean;
    xFrameOptions: boolean;
    xContentTypeOptions: boolean;
    referrerPolicy: boolean;
  };
  mfaEnabled: boolean;
  passwordPolicyStrong: boolean;
  sqliPatched: boolean;
  idorPatched: boolean;
  xssPatched: boolean;
  csrfPatched: boolean;
  devEndpointDisabled: boolean;
  defaultCredsChanged: boolean;
  anonFtpDisabled: boolean;
}

export type VulnStatus = 'open' | 'discovered' | 'validated' | 'remediated';

export interface VulnerabilityRecord {
  id: string;
  envId: EnvironmentId;
  hostId: string;
  title: string;
  category:
    | 'Network'
    | 'Web'
    | 'Database'
    | 'Authentication'
    | 'Access Control'
    | 'Configuration'
    | 'Wireless'
    | 'Cryptography';
  severity: Severity;
  cvss: number;
  cwe: string;
  status: VulnStatus;
  description: string;
  impact: string;
  remediationSteps: string[];
  remediationActionId: string;
  detectionHint: string;
  discoveredAt?: string;
  remediatedAt?: string;
}

export interface VfsNode {
  path: string;
  type: 'file' | 'dir';
  permissions: string; // octal string e.g. '0644'
  owner: string;
  group: string;
  content?: string;
  size: number;
  createdAt: string;
  modifiedAt: string;
  accessedAt: string;
  hidden?: boolean;
  forensicTag?: string;
}

export interface SimProcess {
  pid: number;
  user: string;
  cpu: number;
  mem: number;
  tty: string;
  stat: string;
  start: string;
  command: string;
  suspicious?: boolean;
}

export interface SocEvent {
  id: string;
  envId: EnvironmentId;
  timestamp: string;
  sourceIp: string;
  destIp: string;
  destPort?: number;
  protocol: string;
  hostId: string;
  category:
    | 'network'
    | 'auth'
    | 'web'
    | 'database'
    | 'filesystem'
    | 'wireless'
    | 'forensics'
    | 'defense'
    | 'system';
  eventType: string;
  severity: Severity;
  summary: string;
  rawLog: string;
  suspicious: boolean;
  matchedRuleId?: string;
}

export type AlertStatus = 'new' | 'investigating' | 'resolved' | 'false_positive';

export interface SocAlert {
  id: string;
  envId: EnvironmentId;
  ruleId: string;
  ruleName: string;
  severity: Severity;
  status: AlertStatus;
  title: string;
  whySuspicious: string;
  recommendedAction: string;
  sourceIp: string;
  targetHostId: string;
  createdAt: string;
  updatedAt: string;
  eventIds: string[];
  count: number;
  analystNote?: string;
}

export interface DetectionRule {
  id: string;
  name: string;
  category: SocEvent['category'];
  severity: Severity;
  enabled: boolean;
  description: string;
  matchEventTypes: string[];
  threshold: number;
  triggerCount: number;
}

export interface AttackStageEvent {
  id: string;
  envId: EnvironmentId;
  timestamp: string;
  stage: 'attacker' | 'network' | 'service' | 'vulnerability' | 'auth_db' | 'soc_detection';
  label: string;
  commandOrAction: string;
  targetHost: string;
  whyItWorked: string;
  evidenceCreated: string;
  howToPrevent: string;
  severity: Severity;
  blocked?: boolean;
}

export interface CapturedTrafficEntry {
  id: string;
  envId: EnvironmentId;
  timestamp: string;
  method: string;
  url: string;
  host: string;
  path: string;
  query: string;
  status: number;
  sourceIp: string;
  requestHeaders: Record<string, string>;
  responseHeaders: Record<string, string>;
  requestBody?: string;
  responsePreview: string;
  flags: string[]; // e.g. 'SQLi', 'IDOR', 'XSS', 'Missing CSP', 'Dev Endpoint'
}

export interface SyntheticCustomer {
  id: string;
  name: string;
  email: string;
  accountNumber: string;
  tier: 'Standard' | 'Premier' | 'Business';
  balance: number;
  passwordHash: string;
  hashAlgo: 'MD5' | 'SHA256' | 'bcrypt-sim';
  mfaEnabled: boolean;
  role: 'customer' | 'employee' | 'admin';
  lastLogin: string;
}

export interface SyntheticTransaction {
  id: string;
  accountNumber: string;
  merchant: string;
  category: string;
  amount: number;
  direction: 'debit' | 'credit';
  status: 'completed' | 'pending' | 'flagged';
  date: string;
  reference: string;
}

export interface SyntheticShopUser {
  id: number;
  username: string;
  email: string;
  role: 'shopper' | 'moderator' | 'admin';
  passwordHash: string;
  membership: string;
}

export interface SyntheticProduct {
  id: number;
  sku: string;
  name: string;
  category: string;
  price: number;
  stock: number;
  description: string;
}

export interface SyntheticReview {
  id: number;
  productId: number;
  author: string;
  rating: number;
  comment: string;
  createdAt: string;
  containsXss?: boolean;
}

export interface SyntheticHashRecord {
  id: string;
  envId: EnvironmentId;
  account: string;
  algorithm: 'MD5' | 'SHA1' | 'SHA256' | 'bcrypt-sim';
  hash: string;
  salted: boolean;
  plaintext?: string; // only used internally by john/hashcat dictionary simulator
  cracked: boolean;
  policyNote: string;
}

export interface CommandFlagDoc {
  flag: string;
  description: string;
}

export interface CommandDoc {
  name: string;
  category:
    | 'Linux Utilities'
    | 'Networking'
    | 'Network Assessment'
    | 'Web Security'
    | 'Password Security'
    | 'Penetration Testing'
    | 'Wireless Security'
    | 'Digital Forensics';
  description: string;
  syntax: string;
  flags: CommandFlagDoc[];
  examples: { cmd: string; explanation: string }[];
  expectedOutput: string;
  commonMistakes: string[];
  securityRelevance: string;
  manPage: string;
}

export interface TerminalEntry {
  id: string;
  timestamp: string;
  cwd: string;
  command: string;
  output: string;
  exitCode: number;
  isError?: boolean;
  isIsolationBlock?: boolean;
  hint?: string;
}

export interface MsfState {
  active: boolean;
  module: string | null;
  rhosts: string;
  rport: string;
  target: string;
}

export interface TerminalSessionState {
  id: string;
  title: string;
  cwd: string;
  user: string;
  host: string;
  envId: EnvironmentId;
  history: string[];
  entries: TerminalEntry[];
  msf: MsfState;
  createdAt: string;
}

export interface CommandResult {
  output: string;
  exitCode: number;
  clearScreen?: boolean;
  isIsolationBlock?: boolean;
  hint?: string;
  discoveredHosts?: string[];
  discoveredVulns?: string[];
  eventsGenerated?: number;
  xpEarned?: number;
}

export interface MissionObjective {
  id: string;
  title: string;
  description: string;
  hint: string;
  type: 'command' | 'discovery' | 'vuln' | 'soc' | 'forensics' | 'remediation' | 'manual_report';
  xp: number;
}

export interface MissionDefinition {
  id: string;
  number: number;
  title: string;
  envId: EnvironmentId;
  difficulty: 'Beginner' | 'Intermediate' | 'Advanced';
  estimatedMinutes: number;
  story: string;
  briefing: string;
  learningObjectives: string[];
  availableTools: string[];
  startingConditions: string[];
  recommendedLayout: WorkspaceLayoutPreset;
  forensicCaseId?: string;
  objectives: MissionObjective[];
  hints: string[];
  xpReward: number;
  recommendationPrompt: string;
  keyRecommendationTerms: string[];
}

export interface MissionReport {
  missionId: string;
  missionTitle: string;
  completedAt: string;
  score: number;
  objectivesCompleted: number;
  totalObjectives: number;
  hintsUsed: number;
  findingsSummary: string[];
  userRecommendations: string;
  recommendedBestPractices: string[];
  xpEarned: number;
}

export interface MissionProgress {
  missionId: string;
  status: 'not_started' | 'in_progress' | 'completed';
  completedObjectiveIds: string[];
  hintsRevealed: number;
  startedAt?: string;
  completedAt?: string;
  userRecommendations?: string;
  report?: MissionReport;
}

export interface DiagramSpec {
  type: 'linux_fs' | 'osi_tcp' | 'subnet' | 'http_flow' | 'sqli_flow' | 'hash_salt' | 'auth_mfa' | 'soc_pipeline' | 'wifi_sec' | 'forensics_chain';
  title: string;
  caption: string;
}

export interface QuizQuestion {
  id: string;
  question: string;
  options: string[];
  correctIndex: number;
  explanation: string;
}

export interface CommandExercise {
  prompt: string;
  suggestedCommand: string;
  validationHint: string;
  matchRegex: string; // evaluated against executed command string
  requireEnvId?: EnvironmentId;
}

export interface Lesson {
  id: string;
  levelNumber: number;
  title: string;
  durationMinutes: number;
  skillCategory: SkillCategoryId;
  summary: string;
  sections: { heading: string; body: string; codeBlock?: string }[];
  diagram?: DiagramSpec;
  keyCommands?: string[];
  exercise: CommandExercise;
  quiz: QuizQuestion[];
  linkedMissionId?: string;
  linkedEnvId: EnvironmentId;
  xpReward: number;
}

export interface CurriculumLevel {
  number: number;
  title: string;
  description: string;
  skillCategory: SkillCategoryId;
  badge: string;
  lessons: Lesson[];
}

export interface KaliToolDoc {
  id: string;
  name: string;
  command: string;
  category:
    | 'Information Gathering'
    | 'Network Discovery'
    | 'Vulnerability Assessment'
    | 'Web Application Testing'
    | 'Password Auditing'
    | 'Wireless Security'
    | 'Traffic Analysis'
    | 'Digital Forensics';
  purpose: string;
  introduction: string;
  syntax: string;
  arguments: CommandFlagDoc[];
  examples: { cmd: string; note: string }[];
  commonErrors: string[];
  defensiveConsiderations: string[];
  sampleEnvId: EnvironmentId;
}

export interface ForensicEvidenceItem {
  id: string;
  name: string;
  path: string;
  hostId: string;
  type: 'file' | 'log' | 'archive' | 'process' | 'metadata';
  sizeBytes: number;
  content: string;
  macb: {
    modified: string;
    accessed: string;
    changed: string;
    born: string;
  };
  owner: string;
  permissions: string;
  sha256: string;
  md5: string;
  suspicious: boolean;
  suspiciousReason?: string;
  tags: string[];
}

export interface TimelineEntry {
  id: string;
  timestamp: string;
  hostId: string;
  source: string;
  event: string;
  severity: Severity;
  suspicious: boolean;
  flaggedByUser: boolean;
}

export interface CustodyLogEntry {
  id: string;
  evidenceId: string;
  evidenceName: string;
  action: 'collected' | 'hashed' | 'verified' | 'exported';
  actor: string;
  timestamp: string;
  sha256: string;
  note: string;
}

export interface ForensicReport {
  caseId: string;
  caseTitle: string;
  executiveSummary: string;
  rootCause: string;
  impactAssessment: string;
  containmentActions: string;
  preventionRecommendations: string;
  submittedAt: string;
  score: number;
  feedback: string[];
  evidenceCollectedCount: number;
  timelineFlaggedCount: number;
}

export interface ForensicCase {
  id: string;
  code: string;
  title: string;
  envId: EnvironmentId;
  difficulty: 'Intermediate' | 'Advanced';
  summary: string;
  compromisedHosts: string[];
  evidenceItems: ForensicEvidenceItem[];
  timeline: TimelineEntry[];
  custodyLog: CustodyLogEntry[];
  collectedEvidenceIds: string[];
  notes: string;
  report?: ForensicReport;
  expectedKeywords: string[];
  xpReward: number;
}

export type SkillCategoryId =
  | 'linux'
  | 'networking'
  | 'recon'
  | 'web'
  | 'database'
  | 'authentication'
  | 'pentest'
  | 'forensics'
  | 'incident_response'
  | 'defense';

export interface SkillNode {
  id: SkillCategoryId;
  name: string;
  description: string;
  xp: number;
  level: number;
  completionPct: number;
  prerequisites: SkillCategoryId[];
  linkedLessonIds: string[];
  linkedMissionIds: string[];
}

export interface Achievement {
  id: string;
  title: string;
  description: string;
  category: 'Academy' | 'Recon' | 'Web' | 'Defense' | 'Forensics' | 'Missions' | 'Mastery';
  xpBonus: number;
  unlocked: boolean;
  unlockedAt?: string;
  progress: number;
  target: number;
}

export interface DailyChallenge {
  id: string;
  title: string;
  description: string;
  envId: EnvironmentId;
  suggestedCommand: string;
  xpReward: number;
  completed: boolean;
  completedAt?: string;
}

export interface ActivityEntry {
  id: string;
  timestamp: string;
  category: 'lesson' | 'terminal' | 'mission' | 'soc' | 'forensics' | 'defense' | 'achievement';
  title: string;
  detail: string;
  xpDelta: number;
}

export interface LessonProgress {
  lessonId: string;
  exercisePassed: boolean;
  quizAnswers: Record<string, number>;
  quizPassed: boolean;
  completed: boolean;
  completedAt?: string;
}

export interface CertificateRecord {
  id: string;
  title: string;
  subtitle: string;
  issuedAt: string;
  recipient: string;
  verificationCode: string;
  category: 'academy' | 'mission' | 'forensics' | 'range';
}

export interface UserProgression {
  username: string;
  rankTitle: string;
  totalXp: number;
  level: number;
  streakDays: number;
  lastActiveDate: string;
  learningMinutes: number;
  commandsExecuted: number;
  successfulCommands: number;
  dailyActivityMinutes: { date: string; minutes: number; xp: number }[];
  lessonProgress: Record<string, LessonProgress>;
  missionProgress: Record<string, MissionProgress>;
  skillXp: Record<SkillCategoryId, number>;
  achievements: Achievement[];
  dailyChallenges: DailyChallenge[];
  certificates: CertificateRecord[];
  recentLabs: { envId: EnvironmentId; openedAt: string }[];
  activityLog: ActivityEntry[];
}

export type WorkspaceLayoutPreset =
  | 'kali-target'
  | 'kali-network'
  | 'kali-nexbank'
  | 'red-blue'
  | 'multi-terminal';

export interface SavedWorkspaceLayout {
  id: string;
  name: string;
  preset: WorkspaceLayoutPreset;
  envId: EnvironmentId;
  splitRatio: number;
  showAttackChain: boolean;
  createdAt: string;
}

export interface UserSettings {
  theme: 'dark' | 'light';
  highContrast: boolean;
  reducedMotion: boolean;
  terminalFont: 'JetBrains Mono' | 'Fira Code' | 'IBM Plex Mono';
  terminalFontSize: number;
  assistanceMode: 'guided' | 'standard' | 'independent';
  soundEnabled: boolean;
  showLineNumbers: boolean;
  defaultLayout: WorkspaceLayoutPreset;
  learnerName: string;
}

export interface MentorMessage {
  id: string;
  role: 'user' | 'mentor';
  content: string;
  timestamp: string;
  contextTag?: string;
  suggestions?: string[];
}

export interface SimulationState {
  version: number;
  activeEnvId: EnvironmentId;
  activeSessionId: string;
  environments: Record<EnvironmentId, VirtualEnvironment>;
  vfs: Record<string, VfsNode>;
  processes: SimProcess[];
  vulnerabilities: VulnerabilityRecord[];
  capturedTraffic: CapturedTrafficEntry[];
  socEvents: SocEvent[];
  socAlerts: SocAlert[];
  detectionRules: DetectionRule[];
  attackChain: AttackStageEvent[];
  databases: {
    nexbank: {
      customers: SyntheticCustomer[];
      transactions: SyntheticTransaction[];
      auditLogs: { id: string; timestamp: string; actor: string; action: string; detail: string }[];
    };
    vulnshop: {
      users: SyntheticShopUser[];
      products: SyntheticProduct[];
      reviews: SyntheticReview[];
      orders: { id: string; userId: number; item: string; total: number; status: string }[];
    };
    corporate: {
      employees: { id: number; name: string; dept: string; role: string; email: string; cleared: boolean }[];
      assets: { id: string; host: string; owner: string; classification: string }[];
    };
  };
  hashes: SyntheticHashRecord[];
  terminalSessions: Record<string, TerminalSessionState>;
  forensicCases: Record<string, ForensicCase>;
  progression: UserProgression;
  settings: UserSettings;
  savedWorkspaces: SavedWorkspaceLayout[];
  mentorHistory: MentorMessage[];
  discoveredHostsByEnv: Record<EnvironmentId, string[]>;
  inspectedAlertsCount: number;
  commandsHistoryGlobal: string[];
  webAppState: {
    nexbankUser: { id: string; name: string; email: string; role: string; accountNumber: string } | null;
    vulnshopUser: { id: number; username: string; email: string; role: string } | null;
    lastSqlQuery: string;
    lastXssWarning: string | null;
    lastCsrfNote: string | null;
  };
}

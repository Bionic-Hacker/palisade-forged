/** Mirrors backend/app/core/provenance.py. The four classes are mandatory (spec §43). */
export const PROVENANCES = [
  "REAL_AWS",
  "REAL_AZURE",
  "REAL_EXTERNAL",
  "LOCAL",
  "IMPORTED",
  "MANUAL",
  "SIMULATED",
  "DEMO",
] as const;
export type Provenance = (typeof PROVENANCES)[number];

export const STATUSES = ["implemented", "planned"] as const;
export type CapabilityStatus = (typeof STATUSES)[number];

export interface Capability {
  key: string;
  name: string;
  area: string;
  provenance: Provenance;
  status: CapabilityStatus;
  phase: number;
  note: string;
}

export interface Health {
  status: "ok";
  version: string;
}

/** Mirrors backend/app/models/user.py. */
export const ROLES = [
  "ADMIN",
  "SECURITY_ENGINEER",
  "ANALYST",
  "VULNERABILITY_MANAGER",
  "AUDITOR",
  "EXECUTIVE",
  "DEVELOPER",
] as const;
export type Role = (typeof ROLES)[number];

export const PENDING_STEPS = ["mfa_enrollment", "password_change"] as const;
export type PendingStep = (typeof PENDING_STEPS)[number];
export const THEMES = ["light", "dark"] as const;
export type Theme = (typeof THEMES)[number];

export interface UserProfile {
  id: string;
  email: string;
  display_name: string;
  role: Role;
  mfa_enabled: boolean;
  pending_steps: PendingStep[];
  theme: Theme;
}

export interface AuthenticatedResponse {
  status: "authenticated";
  access_token: string;
  token_type: "bearer";
  expires_in: number;
  user: UserProfile;
}

export interface MfaRequiredResponse {
  status: "mfa_required";
  challenge_token: string;
  expires_in: number;
}

export interface ManagedUser {
  id: string;
  email: string;
  display_name: string;
  role: Role;
  is_active: boolean;
  mfa_enabled: boolean;
  must_change_password: boolean;
  /** Set while the account has a temporary password an administrator issued (ADR-0028). */
  temporary_password_expires_at: string | null;
  locked: boolean;
  last_login_at: string | null;
  created_at: string;
}

/** Returned once when an administrator creates a user or resets their password. */
export interface TemporaryPasswordIssued {
  user: ManagedUser;
  temporary_password: string;
  expires_at: string;
}

export const AUDIT_RESULTS = ["success", "failure", "denied"] as const;
export type AuditResult = (typeof AUDIT_RESULTS)[number];

export interface AuditEntry {
  seq: number;
  id: string;
  occurred_at: string;
  actor_id: string | null;
  actor_label: string;
  action: string;
  resource_type: string | null;
  resource_id: string | null;
  result: AuditResult;
  source_ip: string | null;
  correlation_id: string | null;
  details: Record<string, unknown>;
  prev_hash: string;
  record_hash: string;
}

export interface AuditPage {
  items: AuditEntry[];
  next_before_seq: number | null;
}

export interface ChainStatus {
  intact: boolean;
  records_checked: number;
  head_hash: string;
  first_break_seq: number | null;
  problem: string | null;
}

// --- API Security Center (Phase 6) ------------------------------------------------------------
export const RISKS = ["critical", "high", "medium", "low"] as const;
export type Risk = (typeof RISKS)[number];
export const ENDPOINT_STATUSES = ["protected", "elevated", "review"] as const;
export type EndpointStatus = (typeof ENDPOINT_STATUSES)[number];
export const COVERAGE_STATUSES = ["mitigated", "partial", "not_exposed"] as const;
export type CoverageStatus = (typeof COVERAGE_STATUSES)[number];

export interface EndpointMetrics {
  requests: number;
  error_rate: number;
  client_errors: number;
  server_errors: number;
  unauthenticated: number;
  forbidden: number;
  throttled: number;
  security_rejections: number;
}

export interface InventoryItem {
  method: string;
  path: string;
  summary: string;
  authentication: string;
  authorization: string;
  roles: string[];
  object_rule: string | null;
  csrf_protected: boolean;
  risk: Risk;
  rate_limit: string;
  owasp: string[];
  data: string;
  metrics: EndpointMetrics;
  last_scan: string | null;
  scan_note: string;
  status: EndpointStatus;
  status_reasons: string[];
}

export interface InventorySummary {
  endpoints: number;
  public: number;
  critical: number;
  high: number;
  requests: number;
  security_rejections: number;
  throttled: number;
  unmatched_requests: number;
  needs_attention: number;
}

export interface Inventory {
  generated_at: string;
  window_hours: number;
  metrics_enabled: boolean;
  summary: InventorySummary;
  items: InventoryItem[];
}

export interface OwaspCategory {
  code: string;
  name: string;
  status: CoverageStatus;
  controls: string[];
  evidence: string[];
  planned: string | null;
  exposed_endpoints: number;
}

export interface OwaspCoverage {
  edition: string;
  items: OwaspCategory[];
}

// --- Security operations (Phase 7) --------------------------------------------------------------
/** Mirrors backend/app/models/security_event.py. */
export const SEVERITIES = ["info", "low", "medium", "high", "critical"] as const;
export type Severity = (typeof SEVERITIES)[number];
export const EVENT_SOURCES = [
  "auth",
  "authz",
  "rate_limit",
  "http_analysis",
  "audit",
  "correlation",
  "waf",
  "certificate",
  "dependency",
  "appsec",
] as const;
export type EventSource = (typeof EVENT_SOURCES)[number];
export const EVENT_CATEGORIES = [
  "sql_injection",
  "xss",
  "path_traversal",
  "command_injection",
  "ssrf",
  "scanner",
  "recon",
  "bot",
  "auth_failure",
  "brute_force",
  "credential_stuffing",
  "token_theft",
  "bola",
  "bfla",
  "privilege_change",
  "rate_limit",
  "api_abuse",
  "audit_tampering",
  "suspicious_auth",
  "certificate",
  "vulnerable_dependency",
  "code_weakness",
  "exposed_secret",
] as const;
export type EventCategory = (typeof EVENT_CATEGORIES)[number];
export const OUTCOMES = ["allowed", "rejected", "throttled", "blocked", "detected"] as const;
export type Outcome = (typeof OUTCOMES)[number];

/** "live" = LOCAL and REAL_AWS; "simulated" = SIMULATED and DEMO. Never mixed. */
export type DataView = "live" | "simulated";

export interface SecurityEventSummary {
  id: string;
  seq: number;
  occurred_at: string;
  provenance: Provenance;
  source: EventSource;
  category: EventCategory;
  severity: Severity;
  outcome: Outcome;
  title: string;
  rule_id: string | null;
  source_ip: string | null;
  method: string | null;
  endpoint: string | null;
  status_code: number | null;
  actor_label: string | null;
  incident_id: string | null;
}

export interface SecurityEventDetail extends SecurityEventSummary {
  user_agent: string | null;
  correlation_id: string | null;
  /** Attacker-influenced data: render as text only. */
  evidence: Record<string, unknown>;
}

export interface EventPage {
  items: SecurityEventSummary[];
  next_before_seq: number | null;
}

/** Mirrors backend/app/models/incident.py. */
export const INCIDENT_STATUSES = [
  "DETECTED",
  "TRIAGED",
  "INVESTIGATING",
  "CONTAINMENT",
  "REMEDIATION",
  "VALIDATION",
  "CLOSED",
] as const;
export type IncidentStatus = (typeof INCIDENT_STATUSES)[number];
export const RESOLUTIONS = ["resolved", "accepted_risk", "false_positive", "duplicate"] as const;
export type Resolution = (typeof RESOLUTIONS)[number];
export const TIMELINE_KINDS = [
  "created",
  "status_changed",
  "note",
  "assigned",
  "updated",
  "severity_raised",
  "events_linked",
] as const;
export type TimelineKind = (typeof TIMELINE_KINDS)[number];

export interface Person {
  id: string;
  display_name: string;
  role: Role;
}

export interface IncidentSummary {
  id: string;
  reference: string;
  title: string;
  severity: Severity;
  category: EventCategory | null;
  status: IncidentStatus;
  resolution: Resolution | null;
  provenance: Provenance;
  source_ip: string | null;
  detection_rule: string | null;
  owner: Person | null;
  event_count: number;
  detected_at: string;
  created_at: string;
  updated_at: string;
  closed_at: string | null;
}

export interface IncidentPage {
  items: IncidentSummary[];
  next_before_number: number | null;
}

export interface TimelineEntry {
  id: string;
  at: string;
  actor_label: string;
  kind: TimelineKind;
  from_status: IncidentStatus | null;
  to_status: IncidentStatus | null;
  body: string | null;
  details: Record<string, unknown>;
}

export interface AvailableMove {
  to_status: IncidentStatus;
  label: string;
  resolutions: Resolution[];
  note_required: boolean;
}

export interface IncidentPermissions {
  can_edit: boolean;
  can_change_severity: boolean;
  can_assign: boolean;
  can_take: boolean;
  can_add_note: boolean;
  can_link_events: boolean;
  moves: AvailableMove[];
}

export interface RiskScore {
  score: number;
  factors: { reason: string; points: number }[];
}

export interface Integrity {
  verified: boolean;
  entries_checked: number;
  first_mismatch: string | null;
}

export interface IncidentDetail extends IncidentSummary {
  summary: string;
  remediation: string | null;
  version: number;
  created_by_label: string;
  trigger_event: SecurityEventDetail | null;
  events: SecurityEventSummary[];
  timeline: TimelineEntry[];
  risk: RiskScore;
  integrity: Integrity;
  permissions: IncidentPermissions;
}

// --- Dashboard (spec §12) -----------------------------------------------------------------------
export interface Overview {
  view: DataView;
  window_hours: number;
  generated_at: string;
  status: { level: "ok" | "attention" | "critical"; reasons: string[] };
  incidents: {
    open: number;
    unassigned: number;
    by_severity: Record<string, number>;
    by_status: Record<string, number>;
    closed_in_window: number;
    mean_minutes_to_triage: number | null;
    mean_minutes_to_close: number | null;
  };
  recent_incidents: {
    id: string;
    reference: string;
    title: string;
    severity: Severity;
    status: IncidentStatus;
    detected_at: string;
  }[];
  events: {
    total: number;
    detections: number;
    stopped: number;
    reached_app: number;
    by_category: Record<string, number>;
    by_severity: Record<string, number>;
    by_outcome: Record<string, number>;
  };
  series: { hour: string; events: number; detections: number; high_or_critical: number }[];
  top_sources: {
    source_ip: string;
    events: number;
    max_severity: Severity;
    categories: EventCategory[];
    country: string | null;
    last_seen: string;
  }[];
  top_rules: { rule_id: string; events: number }[];
  countries: { country: string; events: number }[];
  traffic: {
    source: "api_metrics" | "simulator";
    requests: number;
    allowed: number;
    rejected: number;
    blocked_at_edge: number;
    errors: number;
    unknown_paths: number;
    by_method: Record<string, number>;
    series: { hour: string; requests: number; rejected: number; errors: number }[];
    top_endpoints: { method: string; endpoint: string; requests: number }[];
  };
  controls: Record<
    string,
    { status: "measured" | "simulated" | "planned" | "not_connected"; summary: string; values: Record<string, number> }
  >;
}

// --- Applications (spec §40) --------------------------------------------------------------------
export const APP_ENVIRONMENTS = ["local", "dev", "staging", "production"] as const;
export type AppEnvironment = (typeof APP_ENVIRONMENTS)[number];
export const CRITICALITIES = ["low", "medium", "high", "critical"] as const;
export type Criticality = (typeof CRITICALITIES)[number];

export interface Measure {
  status: "measured" | "not_connected" | "planned";
  value: number | null;
  note: string;
}

export interface Application {
  id: string;
  slug: string;
  name: string;
  description: string;
  owner: Person | null;
  environment: AppEnvironment;
  criticality: Criticality;
  domain: string | null;
  status: "active" | "retired";
  is_platform: boolean;
  version: number;
  created_at: string;
  updated_at: string;
  api_count: Measure;
  open_incidents: Measure;
  security_events_24h: Measure;
  waf_status: Measure;
  certificate_status: Measure;
  security_score: Measure;
  last_scan: Measure;
  vulnerability_count: Measure;
}

// --- Simulator (spec §23) -----------------------------------------------------------------------
export const WAF_MODES = ["block", "count", "off"] as const;
export type WafMode = (typeof WAF_MODES)[number];

export interface Scenario {
  scenario: string;
  name: string;
  description: string;
  demonstrates: string;
}

export interface SimulationRun {
  id: string;
  reference: string;
  scenario: string;
  started_by_label: string;
  started_at: string;
  completed_at: string;
  seed: number;
  summary: {
    requests?: Record<string, number>;
    events?: number;
    detections?: { rule_id: string; title: string; severity: Severity }[];
    incidents?: { id: string; reference: string; title: string; severity: Severity; opened: boolean }[];
    waf_modes?: Record<string, string>;
  };
}

export interface WafRule {
  rule_id: string;
  description: string;
  category: EventCategory;
  severity: Severity;
  comparable_group: string;
  mode: WafMode;
  matches_24h: number;
  updated_at: string | null;
  updated_by_label: string | null;
}

export interface WafRuleList {
  web_acl: string;
  note: string;
  items: WafRule[];
}

// --- Vulnerability management (Phase 8) ---------------------------------------------------------

export const VULN_STATUSES = ["open", "in_progress", "fixed", "accepted_risk", "false_positive"] as const;
export type VulnStatus = (typeof VULN_STATUSES)[number];
export const FINDING_CATEGORIES = ["sast", "sca", "secret", "container", "iac", "dast"] as const;
export type FindingCategory = (typeof FINDING_CATEGORIES)[number];
export const SCAN_TOOLS = ["semgrep", "bandit", "trivy", "gitleaks", "checkov", "zap"] as const;
export type ScanTool = (typeof SCAN_TOOLS)[number];
export const SCAN_SOURCES = ["local", "ci"] as const;
export type ScanSource = (typeof SCAN_SOURCES)[number];
export const ACCEPTANCE_ENDS = ["revoked", "expired", "fixed"] as const;
export type AcceptanceEnd = (typeof ACCEPTANCE_ENDS)[number];

export interface AppRef {
  id: string;
  slug: string;
  name: string;
}

export interface ScanRef {
  id: string;
  reference: string;
  imported_at: string;
}

export interface RiskAcceptance {
  id: string;
  reference: string;
  justification: string;
  compensating_control: string;
  approver_label: string;
  created_at: string;
  expires_at: string;
  ended_at: string | null;
  end_reason: AcceptanceEnd | null;
  ended_by_label: string | null;
  in_force: boolean;
}

export interface VulnerabilitySummary {
  id: string;
  reference: string;
  application: AppRef;
  tool: ScanTool;
  category: FindingCategory;
  rule_id: string;
  title: string;
  severity: Severity;
  component: string;
  location: string;
  cve: string | null;
  fixed_version: string | null;
  fixable: boolean;
  status: VulnStatus;
  first_seen_at: string;
  last_seen_at: string;
  resolved_at: string | null;
  sla_due_at: string | null;
  overdue: boolean;
  times_reopened: number;
  version: number;
}

export interface VulnerabilityDetail extends VulnerabilitySummary {
  cvss: number | null;
  recommendation: string | null;
  references: string[];
  status_note: string | null;
  first_scan: ScanRef;
  last_scan: ScanRef;
  acceptances: RiskAcceptance[];
  allowed_statuses: VulnStatus[];
  can_accept_risk: boolean;
  can_revoke_acceptance: boolean;
  max_acceptance_days: number;
}

export interface VulnerabilityPage {
  items: VulnerabilitySummary[];
  next_before: number | null;
}

export type SeverityCounts = Record<Severity, number>;

export interface LastScan {
  id: string;
  reference: string;
  application: AppRef;
  source: ScanSource;
  imported_at: string;
  generated_at: string;
  commit_sha: string | null;
  gate_passed: boolean;
}

export interface VulnerabilityOverview {
  active: SeverityCounts;
  active_total: number;
  awaiting_fix: number;
  overdue: number;
  accepted: number;
  false_positive: number;
  fixed_30d: number;
  by_category: Record<string, number>;
  last_scan: LastScan | null;
}

export interface ScanSummary {
  id: string;
  reference: string;
  application: AppRef;
  source: ScanSource;
  commit_sha: string | null;
  branch: string | null;
  imported_by_label: string;
  imported_at: string;
  generated_at: string;
  reports: string[];
  gate_passed: boolean;
  summary: Record<string, unknown>;
}

export interface ScanList {
  items: ScanSummary[];
}

export interface SbomSummary {
  id: string;
  application: AppRef;
  scan: ScanRef;
  artifact: string;
  format: string;
  spec_version: string;
  subject: string;
  subject_version: string | null;
  component_count: number;
  document_sha256: string;
  created_at: string;
}

export interface SbomList {
  items: SbomSummary[];
}

export interface SbomComponent {
  name: string;
  version: string | null;
  type: string | null;
  purl: string | null;
  licenses: string[];
}

export interface SbomDetail extends SbomSummary {
  components: SbomComponent[];
  components_total: number;
}

// --- Threat modeling and governance (Phase 10) ------------------------------------------------

export const CONTROL_STATUSES = ["implemented", "planned"] as const;
export type ControlStatus = (typeof CONTROL_STATUSES)[number];
export const MODEL_METHODS = ["stride", "pasta"] as const;
export type ModelMethod = (typeof MODEL_METHODS)[number];
export const MODEL_ORIGINS = ["catalogue", "app"] as const;
export type ModelOrigin = (typeof MODEL_ORIGINS)[number];
export const MODEL_STATUSES = ["draft", "active", "archived"] as const;
export type ModelStatus = (typeof MODEL_STATUSES)[number];
export const ELEMENT_KINDS = ["asset", "boundary", "flow", "attack_path", "residual_risk"] as const;
export type ElementKind = (typeof ELEMENT_KINDS)[number];
export const THREAT_STATUSES = [
  "open",
  "planned",
  "partly_mitigated",
  "mitigated",
  "accepted",
  "not_exposed",
  "closed",
] as const;
export type ThreatStatus = (typeof THREAT_STATUSES)[number];
export const PASTA_STAGES = [
  "objectives",
  "technical_scope",
  "decomposition",
  "threat_analysis",
  "vulnerability_analysis",
  "attack_modeling",
  "risk_impact",
] as const;
export type PastaStage = (typeof PASTA_STAGES)[number];

export interface Evidence {
  kind: string;
  ref: string;
}

export interface ControlExtension {
  phase: number;
  title: string;
  implementation: string;
  evidence: Evidence[];
  evidence_text: string;
}

export interface Control {
  ref: string;
  title: string;
  family: string;
  layer: string | null;
  status: ControlStatus;
  phase: number;
  implementation: string;
  evidence: Evidence[];
  evidence_text: string;
  extensions: ControlExtension[];
  threats: string[];
}

export interface ControlList {
  items: Control[];
  counts: { implemented: number; planned: number; with_evidence: number };
  catalogue_digest: string;
}

export interface ThreatRef {
  ref: string;
  title: string;
  status: ThreatStatus;
  risk: number;
}

export interface Requirement {
  ref: string;
  title: string;
  threats: ThreatRef[];
  controls: string[];
  control_text: string;
  implementation: string;
  evidence: Evidence[];
  evidence_text: string;
  phase_text: string;
}

export type StatusCounts = Record<ThreatStatus, number>;

export interface ThreatModelSummary {
  id: string;
  reference: string;
  name: string;
  application: AppRef;
  method: ModelMethod;
  origin: ModelOrigin;
  status: ModelStatus;
  version_label: string;
  threat_count: number;
  by_status: StatusCounts;
  highest_open_risk: number;
  updated_at: string;
  version: number;
}

export interface ModelElement {
  id: string;
  kind: ElementKind;
  ref: string;
  name: string;
  description: string;
  boundaries: string[];
  threats: string[];
  retired: boolean;
}

export interface ThreatControl {
  ref: string;
  title: string;
  status: ControlStatus;
  phase: number;
}

export interface Threat {
  id: string;
  ref: string;
  title: string;
  stride: string;
  owasp: string;
  group: string;
  boundaries: string[];
  likelihood: number;
  impact: number;
  risk: number;
  mitigation: string;
  status: ThreatStatus;
  status_text: string;
  phases: number[];
  controls: ThreatControl[];
  retired: boolean;
  version: number;
}

export interface RiskCell {
  likelihood: number;
  impact: number;
  count: number;
}

export interface ThreatModelDetail {
  id: string;
  reference: string;
  name: string;
  application: AppRef;
  method: ModelMethod;
  origin: ModelOrigin;
  status: ModelStatus;
  scope: string;
  version_label: string;
  pasta: Partial<Record<PastaStage, string>>;
  elements: ModelElement[];
  threats: Threat[];
  stats: {
    by_status: StatusCounts;
    by_stride: Record<string, number>;
    matrix: RiskCell[];
    unmapped: string[];
    only_planned_controls: string[];
  };
  permissions: { can_edit: boolean; maintained_as_code: boolean; can_archive: boolean; can_delete: boolean };
  created_by_label: string;
  created_at: string;
  updated_at: string;
  version: number;
}

export const RISK_LEVELS = ["low", "medium", "high", "critical"] as const;
export type RiskLevel = (typeof RISK_LEVELS)[number];
export const EXCEPTION_SCOPES = ["dependency", "scan_finding", "control", "configuration", "other"] as const;
export type ExceptionScope = (typeof EXCEPTION_SCOPES)[number];
export const EXCEPTION_STATUSES = ["requested", "approved", "rejected", "withdrawn", "expired", "closed"] as const;
export type ExceptionStatus = (typeof EXCEPTION_STATUSES)[number];
export const CHANGE_TYPES = ["waf_rule", "configuration", "access", "deployment", "other"] as const;
export type ChangeType = (typeof CHANGE_TYPES)[number];
export const CHANGE_STATUSES = [
  "submitted",
  "approved",
  "rejected",
  "cancelled",
  "implemented",
  "validated",
  "rolled_back",
] as const;
export type ChangeStatus = (typeof CHANGE_STATUSES)[number];

export interface HistoryEntry {
  seq: number;
  occurred_at: string;
  action: string;
  actor_label: string;
  note: string | null;
}

export interface ExceptionSummary {
  id: string;
  reference: string;
  title: string;
  application: AppRef;
  scope: ExceptionScope;
  scope_ref: string;
  risk_level: RiskLevel;
  status: ExceptionStatus;
  requester_label: string;
  approver_label: string | null;
  expires_on: string;
  days_left: number | null;
  imported: boolean;
  version: number;
}

export interface ExceptionDetail extends ExceptionSummary {
  gate_match: Record<string, string> | null;
  risk: string;
  justification: string;
  compensating_control: string;
  control_refs: string[];
  implementation: string;
  exit_criteria: string;
  decided_at: string | null;
  decision_note: string | null;
  ended_at: string | null;
  end_note: string | null;
  max_days: number;
  created_at: string;
  permissions: { can_decide: boolean; can_close: boolean; separation_of_duties: boolean };
  history: HistoryEntry[];
}

export interface ExceptionList {
  items: ExceptionSummary[];
  counts: Record<ExceptionStatus | "expiring_30d", number>;
}

export interface ChangeSummary {
  id: string;
  reference: string;
  title: string;
  application: AppRef;
  change_type: ChangeType;
  risk_level: RiskLevel;
  status: ChangeStatus;
  requester_label: string;
  approver_label: string | null;
  created_at: string;
  updated_at: string;
  version: number;
}

export interface ChangeDetail extends ChangeSummary {
  description: string;
  impact: string;
  rollback_plan: string;
  validation_plan: string;
  target: { rule_id: string; mode: WafMode } | null;
  previous_state: { mode: WafMode } | null;
  decided_at: string | null;
  decision_note: string | null;
  implemented_at: string | null;
  implemented_by_label: string | null;
  implementation_ref: string | null;
  closed_at: string | null;
  closing_note: string | null;
  available_moves: ChangeStatus[];
  separation_of_duties: boolean;
  history: HistoryEntry[];
}

export interface ChangeList {
  items: ChangeSummary[];
  counts: Record<ChangeStatus, number>;
}

export const CATEGORY_STATES = ["measured", "planned"] as const;
export type CategoryState = (typeof CATEGORY_STATES)[number];
export const FACTOR_KINDS = ["coverage", "signal"] as const;
export type FactorKind = (typeof FACTOR_KINDS)[number];

export interface PostureFactor {
  kind: FactorKind;
  label: string;
  points: number;
  refs: string[];
  link: string | null;
}

export interface PostureCategory {
  key: string;
  label: string;
  score: number;
  state: CategoryState;
  implemented: number;
  planned: number;
  factors: PostureFactor[];
}

export interface Posture {
  overall: number;
  built_scope: number;
  categories: PostureCategory[];
  method: string;
  trend: { taken_at: string; overall: number; built_scope: number }[];
  computed_at: string;
}

// --- AI security engine (Phase 9; ADR-0007, ADR-0024) -------------------------------------
// Everything the AI wrote, and every quote it took from attacker-controlled data, is rendered as
// text only. The UI shows what the server allows (`can_decide`, `note_required`) and nothing else.

export const AI_SUBJECT_TYPES = ["security_event", "incident", "vulnerability", "threat_model"] as const;
export type AiSubjectType = (typeof AI_SUBJECT_TYPES)[number];
export const AI_ANALYSIS_STATUSES = ["completed", "rejected", "failed"] as const;
export type AiAnalysisStatus = (typeof AI_ANALYSIS_STATUSES)[number];
export const AI_PROPOSAL_TYPES = ["open_incident", "raise_change_request", "add_threat"] as const;
export type AiProposalType = (typeof AI_PROPOSAL_TYPES)[number];
export const AI_PROPOSAL_STATUSES = ["proposed", "approved", "rejected"] as const;
export type AiProposalStatus = (typeof AI_PROPOSAL_STATUSES)[number];
export const AI_RISK_LEVELS = ["low", "medium", "high"] as const;
export type AiRiskLevel = (typeof AI_RISK_LEVELS)[number];
export const AI_CLASSIFICATIONS = [
  "sql_injection",
  "xss",
  "path_traversal",
  "command_injection",
  "ssrf",
  "credential_attack",
  "authorization_abuse",
  "api_abuse",
  "reconnaissance",
  "vulnerable_component",
  "code_weakness",
  "exposed_secret",
  "design_threat",
  "benign",
  "unknown",
] as const;
export type AiClassification = (typeof AI_CLASSIFICATIONS)[number];

export interface AiStatus {
  enabled: boolean;
  provider: string;
  model: string | null;
  provenance: Provenance | null;
  can_analyse: boolean;
  requests_today: number;
  requests_per_day: number;
  tokens_today: number;
  tokens_per_day: number;
  max_output_tokens: number;
}

export interface AiSubjectRef {
  type: AiSubjectType;
  id: string;
  reference: string;
}

export interface AiEvidence {
  field: string;
  quote: string;
}

export interface AiRecommendation {
  text: string;
  controls: string[];
}

/** One action the AI proposed: `type` plus its own fields (title, rule_id, stride...). */
export interface AiAction {
  type: AiProposalType;
  rationale: string;
  [key: string]: unknown;
}

export interface AiOutput {
  summary: string;
  classification: AiClassification;
  severity: Severity;
  confidence: number;
  observed_evidence: AiEvidence[];
  inference: string;
  recommendations: AiRecommendation[];
  proposed_actions: AiAction[];
}

export interface AiProposal {
  id: string;
  reference: string;
  analysis_id: string;
  analysis_reference: string;
  subject: AiSubjectRef;
  action_type: AiProposalType;
  payload: Record<string, unknown>;
  rationale: string;
  status: AiProposalStatus;
  input_risk: number;
  note_required: boolean;
  can_decide: boolean;
  decided_by_label: string | null;
  decided_at: string | null;
  decision_note: string | null;
  result_ref: string | null;
  created_at: string;
  version: number;
}

export interface AiAnalysisSummary {
  id: string;
  reference: string;
  subject: AiSubjectRef;
  application: AppRef | null;
  provenance: Provenance;
  status: AiAnalysisStatus;
  provider: string;
  model: string;
  prompt_risk: number;
  risk_level: AiRiskLevel;
  classification: AiClassification | null;
  severity: Severity | null;
  proposals: number;
  requested_by_label: string;
  created_at: string;
}

export interface AiAnalysisDetail extends AiAnalysisSummary {
  failure: string | null;
  risk_signals: string[];
  input_sha256: string;
  input_chars: number;
  input_tokens: number;
  output_tokens: number;
  duration_ms: number;
  output: AiOutput | null;
  disagreements: string[];
  proposal_items: AiProposal[];
}

export interface AiAnalysisList {
  items: AiAnalysisSummary[];
}

export interface AiProposalList {
  items: AiProposal[];
  counts: Record<AiProposalStatus, number>;
}

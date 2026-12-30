// Runtime shapes for every API response the interface uses. Each validator checks what the
// interface relies on; a response that does not match is refused (see client.ts), never trusted.

import type { Validator } from "./client";

type Rec = Record<string, unknown>;
const obj = (v: unknown): v is Rec =>
  typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: unknown): v is string => typeof v === "string";
const strOrNull = (v: unknown): v is string | null =>
  v === null || typeof v === "string";
const bool = (v: unknown): v is boolean => typeof v === "boolean";
const num = (v: unknown): v is number => typeof v === "number";
const strings = (v: unknown): v is string[] => Array.isArray(v) && v.every(str);
const has = (v: Rec, keys: Record<string, (x: unknown) => boolean>) =>
  Object.entries(keys).every(([k, check]) => check(v[k]));
const listOf =
  <T>(item: (v: unknown) => v is T): Validator<{ items: T[] }> =>
  (body): body is { items: T[] } =>
    obj(body) && Array.isArray(body["items"]) && body["items"].every(item);

// --- Identity --------------------------------------------------------------------------------

export type Role =
  | "ADMINISTRATOR"
  | "SECURITY_ENGINEER"
  | "SECURITY_ANALYST"
  | "VULNERABILITY_MANAGER"
  | "AUDITOR"
  | "EXECUTIVE";

export const ROLE_LABELS: Record<Role, string> = {
  ADMINISTRATOR: "Administrator",
  SECURITY_ENGINEER: "Security Engineer",
  SECURITY_ANALYST: "Security Analyst",
  VULNERABILITY_MANAGER: "Vulnerability Manager",
  AUDITOR: "Auditor",
  EXECUTIVE: "Executive",
};
const isRole = (v: unknown): v is Role => str(v) && v in ROLE_LABELS;

export type PendingStep = "password_change" | "mfa_enrollment";

export interface Profile {
  id: string;
  email: string;
  display_name: string;
  role: Role;
  mfa_enabled: boolean;
  pending_steps: PendingStep[];
  permissions: string[];
  tenant: { id: string; slug: string; name: string } | null;
}

export const isProfile: Validator<Profile> = (b): b is Profile =>
  obj(b) &&
  has(b, {
    id: str,
    email: str,
    display_name: str,
    role: isRole,
    mfa_enabled: bool,
  }) &&
  strings(b["pending_steps"]) &&
  strings(b["permissions"]) &&
  (b["tenant"] === null ||
    (obj(b["tenant"]) && has(b["tenant"], { id: str, slug: str, name: str })));

export interface Authenticated {
  status: "authenticated";
  access_token: string;
  expires_in: number;
  user: Profile;
}
export interface MfaRequired {
  status: "mfa_required";
  challenge_token: string;
  expires_in: number;
}
export const isAuthenticated: Validator<Authenticated> = (
  b,
): b is Authenticated =>
  obj(b) &&
  b["status"] === "authenticated" &&
  str(b["access_token"]) &&
  num(b["expires_in"]) &&
  isProfile(b["user"]);
export const isLoginOutcome: Validator<Authenticated | MfaRequired> = (
  b,
): b is Authenticated | MfaRequired =>
  isAuthenticated(b) ||
  (obj(b) &&
    b["status"] === "mfa_required" &&
    str(b["challenge_token"]) &&
    num(b["expires_in"]));

export interface Enrollment {
  secret: string;
  otpauth_uri: string;
}
export const isEnrollment: Validator<Enrollment> = (b): b is Enrollment =>
  obj(b) &&
  str(b["secret"]) &&
  str(b["otpauth_uri"]) &&
  b["otpauth_uri"].startsWith("otpauth://totp/");

export const isRecoveryCodes: Validator<{ recovery_codes: string[] }> = (
  b,
): b is { recovery_codes: string[] } =>
  obj(b) && strings(b["recovery_codes"]) && b["recovery_codes"].length > 0;

// --- Users -----------------------------------------------------------------------------------

export interface UserRecord {
  id: string;
  email: string;
  display_name: string;
  role: Role;
  is_active: boolean;
  mfa_enabled: boolean;
  must_change_password: boolean;
  locked: boolean;
  last_login_at: string | null;
}
export const isUserRecord = (b: unknown): b is UserRecord =>
  obj(b) &&
  has(b, {
    id: str,
    email: str,
    display_name: str,
    role: isRole,
    is_active: bool,
    mfa_enabled: bool,
    must_change_password: bool,
    locked: bool,
    last_login_at: strOrNull,
  });
export const isUserList = listOf(isUserRecord);
export interface TemporaryPassword {
  user: UserRecord;
  temporary_password: string;
  expires_at: string;
}
export const isTemporaryPassword: Validator<TemporaryPassword> = (
  b,
): b is TemporaryPassword =>
  obj(b) &&
  isUserRecord(b["user"]) &&
  str(b["temporary_password"]) &&
  str(b["expires_at"]);

// --- Approvals -------------------------------------------------------------------------------

export type ApprovalStatus =
  "PENDING" | "APPROVED" | "REJECTED" | "CANCELLED" | "EXPIRED" | "FAILED";
export interface Approval {
  id: string;
  action: string;
  description: string;
  target_type: string;
  target_label: string;
  /** What exactly was asked for (for a risk exception: days, cve, host, kev). */
  payload?: Record<string, unknown>;
  reason: string | null;
  status: ApprovalStatus;
  requested_by: { id: string; label: string };
  requested_at: string;
  expires_at: string;
  decided_by: { id: string; label: string } | null;
  decided_at: string | null;
  decision_note: string | null;
  can_decide: boolean;
  can_cancel: boolean;
}
const party = (v: unknown) => obj(v) && str(v["id"]) && str(v["label"]);
const isApproval = (b: unknown): b is Approval =>
  obj(b) &&
  has(b, {
    id: str,
    action: str,
    description: str,
    target_type: str,
    target_label: str,
    reason: strOrNull,
    status: str,
    requested_at: str,
    expires_at: str,
    decided_at: strOrNull,
    decision_note: strOrNull,
    can_decide: bool,
    can_cancel: bool,
  }) &&
  party(b["requested_by"]) &&
  (b["decided_by"] === null || party(b["decided_by"])) &&
  (b["payload"] === undefined || obj(b["payload"]));
export const isApprovalRecord: Validator<Approval> = (b): b is Approval =>
  isApproval(b);
/** Some account changes need a second administrator and answer with an approval request. */
export const isUserOrApproval: Validator<UserRecord | Approval> = (
  b,
): b is UserRecord | Approval => isUserRecord(b) || isApproval(b);
export const isApprovalList = listOf(isApproval);

// --- Integrations ----------------------------------------------------------------------------

export type Provenance = "LIVE" | "IMPORTED" | "MANUAL" | "SIMULATED" | "DEMO";
export type Health = "UNKNOWN" | "HEALTHY" | "DEGRADED" | "DOWN";

export interface Connector {
  key: string;
  name: string;
  category: string;
  open_source: boolean;
  ingestion: "pull" | "push" | "import";
  health_check: "http" | "push" | "none";
  credential: string;
  produces: string[];
  summary: string;
  default_port: number | null;
  /** Signs in for its health check, not just a reachability probe. */
  authenticated_health: boolean;
  /** Pulls its hosts into Assets on "Sync assets". */
  syncs_assets: boolean;
  /** Pulls its alerts into Detections on "Sync alerts". */
  syncs_alerts: boolean;
  /** Reads the vulnerabilities its agents report, with each alerts sync. */
  syncs_vulnerabilities?: boolean;
  /** Reads its scans' finished reports into network findings (Greenbone, ADR-0017). */
  syncs_scan_results?: boolean;
}
const isConnector = (b: unknown): b is Connector =>
  obj(b) &&
  has(b, {
    key: str,
    name: str,
    category: str,
    open_source: bool,
    ingestion: str,
    health_check: str,
    credential: str,
    summary: str,
    authenticated_health: bool,
    syncs_assets: bool,
    syncs_alerts: bool,
  }) &&
  strings(b["produces"]);
export const isConnectorList = listOf(isConnector);

export interface Integration {
  id: string;
  connector: string;
  connector_name: string;
  name: string;
  base_url: string | null;
  mode: "LIVE" | "SIMULATED";
  data_provenance: Provenance;
  status: "ACTIVE" | "PAUSED" | "DISCONNECTED";
  verify_tls: boolean;
  /** SHA-256 of the one certificate the server may present, as openssl prints it. */
  tls_pin: string | null;
  tls_pinned_at: string | null;
  /** Whether a stored login may be sent: CA-verified or pinned. */
  tls_trusted: boolean;
  credential_set: boolean;
  credential_fingerprint: string | null;
  /** Greenbone's scan-only login is stored for the worker (ADR-0023); never readable here. */
  scan_login_set?: boolean;
  health: Health;
  health_detail: string | null;
  last_checked_at: string | null;
  last_synced_at: string | null;
  sync_detail: string | null;
  /** Where vulnerabilities are read from, for connectors that sync them; null otherwise. */
  vulnerability_index: string | null;
  created_by: string;
}
const isIntegration = (b: unknown): b is Integration =>
  obj(b) &&
  has(b, {
    id: str,
    connector: str,
    connector_name: str,
    name: str,
    base_url: strOrNull,
    mode: str,
    data_provenance: str,
    status: str,
    verify_tls: bool,
    tls_pin: strOrNull,
    tls_pinned_at: strOrNull,
    tls_trusted: bool,
    credential_set: bool,
    credential_fingerprint: strOrNull,
    health: str,
    health_detail: strOrNull,
    last_checked_at: strOrNull,
    last_synced_at: strOrNull,
    sync_detail: strOrNull,
    vulnerability_index: strOrNull,
    created_by: str,
  });
export const isIntegrationRecord: Validator<Integration> = (
  b,
): b is Integration => isIntegration(b);
export const isIntegrationList = listOf(isIntegration);

export interface HealthCheck {
  id: string;
  outcome: Health;
  detail: string;
  status_code: number | null;
  latency_ms: number | null;
  checked_at: string;
  provenance: Provenance;
}
export const isHealthCheck: Validator<HealthCheck> = (b): b is HealthCheck =>
  obj(b) &&
  has(b, {
    id: str,
    outcome: str,
    detail: str,
    checked_at: str,
    provenance: str,
  });

/** The certificate a server presents now, read without trusting it, so a person can pin it. */
export interface Certificate {
  sha256: string;
  subject: string;
  issuer: string;
  self_signed: boolean;
  not_before: string;
  not_after: string;
  dns_names: string[];
  key: string;
  matches_pin: boolean | null;
}
export const isCertificate: Validator<Certificate> = (b): b is Certificate =>
  obj(b) &&
  has(b, {
    sha256: str,
    subject: str,
    issuer: str,
    self_signed: bool,
    not_before: str,
    not_after: str,
    key: str,
  }) &&
  strings(b["dns_names"]) &&
  (b["matches_pin"] === null || bool(b["matches_pin"]));

export interface VulnerabilitySync {
  total: number;
  opened: number;
  reopened: number;
  resolved: number;
  open_now: number;
  /** False when the read was incomplete: nothing was resolved. */
  complete: boolean;
  detail: string;
}

export interface SyncResult {
  kind: "assets" | "alerts" | "scan";
  provenance: Provenance;
  total: number;
  created: number;
  updated: number;
  unchanged: number;
  removed: number;
  restored: number;
  synced_at: string;
  detail: string;
  vulnerabilities?: VulnerabilitySync | null;
}
export const isSyncResult: Validator<SyncResult> = (b): b is SyncResult =>
  obj(b) &&
  has(b, {
    kind: str,
    provenance: str,
    total: num,
    created: num,
    updated: num,
    unchanged: num,
    removed: num,
    restored: num,
    synced_at: str,
    detail: str,
  });

/** Pausing or disconnecting a live tool answers 202 with an approval request instead. */
export const isIntegrationOrApproval: Validator<Integration | Approval> = (
  b,
): b is Integration | Approval => isIntegration(b) || isApproval(b);

// --- Assets ----------------------------------------------------------------------------------

export interface VulnerabilityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  unscored: number;
  total: number;
}

export interface Asset {
  id: string;
  hostname: string;
  ip_address: string | null;
  os_name: string | null;
  os_version: string | null;
  os_platform: string | null;
  agent_status: string;
  agent_version: string | null;
  groups: string[];
  registered_at: string | null;
  last_seen_at: string | null;
  first_synced_at: string;
  last_synced_at: string;
  removed_at: string | null;
  provenance: Provenance;
  integration_id: string;
  integration_name: string;
  connector: string;
  source_ref: string;
  observed_at: string;
  /** Reachable from the internet (BOD 26-04)? unknown counts as exposed. */
  exposure: Exposure;
  exposure_set_by: string | null;
  exposure_set_at: string | null;
  /** Open vulnerabilities by severity; null for a role that may not read them. */
  open_vulnerabilities?: VulnerabilityCounts | null;
}
export type Exposure = "unknown" | "exposed" | "internal";
const isExposure = (v: unknown): v is Exposure =>
  v === "unknown" || v === "exposed" || v === "internal";
const isAsset = (b: unknown): b is Asset =>
  obj(b) &&
  has(b, {
    id: str,
    hostname: str,
    ip_address: strOrNull,
    os_name: strOrNull,
    os_version: strOrNull,
    agent_status: str,
    last_seen_at: strOrNull,
    last_synced_at: str,
    removed_at: strOrNull,
    provenance: str,
    integration_id: str,
    integration_name: str,
    connector: str,
    source_ref: str,
    exposure: isExposure,
    exposure_set_by: strOrNull,
    exposure_set_at: strOrNull,
  }) &&
  strings(b["groups"]);
export const isAssetRecord: Validator<Asset> = (b): b is Asset => isAsset(b);

export interface AssetCounts {
  total: number;
  active: number;
  disconnected: number;
  never_connected: number;
  other: number;
  removed: number;
}
export interface AssetPage {
  items: Asset[];
  total: number;
  counts: AssetCounts;
}
export const isAssetPage: Validator<AssetPage> = (b): b is AssetPage =>
  obj(b) &&
  Array.isArray(b["items"]) &&
  b["items"].every(isAsset) &&
  num(b["total"]) &&
  obj(b["counts"]) &&
  has(b["counts"], {
    total: num,
    active: num,
    disconnected: num,
    never_connected: num,
    other: num,
    removed: num,
  });

// --- Detections ------------------------------------------------------------------------------

export type Severity = "critical" | "high" | "medium" | "low";

export interface Detection {
  id: string;
  detected_at: string;
  severity: Severity;
  rule_id: string;
  rule_level: number;
  title: string;
  rule_groups: string[];
  mitre_techniques: string[];
  mitre_tactics: string[];
  host_name: string | null;
  host_ip: string | null;
  agent_id: string | null;
  asset_id: string | null;
  location: string | null;
  full_log: string | null;
  provenance: Provenance;
  integration_id: string;
  integration_name: string;
  connector: string;
  source_ref: string;
  observed_at: string;
}
const isDetection = (b: unknown): b is Detection =>
  obj(b) &&
  has(b, {
    id: str,
    detected_at: str,
    severity: str,
    rule_id: str,
    rule_level: num,
    title: str,
    host_name: strOrNull,
    host_ip: strOrNull,
    asset_id: strOrNull,
    full_log: strOrNull,
    provenance: str,
    integration_name: str,
    source_ref: str,
  }) &&
  strings(b["mitre_techniques"]) &&
  strings(b["mitre_tactics"]) &&
  strings(b["rule_groups"]);

export interface DetectionPage {
  items: Detection[];
  total: number;
  last_24_hours: Record<Severity, number>;
}
export const isDetectionPage: Validator<DetectionPage> = (
  b,
): b is DetectionPage =>
  obj(b) &&
  Array.isArray(b["items"]) &&
  b["items"].every(isDetection) &&
  num(b["total"]) &&
  obj(b["last_24_hours"]) &&
  has(b["last_24_hours"], { critical: num, high: num, medium: num, low: num });

// --- Vulnerabilities -------------------------------------------------------------------------

export type FindingStatus = "open" | "resolved";

/** A CVE in a package (Wazuh), a CVE a network scan found, or a network scan result that names
 * no CVE: a weak cipher, a default login, an exposed management page (ADR-0020). */
export type FindingKind =
  "package_vulnerability" | "network_vulnerability" | "network_weakness";

/** Which rule gave a deadline: BOD 26-04 for a CVE, ADR-0020 for a result without one. */
export type DeadlinePolicy = "bod-26-04" | "adr-0020";

/** Where a network scan found it (ADR-0017). */
export interface NetworkLocation {
  host_ip: string;
  /** null for a host-level result. */
  port: number | null;
  protocol: string | null;
  /** As the scanner printed it: 443/tcp, general/tcp. */
  port_label: string;
  /** The Greenbone test. */
  nvt_oid: string;
  nvt_name: string;
  /** Quality of detection, percent. */
  qod: number | null;
  solution_type: string | null;
  solution: string | null;
}

export interface Vulnerability {
  id: string;
  kind: FindingKind;
  /** null for a network result without a CVE (ADR-0020). */
  cve: string | null;
  /** null while the tool has not scored it. */
  severity: Severity | null;
  score: number | null;
  score_version: string | null;
  under_evaluation: boolean;
  category: string | null;
  /** A package vulnerability's; null for a network one. */
  package_name: string | null;
  package_version: string | null;
  package_arch: string | null;
  package_path: string | null;
  /** The tool's remediation statement, e.g. "Package less than 3.0.13". */
  condition: string | null;
  /** The upgrade target, when the condition names one. */
  fixed_version: string | null;
  title: string | null;
  reference: string | null;
  published_at: string | null;
  tool_detected_at: string | null;
  agent_id: string | null;
  host_name: string | null;
  asset_id: string | null;
  status: FindingStatus;
  first_seen_at: string;
  opened_at: string;
  last_seen_at: string;
  resolved_at: string | null;
  provenance: Provenance;
  integration_id: string;
  integration_name: string;
  source_ref: string;
  /** The deadline; null until worked out. due_at null: next upgrade. */
  remediation_tier: Tier | null;
  due_at: string | null;
  forensic_triage: boolean;
  remediation_basis: string | null;
  /** Which rule gave the deadline. */
  remediation_policy?: DeadlinePolicy | null;
  kev: boolean;
  kev_date_added: string | null;
  kev_ransomware: boolean | null;
  kev_forensic_triage: boolean | null;
  epss: number | null;
  epss_percentile: number | null;
  /** A risk exception in force (ADR-0014): the deadline stands but is not counted as missed. */
  exception: ExceptionSummary | null;
  /** For a network vulnerability. */
  network?: NetworkLocation | null;
}
export type ExceptionStatus = "active" | "expired" | "revoked";
export interface ExceptionSummary {
  id: string;
  status: ExceptionStatus;
  granted_at: string;
  expires_at: string;
  days: number;
  reason: string;
  requested_by: string;
  approved_by: string;
  revoked_at: string | null;
  revoked_by: string | null;
  revoke_reason: string | null;
}
const isExceptionSummary = (v: unknown): v is ExceptionSummary =>
  obj(v) &&
  has(v, {
    id: str,
    granted_at: str,
    expires_at: str,
    days: num,
    reason: str,
    requested_by: str,
    approved_by: str,
    revoked_at: strOrNull,
    revoked_by: strOrNull,
    revoke_reason: strOrNull,
  }) &&
  (v["status"] === "active" ||
    v["status"] === "expired" ||
    v["status"] === "revoked");
export interface RiskException extends ExceptionSummary {
  finding_id: string;
  /** null for a network result without a CVE: its title names it (ADR-0020). */
  cve: string | null;
  title?: string | null;
  package_name: string | null;
  /** A network vulnerability's port, e.g. 443/tcp. */
  port?: string | null;
  host_name: string | null;
  finding_status: "open" | "resolved";
  remediation_tier: Tier | null;
  due_at: string | null;
}
export interface ExceptionPage {
  items: RiskException[];
  counts: {
    active: number;
    expiring_within_7_days: number;
    expired: number;
    revoked: number;
  };
}
const isRiskException = (v: unknown): v is RiskException =>
  obj(v) &&
  isExceptionSummary(v) &&
  has(v, {
    finding_id: str,
    cve: strOrNull,
    package_name: strOrNull,
    host_name: strOrNull,
    finding_status: str,
    due_at: strOrNull,
  }) &&
  (v["remediation_tier"] === null ||
    (str(v["remediation_tier"]) &&
      (TIERS as string[]).includes(v["remediation_tier"])));
export const isExceptionPage: Validator<ExceptionPage> = (
  b,
): b is ExceptionPage =>
  obj(b) &&
  Array.isArray(b["items"]) &&
  b["items"].every(isRiskException) &&
  obj(b["counts"]) &&
  has(b["counts"], {
    active: num,
    expiring_within_7_days: num,
    expired: num,
    revoked: num,
  });
export const isRiskExceptionRecord: Validator<RiskException> = (
  b,
): b is RiskException => isRiskException(b);
/** 30d and 90d come only from ADR-0020's policy for results without a CVE. */
export type Tier =
  "3d_triage" | "3d" | "14d" | "30d" | "60d" | "90d" | "upgrade";
export const TIERS: Tier[] = [
  "3d_triage",
  "3d",
  "14d",
  "30d",
  "60d",
  "90d",
  "upgrade",
];
const isTierOrNull = (v: unknown): v is Tier | null =>
  v === null || (str(v) && (TIERS as string[]).includes(v));
const numOrNull = (v: unknown): v is number | null => v === null || num(v);
const boolOrNull = (v: unknown): v is boolean | null => v === null || bool(v);
const isSeverityOrNull = (v: unknown): v is Severity | null =>
  v === null || (str(v) && ["critical", "high", "medium", "low"].includes(v));
const isVulnerability = (b: unknown): b is Vulnerability =>
  obj(b) &&
  has(b, {
    id: str,
    cve: strOrNull,
    severity: isSeverityOrNull,
    under_evaluation: bool,
    package_name: strOrNull,
    package_version: strOrNull,
    condition: strOrNull,
    fixed_version: strOrNull,
    host_name: strOrNull,
    asset_id: strOrNull,
    status: str,
    first_seen_at: str,
    opened_at: str,
    last_seen_at: str,
    resolved_at: strOrNull,
    provenance: str,
    integration_name: str,
    source_ref: str,
    remediation_tier: isTierOrNull,
    due_at: strOrNull,
    forensic_triage: bool,
    remediation_basis: strOrNull,
    kev: bool,
    kev_date_added: strOrNull,
    kev_ransomware: boolOrNull,
    kev_forensic_triage: boolOrNull,
    epss: numOrNull,
    epss_percentile: numOrNull,
  }) &&
  (b["exception"] === null || isExceptionSummary(b["exception"])) &&
  (b["score"] === null || num(b["score"]));

export interface OpenCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  unscored: number;
  opened_last_7_days: number;
  overdue: number;
  due_within_7_days: number;
  forensic_triage: number;
  in_kev: number;
  excepted: number;
}
export interface VulnerabilityPage {
  items: Vulnerability[];
  total: number;
  open: OpenCounts;
}
export const isVulnerabilityPage: Validator<VulnerabilityPage> = (
  b,
): b is VulnerabilityPage =>
  obj(b) &&
  Array.isArray(b["items"]) &&
  b["items"].every(isVulnerability) &&
  num(b["total"]) &&
  obj(b["open"]) &&
  has(b["open"], {
    critical: num,
    high: num,
    medium: num,
    low: num,
    unscored: num,
    opened_last_7_days: num,
    overdue: num,
    due_within_7_days: num,
    forensic_triage: num,
    in_kev: num,
    excepted: num,
  });

export interface FindingEvent {
  kind: "opened" | "resolved" | "reopened";
  at: string;
}
export interface VulnerabilityDetail extends Vulnerability {
  events: FindingEvent[];
}
export const isVulnerabilityDetail: Validator<VulnerabilityDetail> = (
  b,
): b is VulnerabilityDetail =>
  isVulnerability(b) &&
  Array.isArray((b as unknown as Rec)["events"]) &&
  ((b as unknown as Rec)["events"] as unknown[]).every(
    (e) => obj(e) && has(e, { kind: str, at: str }),
  );

export interface PackageGroup {
  /** A package and its condition, or, for network findings, a Greenbone test and its fix. */
  kind?: FindingKind;
  /** The package; for a network remediation, the test's name. */
  package_name: string;
  nvt_oid?: string | null;
  condition: string | null;
  fixed_version: string | null;
  /** Installed versions; for a network remediation, the ports. */
  versions: string[];
  cves: string[];
  cve_count: number;
  hosts: string[];
  host_count: number;
  finding_count: number;
  worst_severity: Severity | null;
  max_score: number | null;
  earliest_due_at: string | null;
  most_urgent_tier: Tier | null;
  kev: boolean;
  forensic_triage: number;
}
const isPackageGroup = (b: unknown): b is PackageGroup =>
  obj(b) &&
  has(b, {
    package_name: str,
    condition: strOrNull,
    fixed_version: strOrNull,
    cve_count: num,
    host_count: num,
    finding_count: num,
    worst_severity: isSeverityOrNull,
    earliest_due_at: strOrNull,
    most_urgent_tier: isTierOrNull,
    kev: bool,
    forensic_triage: num,
  }) &&
  strings(b["versions"]) &&
  strings(b["cves"]) &&
  strings(b["hosts"]) &&
  (b["max_score"] === null || num(b["max_score"]));
export interface PackageGroupPage {
  items: PackageGroup[];
  total: number;
}
export const isPackageGroupPage: Validator<PackageGroupPage> = (
  b,
): b is PackageGroupPage =>
  obj(b) &&
  Array.isArray(b["items"]) &&
  b["items"].every(isPackageGroup) &&
  num(b["total"]);

export interface IntelFeed {
  feed: "kev" | "vulnrichment" | "epss";
  last_attempt_at: string | null;
  last_success_at: string | null;
  version: string | null;
  records: number | null;
  detail: string | null;
}
export interface IntelStatus {
  feeds: IntelFeed[];
}
export const isIntelStatus: Validator<IntelStatus> = (b): b is IntelStatus =>
  obj(b) &&
  Array.isArray(b["feeds"]) &&
  b["feeds"].every(
    (f) =>
      obj(f) &&
      has(f, {
        feed: str,
        last_attempt_at: strOrNull,
        last_success_at: strOrNull,
        version: strOrNull,
        detail: strOrNull,
      }) &&
      numOrNull(f["records"]),
  );

// --- Audit -----------------------------------------------------------------------------------

export interface AuditEntry {
  seq: number;
  id: string;
  occurred_at: string;
  actor_label: string;
  action: string;
  resource_type: string | null;
  resource_id: string | null;
  result: "success" | "failure" | "denied";
  source_ip: string | null;
  record_hash: string;
}
const isAuditEntry = (b: unknown): b is AuditEntry =>
  obj(b) &&
  has(b, {
    seq: num,
    id: str,
    occurred_at: str,
    actor_label: str,
    action: str,
    resource_type: strOrNull,
    resource_id: strOrNull,
    result: str,
    source_ip: strOrNull,
    record_hash: str,
  });
export interface AuditPage {
  items: AuditEntry[];
  next_before_seq: number | null;
}
export const isAuditPage: Validator<AuditPage> = (b): b is AuditPage =>
  obj(b) &&
  Array.isArray(b["items"]) &&
  b["items"].every(isAuditEntry) &&
  (b["next_before_seq"] === null || num(b["next_before_seq"]));

export interface ChainStatus {
  intact: boolean;
  records_checked: number;
  head_hash: string;
  first_break_seq: number | null;
  problem: string | null;
}
export const isChainStatus: Validator<ChainStatus> = (b): b is ChainStatus =>
  obj(b) &&
  bool(b["intact"]) &&
  num(b["records_checked"]) &&
  str(b["head_hash"]);

// --- Reports (ADR-0015) --------------------------------------------------------------------

export interface DeadlineOutcomes {
  due: number;
  met: number;
  missed: number;
  excepted: number;
  pending: number;
  on_time_rate: number | null;
}
export interface VulnerabilityReport {
  period_from: string;
  period_to: string;
  generated_at: string;
  outcomes: DeadlineOutcomes;
  by_tier: {
    tier: Tier;
    outcomes: DeadlineOutcomes;
    remediated: number;
    mean_days_to_remediate: number | null;
    median_days_to_remediate: number | null;
  }[];
  opened: number;
  remediated: number;
  backlog: {
    open: number;
    overdue: number;
    excepted: number;
    overdue_in_kev: number;
    by_tier: Record<string, number>;
  };
  exceptions: {
    granted: number;
    ended: number;
    revoked: number;
    in_force_now: number;
  };
  weeks: { starts: string; opened: number; remediated: number }[];
  /** null for a role that may not read assets. */
  hosts:
    { host: string; open: number; overdue: number; in_kev: number }[] | null;
  basis: string;
}
const isOutcomes = (v: unknown): v is DeadlineOutcomes =>
  obj(v) &&
  has(v, { due: num, met: num, missed: num, excepted: num, pending: num }) &&
  (v["on_time_rate"] === null || num(v["on_time_rate"]));
export const isVulnerabilityReport: Validator<VulnerabilityReport> = (
  b,
): b is VulnerabilityReport =>
  obj(b) &&
  has(b, {
    period_from: str,
    period_to: str,
    generated_at: str,
    opened: num,
    remediated: num,
    basis: str,
  }) &&
  isOutcomes(b["outcomes"]) &&
  Array.isArray(b["by_tier"]) &&
  b["by_tier"].every(
    (t) =>
      obj(t) &&
      str(t["tier"]) &&
      (TIERS as string[]).includes(t["tier"]) &&
      isOutcomes(t["outcomes"]) &&
      num(t["remediated"]) &&
      numOrNull(t["mean_days_to_remediate"]) &&
      numOrNull(t["median_days_to_remediate"]),
  ) &&
  obj(b["backlog"]) &&
  has(b["backlog"], {
    open: num,
    overdue: num,
    excepted: num,
    overdue_in_kev: num,
  }) &&
  obj(b["backlog"]["by_tier"]) &&
  obj(b["exceptions"]) &&
  has(b["exceptions"], {
    granted: num,
    ended: num,
    revoked: num,
    in_force_now: num,
  }) &&
  Array.isArray(b["weeks"]) &&
  b["weeks"].every(
    (w) => obj(w) && has(w, { starts: str, opened: num, remediated: num }),
  ) &&
  (b["hosts"] === null ||
    (Array.isArray(b["hosts"]) &&
      b["hosts"].every(
        (h) =>
          obj(h) && has(h, { host: str, open: num, overdue: num, in_kev: num }),
      )));

// --- FedRAMP evaluation and reports (ADR-0022) -----------------------------------------------

export type Mitigation = "none" | "partial" | "full";
const MITIGATIONS: Mitigation[] = ["none", "partial", "full"];
export type CertificationClass = "B" | "C" | "D";
const CLASSES: CertificationClass[] = ["B", "C", "D"];

/** FedRAMP's Potential Agency Impact N-ratings (VER-EVA-EPA), in its own words. */
export const PAIN_LABELS: Record<number, string> = {
  0: "N0 · Exploitation is extremely unlikely to have any adverse effects on agencies",
  1: "N1 · Minimal customer effects on one or more agencies",
  2: "N2 · Narrow customer effects on one or more agencies",
  3: "N3 · A disruptive customer effect on one agency",
  4: "N4 · A debilitating effect on one agency, or a disruptive effect on more than one",
  5: "N5 · A debilitating customer effect on more than one agency",
};

export interface Evaluation {
  id: string;
  evaluated_at: string;
  evaluated_by: string;
  internet_reachable: boolean;
  likely_exploitable: boolean;
  pain: number | null;
  false_positive: boolean;
  mitigation: Mitigation;
  potential_agency_impact: string | null;
  notes: string | null;
  next_reduction_at: string | null;
  next_reduction_target: number | null;
}

export interface EvaluationHistory {
  items: Evaluation[];
  suggestion: {
    internet_reachable: boolean;
    internet_reachable_why: string;
    likely_exploitable: boolean;
    likely_exploitable_why: string;
  };
}

export const isEvaluation = (v: unknown): v is Evaluation =>
  obj(v) &&
  has(v, {
    id: str,
    evaluated_at: str,
    evaluated_by: str,
    internet_reachable: bool,
    likely_exploitable: bool,
    pain: numOrNull,
    false_positive: bool,
    potential_agency_impact: strOrNull,
    notes: strOrNull,
    next_reduction_at: strOrNull,
    next_reduction_target: numOrNull,
  }) &&
  (MITIGATIONS as unknown[]).includes(v["mitigation"]);

export const isEvaluationHistory: Validator<EvaluationHistory> = (
  b,
): b is EvaluationHistory =>
  obj(b) &&
  Array.isArray(b["items"]) &&
  b["items"].every(isEvaluation) &&
  obj(b["suggestion"]) &&
  has(b["suggestion"], {
    internet_reachable: bool,
    internet_reachable_why: str,
    likely_exploitable: bool,
    likely_exploitable_why: str,
  });

export interface FedrampSettings {
  configured: boolean;
  certification_class: CertificationClass;
  package_uri: string | null;
  vdt_reported_to: string | null;
  avi_reported_to: string | null;
  updated_at: string | null;
  updated_by: string | null;
  unevaluated: number;
}

export const isFedrampSettings: Validator<FedrampSettings> = (
  b,
): b is FedrampSettings =>
  obj(b) &&
  has(b, {
    configured: bool,
    package_uri: strOrNull,
    vdt_reported_to: strOrNull,
    avi_reported_to: strOrNull,
    updated_at: strOrNull,
    updated_by: strOrNull,
    unevaluated: num,
  }) &&
  (CLASSES as unknown[]).includes(b["certification_class"]);

// --- Scans under approval (ADR-0023) ---------------------------------------------------------

export type RunStatus =
  | "QUEUED"
  | "RUNNING"
  | "DONE"
  | "STOPPED"
  | "FAILED"
  | "CANCELLED";
const RUN_STATUSES: RunStatus[] = ["QUEUED", "RUNNING", "DONE", "STOPPED", "FAILED", "CANCELLED"];

export interface ScanScope {
  id: string;
  integration_id: string;
  integration_name: string;
  simulated: boolean;
  name: string;
  networks: string[];
  excluded: string[];
  addresses: number;
  days: number;
  start_minute: number;
  end_minute: number;
  timezone: string;
  hours: string;
  open_now: boolean;
  next_open: string | null;
  cadence_days: number | null;
  next_run_at: string | null;
  status: "ACTIVE" | "RETIRED";
  /** A scan in it is queued or running, so no change can be proposed until it ends. */
  busy: boolean;
  proposed_by: string;
  approved_by: string;
  created_at: string;
  replaces_id: string | null;
  retired_at: string | null;
  retired_by: string | null;
}

export interface ScanRun {
  id: string;
  scope_id: string;
  scope_name: string;
  integration_id: string;
  targets: string[];
  status: RunStatus;
  requested_by: string;
  reason: string | null;
  requested_at: string;
  started_at: string | null;
  finished_at: string | null;
  progress: number | null;
  stop_requested: boolean;
  stopped_by: string | null;
  detail: string | null;
  gmp_task_id: string | null;
}

export interface ScanOverview {
  scopes: ScanScope[];
  runs: ScanRun[];
  scan_logins: Record<string, boolean>;
}

const isScanScope = (v: unknown): v is ScanScope =>
  obj(v) &&
  has(v, {
    id: str,
    integration_id: str,
    integration_name: str,
    simulated: bool,
    name: str,
    networks: strings,
    excluded: strings,
    addresses: num,
    days: num,
    start_minute: num,
    end_minute: num,
    timezone: str,
    hours: str,
    open_now: bool,
    next_open: strOrNull,
    cadence_days: numOrNull,
    next_run_at: strOrNull,
    proposed_by: str,
    approved_by: str,
    created_at: str,
    replaces_id: strOrNull,
    retired_at: strOrNull,
    retired_by: strOrNull,
  }) &&
  (v["status"] === "ACTIVE" || v["status"] === "RETIRED");

const isScanRun = (v: unknown): v is ScanRun =>
  obj(v) &&
  has(v, {
    id: str,
    scope_id: str,
    scope_name: str,
    integration_id: str,
    targets: strings,
    requested_by: str,
    reason: strOrNull,
    requested_at: str,
    started_at: strOrNull,
    finished_at: strOrNull,
    progress: numOrNull,
    stop_requested: bool,
    stopped_by: strOrNull,
    detail: strOrNull,
    gmp_task_id: strOrNull,
  }) &&
  (RUN_STATUSES as unknown[]).includes(v["status"]);

export const isScanRunRecord: Validator<ScanRun> = (b): b is ScanRun => isScanRun(b);
export const isScanScopeRecord: Validator<ScanScope> = (b): b is ScanScope => isScanScope(b);

export const isScanOverview: Validator<ScanOverview> = (b): b is ScanOverview =>
  obj(b) &&
  Array.isArray(b["scopes"]) &&
  b["scopes"].every(isScanScope) &&
  Array.isArray(b["runs"]) &&
  b["runs"].every(isScanRun) &&
  obj(b["scan_logins"]) &&
  Object.values(b["scan_logins"]).every(bool);

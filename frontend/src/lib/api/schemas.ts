// Runtime shapes for every API response the interface uses. Each validator checks what the
// interface relies on; a response that does not match is refused (see client.ts), never trusted.

import type { Validator } from "./client";

type Rec = Record<string, unknown>;
const obj = (v: unknown): v is Rec => typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: unknown): v is string => typeof v === "string";
const strOrNull = (v: unknown): v is string | null => v === null || typeof v === "string";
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
  has(b, { id: str, email: str, display_name: str, role: isRole, mfa_enabled: bool }) &&
  strings(b["pending_steps"]) &&
  strings(b["permissions"]) &&
  (b["tenant"] === null || (obj(b["tenant"]) && has(b["tenant"], { id: str, slug: str, name: str })));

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
export const isAuthenticated: Validator<Authenticated> = (b): b is Authenticated =>
  obj(b) && b["status"] === "authenticated" && str(b["access_token"]) && num(b["expires_in"]) && isProfile(b["user"]);
export const isLoginOutcome: Validator<Authenticated | MfaRequired> = (b): b is Authenticated | MfaRequired =>
  isAuthenticated(b) ||
  (obj(b) && b["status"] === "mfa_required" && str(b["challenge_token"]) && num(b["expires_in"]));

export interface Enrollment {
  secret: string;
  otpauth_uri: string;
}
export const isEnrollment: Validator<Enrollment> = (b): b is Enrollment =>
  obj(b) && str(b["secret"]) && str(b["otpauth_uri"]) && b["otpauth_uri"].startsWith("otpauth://totp/");

export const isRecoveryCodes: Validator<{ recovery_codes: string[] }> = (b): b is { recovery_codes: string[] } =>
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
const isUserRecord = (b: unknown): b is UserRecord =>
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
export const isTemporaryPassword: Validator<TemporaryPassword> = (b): b is TemporaryPassword =>
  obj(b) && isUserRecord(b["user"]) && str(b["temporary_password"]) && str(b["expires_at"]);

// --- Approvals -------------------------------------------------------------------------------

export type ApprovalStatus = "PENDING" | "APPROVED" | "REJECTED" | "CANCELLED" | "EXPIRED" | "FAILED";
export interface Approval {
  id: string;
  action: string;
  description: string;
  target_type: string;
  target_label: string;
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
  (b["decided_by"] === null || party(b["decided_by"]));
export const isApprovalRecord: Validator<Approval> = (b): b is Approval => isApproval(b);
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
}
const isConnector = (b: unknown): b is Connector =>
  obj(b) &&
  has(b, { key: str, name: str, category: str, open_source: bool, ingestion: str, health_check: str, credential: str, summary: str }) &&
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
  credential_set: boolean;
  credential_fingerprint: string | null;
  health: Health;
  health_detail: string | null;
  last_checked_at: string | null;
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
    credential_set: bool,
    credential_fingerprint: strOrNull,
    health: str,
    health_detail: strOrNull,
    last_checked_at: strOrNull,
    created_by: str,
  });
export const isIntegrationRecord: Validator<Integration> = (b): b is Integration => isIntegration(b);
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
  obj(b) && has(b, { id: str, outcome: str, detail: str, checked_at: str, provenance: str });

/** Pausing or disconnecting a live tool answers 202 with an approval request instead. */
export const isIntegrationOrApproval: Validator<Integration | Approval> = (b): b is Integration | Approval =>
  isIntegration(b) || isApproval(b);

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
  obj(b) && Array.isArray(b["items"]) && b["items"].every(isAuditEntry) && (b["next_before_seq"] === null || num(b["next_before_seq"]));

export interface ChainStatus {
  intact: boolean;
  records_checked: number;
  head_hash: string;
  first_break_seq: number | null;
  problem: string | null;
}
export const isChainStatus: Validator<ChainStatus> = (b): b is ChainStatus =>
  obj(b) && bool(b["intact"]) && num(b["records_checked"]) && str(b["head_hash"]);

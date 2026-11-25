/** Integration registry (ADR-0032). The API never returns a credential or a setting's value. */
import { PROVENANCES, type Provenance } from "../types";
import { apiGet, apiRequest, isRecord } from "./client";

export const INTEGRATION_STATUSES = [
  "not_configured",
  "not_verified",
  "connected",
  "error",
  "simulated",
] as const;
export type IntegrationStatus = (typeof INTEGRATION_STATUSES)[number];

export const INTEGRATION_CATEGORIES = [
  "cloud",
  "identity",
  "siem",
  "endpoint",
  "ai",
  "devsecops",
  "vulnerability_data",
] as const;
export type IntegrationCategory = (typeof INTEGRATION_CATEGORIES)[number];

export const PREREQUISITE_KINDS = ["account", "license", "credential", "permission", "setting"] as const;
export type PrerequisiteKind = (typeof PREREQUISITE_KINDS)[number];

export interface Prerequisite {
  kind: PrerequisiteKind;
  text: string;
}

export interface ConnectionTest {
  tested_at: string;
  actor_label: string;
  ok: boolean;
  status: IntegrationStatus;
  provenance: Provenance;
  detail: string;
  missing: string[];
}

export interface Integration {
  key: string;
  name: string;
  provider: string;
  category: IntegrationCategory;
  auth_method: string;
  mode: "real" | "simulated";
  status: IntegrationStatus;
  provenance: Provenance;
  real_provenance: Provenance;
  permissions_requested: string[];
  permissions_granted: string[];
  prerequisites: Prerequisite[];
  settings_required: string[];
  data_sources: string[];
  actions: string[];
  phase: number;
  notes: string;
  detail: string;
  last_tested_at: string | null;
  last_success_at: string | null;
  last_error: string | null;
  last_error_at: string | null;
}

export interface IntegrationDetail extends Integration {
  recent_tests: ConnectionTest[];
}

const isString = (v: unknown): v is string => typeof v === "string";
const isNullableString = (v: unknown): v is string | null => v === null || isString(v);
const isStringList = (v: unknown): v is string[] => Array.isArray(v) && v.every(isString);
const oneOf =
  <T extends string>(values: readonly T[]) =>
  (v: unknown): v is T =>
    (values as readonly unknown[]).includes(v);
const isProvenance = oneOf(PROVENANCES);
const isStatus = oneOf(INTEGRATION_STATUSES);

function isPrerequisite(v: unknown): v is Prerequisite {
  return isRecord(v) && oneOf(PREREQUISITE_KINDS)(v.kind) && isString(v.text);
}

function isConnectionTest(v: unknown): v is ConnectionTest {
  return (
    isRecord(v) &&
    isString(v.tested_at) &&
    isString(v.actor_label) &&
    typeof v.ok === "boolean" &&
    isStatus(v.status) &&
    isProvenance(v.provenance) &&
    isString(v.detail) &&
    isStringList(v.missing)
  );
}

export function isIntegration(v: unknown): v is Integration {
  return (
    isRecord(v) &&
    isString(v.key) &&
    isString(v.name) &&
    isString(v.provider) &&
    oneOf(INTEGRATION_CATEGORIES)(v.category) &&
    isString(v.auth_method) &&
    (v.mode === "real" || v.mode === "simulated") &&
    isStatus(v.status) &&
    isProvenance(v.provenance) &&
    isProvenance(v.real_provenance) &&
    isStringList(v.permissions_requested) &&
    isStringList(v.permissions_granted) &&
    Array.isArray(v.prerequisites) &&
    v.prerequisites.every(isPrerequisite) &&
    isStringList(v.settings_required) &&
    isStringList(v.data_sources) &&
    isStringList(v.actions) &&
    typeof v.phase === "number" &&
    isString(v.notes) &&
    isString(v.detail) &&
    isNullableString(v.last_tested_at) &&
    isNullableString(v.last_success_at) &&
    isNullableString(v.last_error) &&
    isNullableString(v.last_error_at)
  );
}

export function isIntegrationDetail(v: unknown): v is IntegrationDetail {
  return isRecord(v) && Array.isArray(v.recent_tests) && v.recent_tests.every(isConnectionTest) && isIntegration(v);
}

const isIntegrationList = (v: unknown): v is { items: Integration[] } =>
  isRecord(v) && Array.isArray(v.items) && v.items.every(isIntegration);

export const listIntegrations = async (signal?: AbortSignal) =>
  (await apiGet("/api/v1/integrations", isIntegrationList, signal ? { signal } : {})).items;

export const getIntegration = (key: string, signal?: AbortSignal) =>
  apiGet(`/api/v1/integrations/${encodeURIComponent(key)}`, isIntegrationDetail, signal ? { signal } : {});

export const testIntegration = (key: string) =>
  apiRequest(`/api/v1/integrations/${encodeURIComponent(key)}/test`, isIntegrationDetail, { method: "POST" });

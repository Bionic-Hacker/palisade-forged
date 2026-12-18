import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { periodFor } from "./Report";
import { describe, expect, it } from "vitest";
import { App } from "../app/App";
import { TEST_NOW } from "../test/clock";
import { authenticated, fakeApi, SHELL } from "../test/fakeApi";

const approval = (over: Record<string, unknown> = {}) => ({
  id: "ap-1",
  action: "user.grant_account_management",
  description: "Give an account a role that can manage every other account",
  target_type: "user",
  target_id: "u-9",
  target_label: "carol@example.com",
  payload: {},
  reason: "covering the holidays",
  status: "PENDING",
  requested_by: { id: "u-2", label: "alice@example.com" },
  requested_at: "2026-11-27T10:00:00Z",
  expires_at: "2026-11-28T10:00:00Z",
  decided_by: null,
  decided_at: null,
  decision_note: null,
  can_decide: true,
  can_cancel: false,
  ...over,
});

function at(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );
}

describe("Approvals", () => {
  it("approves a request with a note, and refuses to reject without one", async () => {
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated() },
      ...SHELL,
      "GET /api/v1/approvals": [{ status: 200, body: { items: [approval()] } }, { status: 200, body: { items: [approval({ status: "APPROVED", can_decide: false })] } }],
      "POST /api/v1/approvals/ap-1/approve": { status: 200, body: approval({ status: "APPROVED" }) },
    });
    const user = userEvent.setup();
    at("/approvals");
    expect(await screen.findByText("carol@example.com")).toBeInTheDocument();
    expect(screen.getByText(/covering the holidays/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Reject" })).toBeDisabled();
    await user.type(screen.getByLabelText("Note for the record"), "confirmed by phone");
    await user.click(screen.getByRole("button", { name: "Approve and run" }));
    expect(await screen.findByText(/The action ran and was recorded/)).toBeInTheDocument();
    expect(sent.find((r) => r.path === "/api/v1/approvals/ap-1/approve")?.body).toEqual({ note: "confirmed by phone" });
  });

  it("explains a request the viewer may not decide", async () => {
    fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated() },
      ...SHELL,
      "GET /api/v1/approvals": { status: 200, body: { items: [approval({ can_decide: false })] } },
    });
    at("/approvals");
    expect(await screen.findByText(/someone else decides it/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Approve and run" })).not.toBeInTheDocument();
  });
});

const connectors = {
  items: [
    {
      key: "wazuh",
      name: "Wazuh",
      category: "siem_xdr",
      open_source: true,
      ingestion: "pull",
      health_check: "http",
      credential: "username_password",
      produces: ["alerts"],
      summary: "SIEM and XDR.",
      default_port: 55000,
      authenticated_health: true,
      syncs_assets: true,
      syncs_alerts: false,
    },
  ],
};

const SHA = "AB:CD:" + "00:".repeat(29) + "EF";

const integration = (over: Record<string, unknown> = {}) => ({
  id: "in-1",
  connector: "wazuh",
  connector_name: "Wazuh",
  name: "Wazuh lab",
  base_url: "https://wazuh.manager:55000",
  mode: "LIVE",
  data_provenance: "LIVE",
  status: "ACTIVE",
  verify_tls: false,
  tls_pin: null,
  tls_pinned_at: null,
  tls_trusted: false,
  credential_set: true,
  credential_fingerprint: "hmac:1234abcd",
  credential_set_at: "2026-11-27T10:00:00Z",
  health: "UNKNOWN",
  health_detail: null,
  last_checked_at: null,
  last_synced_at: null,
  sync_detail: null,
  vulnerability_index: null,
  created_by: "erin@example.com",
  created_at: "2026-11-27T10:00:00Z",
  updated_at: "2026-11-27T10:00:00Z",
  disconnected_at: null,
  ...over,
});

const certificate = (over: Record<string, unknown> = {}) => ({
  sha256: SHA,
  subject: "wazuh.manager",
  issuer: "wazuh.manager",
  self_signed: true,
  not_before: "2026-11-27T00:00:00Z",
  not_after: "2027-11-27T00:00:00Z",
  dns_names: ["wazuh.manager"],
  key: "RSA 2048",
  matches_pin: null,
  ...over,
});

describe("Integrations", () => {
  it("registers a live tool with a write-only credential", async () => {
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("SECURITY_ENGINEER") },
      ...SHELL,
      "GET /api/v1/integrations": { status: 200, body: { items: [] } },
      "GET /api/v1/integrations/connectors": { status: 200, body: connectors },
      "POST /api/v1/integrations": { status: 201, body: integration({ credential_set: true }) },
    });
    const user = userEvent.setup();
    at("/integrations");
    expect(await screen.findByText(/No tools registered yet/)).toBeInTheDocument();
    await user.type(screen.getByLabelText("Name"), "Wazuh lab");
    await user.selectOptions(screen.getByLabelText("Mode"), "LIVE");
    await user.type(screen.getByLabelText("Server address"), "https://wazuh.lab");
    await user.type(screen.getByLabelText("Username"), "palisade");
    await user.type(screen.getByLabelText("Password"), "s3cret");
    await user.click(screen.getByRole("button", { name: "Register integration" }));
    const created = sent.find((r) => r.method === "POST" && r.path === "/api/v1/integrations");
    expect(created?.body).toEqual({ connector: "wazuh", name: "Wazuh lab", mode: "LIVE", base_url: "https://wazuh.lab", credential: "palisade:s3cret" });
    expect(await screen.findByText(/Next: check its certificate, then trust it/)).toBeInTheDocument();
  });

  it("shows the server's certificate, then pins exactly that fingerprint", async () => {
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("SECURITY_ENGINEER") },
      ...SHELL,
      "GET /api/v1/integrations": [
        { status: 200, body: { items: [integration()] } },
        { status: 200, body: { items: [integration({ tls_pin: SHA, tls_trusted: true, tls_pinned_at: "2026-11-27T11:00:00Z" })] } },
      ],
      "GET /api/v1/integrations/connectors": { status: 200, body: connectors },
      "POST /api/v1/integrations/in-1/tls/inspect": { status: 200, body: certificate() },
      "PUT /api/v1/integrations/in-1/tls/pin": { status: 200, body: integration({ tls_pin: SHA, tls_trusted: true }) },
    });
    const user = userEvent.setup();
    at("/integrations");
    expect(await screen.findByText(/Certificate not trusted: no login is sent/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Certificate" }));
    await user.click(screen.getByRole("button", { name: "Read the server's certificate" }));
    expect(await screen.findByText(SHA)).toBeInTheDocument();
    expect(screen.getByText("SELF-SIGNED")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Trust this certificate" }));
    expect(await screen.findByText(/certificate trusted. Check health to sign in/)).toBeInTheDocument();
    expect(sent.find((r) => r.method === "PUT")?.body).toEqual({ sha256: SHA });
    expect(await screen.findByText(/Certificate pinned/)).toBeInTheDocument();
  });

  it("warns loudly when the server no longer presents the pinned certificate", async () => {
    fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("SECURITY_ENGINEER") },
      ...SHELL,
      "GET /api/v1/integrations": { status: 200, body: { items: [integration({ tls_pin: SHA, tls_trusted: true })] } },
      "GET /api/v1/integrations/connectors": { status: 200, body: connectors },
      "POST /api/v1/integrations/in-1/tls/inspect": { status: 200, body: certificate({ sha256: "11:" + SHA.slice(3), matches_pin: false }) },
    });
    const user = userEvent.setup();
    at("/integrations");
    await user.click(await screen.findByRole("button", { name: "Certificate" }));
    await user.click(screen.getByRole("button", { name: "Read the server's certificate" }));
    expect(await screen.findByText(/This is NOT the pinned certificate/)).toBeInTheDocument();
    expect(screen.getByText("make wazuh-login")).toBeInTheDocument();
  });

  it("names the Greenbone lab's own command for checking a Greenbone certificate", async () => {
    fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("SECURITY_ENGINEER") },
      ...SHELL,
      "GET /api/v1/integrations": {
        status: 200,
        body: { items: [integration({ connector: "openvas", connector_name: "Greenbone OpenVAS", name: "Greenbone lab" })] },
      },
      "GET /api/v1/integrations/connectors": { status: 200, body: connectors },
      "POST /api/v1/integrations/in-1/tls/inspect": { status: 200, body: certificate({ matches_pin: null }) },
    });
    const user = userEvent.setup();
    at("/integrations");
    await user.click(await screen.findByRole("button", { name: "Certificate" }));
    await user.click(screen.getByRole("button", { name: "Read the server's certificate" }));
    expect(await screen.findByText("make greenbone-login")).toBeInTheDocument();
    expect(screen.queryByText("make wazuh-login")).not.toBeInTheDocument();
  });

  it("names a vulnerability index other than Wazuh's own, and stays quiet about the default", async () => {
    fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("SECURITY_ENGINEER") },
      ...SHELL,
      "GET /api/v1/integrations": {
        status: 200,
        body: {
          items: [
            integration({ id: "in-2", connector: "wazuh_indexer", connector_name: "Wazuh indexer", name: "Indexer", vulnerability_index: "wazuh-states-vulnerabilities-*" }),
            integration({ id: "in-3", connector: "wazuh_indexer", connector_name: "Wazuh indexer", name: "Fixture", vulnerability_index: "palisade-fixture-vulnerabilities-run1" }),
          ],
        },
      },
      "GET /api/v1/integrations/connectors": { status: 200, body: connectors },
    });
    at("/integrations");
    expect(await screen.findByText("palisade-fixture-vulnerabilities-run1")).toBeInTheDocument();
    expect(screen.getAllByText(/Reads vulnerabilities from/)).toHaveLength(1);
    expect(screen.queryByText("wazuh-states-vulnerabilities-*")).not.toBeInTheDocument();
  });

  it("replaces a refused login with a new username and password", async () => {
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("SECURITY_ENGINEER") },
      ...SHELL,
      "GET /api/v1/integrations": { status: 200, body: { items: [integration({ health: "DEGRADED", health_detail: "Wazuh refused the stored login" })] } },
      "GET /api/v1/integrations/connectors": { status: 200, body: connectors },
      "PUT /api/v1/integrations/in-1/credential": { status: 200, body: integration() },
    });
    const user = userEvent.setup();
    at("/integrations");
    await user.click(await screen.findByRole("button", { name: "Replace login" }));
    const form = screen.getByRole("form", { name: "Replace the login for Wazuh lab" });
    await user.type(within(form).getByLabelText("Username"), "palisade");
    await user.type(within(form).getByLabelText("Password"), "N3w.Pass");
    await user.click(within(form).getByRole("button", { name: "Save login" }));
    expect(await screen.findByText("Wazuh lab: login replaced. Check health to try it.")).toBeInTheDocument();
    expect(sent.find((r) => r.method === "PUT")?.body).toEqual({ credential: "palisade:N3w.Pass" });
  });

  it("syncs a tool's assets and reports what changed", async () => {
    fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("SECURITY_ENGINEER") },
      ...SHELL,
      "GET /api/v1/integrations": { status: 200, body: { items: [integration({ tls_pin: SHA, tls_trusted: true })] } },
      "GET /api/v1/integrations/connectors": { status: 200, body: connectors },
      "POST /api/v1/integrations/in-1/sync": {
        status: 200,
        body: { kind: "assets", provenance: "LIVE", total: 3, created: 3, updated: 0, unchanged: 0, removed: 0, restored: 0, synced_at: "2026-11-27T11:00:00Z", detail: "3 hosts: 3 new, 0 changed, 0 removed, 0 back" },
      },
    });
    const user = userEvent.setup();
    at("/integrations");
    await user.click(await screen.findByRole("button", { name: "Sync assets" }));
    expect(await screen.findByText("Wazuh lab synced (LIVE): 3 hosts: 3 new, 0 changed, 0 removed, 0 back.")).toBeInTheDocument();
  });

  it("is read-only for roles that cannot manage tools", async () => {
    fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("ADMINISTRATOR") },
      ...SHELL,
      "GET /api/v1/integrations": { status: 200, body: { items: [] } },
      "GET /api/v1/integrations/connectors": { status: 200, body: connectors },
    });
    at("/integrations");
    expect(await screen.findByRole("heading", { name: "Catalog" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Register integration" })).not.toBeInTheDocument();
  });
});

const asset = (over: Record<string, unknown> = {}) => ({
  id: "as-1",
  hostname: "dc01.corp.example",
  ip_address: "10.20.0.10",
  os_name: "Microsoft Windows Server 2022",
  os_version: "10.0.20348",
  os_platform: "windows",
  agent_status: "active",
  agent_version: "Wazuh v4.14.11",
  groups: ["default", "domain-controllers"],
  registered_at: "2026-09-01T10:00:00Z",
  last_seen_at: "2026-11-27T10:59:00Z",
  first_synced_at: "2026-11-27T10:00:00Z",
  last_synced_at: "2026-11-27T11:00:00Z",
  removed_at: null,
  provenance: "LIVE",
  integration_id: "in-1",
  integration_name: "Wazuh lab",
  connector: "wazuh",
  source_ref: "001",
  exposure: "unknown",
  exposure_set_by: null,
  exposure_set_at: null,
  observed_at: "2026-11-27T11:00:00Z",
  ...over,
});

const counts = { total: 2, active: 1, disconnected: 1, never_connected: 0, other: 0, removed: 1 };

describe("Integrations for an administrator", () => {
  it("explains that registering tools needs a Security Engineer, and where to grant it", async () => {
    fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("ADMINISTRATOR") },
      ...SHELL,
      "GET /api/v1/integrations": { status: 200, body: { items: [integration()] } },
      "GET /api/v1/integrations/connectors": { status: 200, body: connectors },
    });
    at("/integrations");
    const note = await screen.findByText(/needs the/);
    expect(note).toHaveTextContent("Security Engineer");
    expect(within(note).getByRole("link", { name: "Administration" })).toHaveAttribute("href", "/administration");
    expect(screen.queryByRole("heading", { name: "Register a tool" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Sync assets" })).toBeNull();
  });
});

describe("Assets", () => {
  it("lists hosts with where each record came from", async () => {
    fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("ADMINISTRATOR") },
      ...SHELL,
      "GET /api/v1/assets?limit=50": {
        status: 200,
        body: {
          items: [asset(), asset({ id: "as-2", hostname: "ws-07", agent_status: "disconnected", provenance: "SIMULATED", integration_name: "Demo Wazuh", source_ref: "004" })],
          total: 2,
          counts,
        },
      },
    });
    at("/assets");
    expect(await screen.findByText("dc01.corp.example")).toBeInTheDocument();
    expect(screen.getAllByText("Microsoft Windows Server 2022 10.0.20348")).toHaveLength(2);
    expect(screen.getByText("Wazuh lab · agent 001")).toBeInTheDocument();
    expect(screen.getByText("SIMULATED")).toBeInTheDocument();
    expect(screen.getAllByText("Disconnected").length).toBeGreaterThan(0);
    expect(screen.getAllByText("default, domain-controllers")).toHaveLength(2);
  });

  it("lets an engineer say whether a host is internet-facing, and reloads", async () => {
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("SECURITY_ENGINEER") },
      ...SHELL,
      "GET /api/v1/assets?limit=50": [
        { status: 200, body: { items: [asset()], total: 1, counts } },
        {
          status: 200,
          body: {
            items: [asset({ exposure: "internal", exposure_set_by: "erin@example.com", exposure_set_at: "2026-11-30T12:00:00Z" })],
            total: 1,
            counts,
          },
        },
      ],
      "PUT /api/v1/assets/as-1/exposure": {
        status: 200,
        body: asset({ exposure: "internal", exposure_set_by: "erin@example.com", exposure_set_at: "2026-11-30T12:00:00Z" }),
      },
    });
    const user = userEvent.setup();
    at("/assets");
    const select = await screen.findByRole("combobox", { name: "Internet exposure of dc01.corp.example" });
    expect(select).toHaveValue("unknown");
    await user.selectOptions(select, "internal");
    expect(await screen.findByText("by erin@example.com")).toBeInTheDocument();
    const put = sent.find((r) => r.method === "PUT");
    expect(put?.path).toBe("/api/v1/assets/as-1/exposure");
    expect(put?.body).toEqual({ exposure: "internal" });
  });

  it("shows exposure as text to a role that may not set it", async () => {
    fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("ADMINISTRATOR") },
      ...SHELL,
      "GET /api/v1/assets?limit=50": { status: 200, body: { items: [asset()], total: 1, counts } },
    });
    at("/assets");
    expect(await screen.findByText("Not set (counted as exposed)")).toBeInTheDocument();
    expect(screen.queryByRole("combobox", { name: /Internet exposure/ })).toBeNull();
  });

  it("shows each host's open vulnerabilities, linked to them", async () => {
    fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("ADMINISTRATOR") },
      ...SHELL,
      "GET /api/v1/assets?limit=50": {
        status: 200,
        body: {
          items: [asset({ open_vulnerabilities: { critical: 1, high: 2, medium: 0, low: 0, unscored: 0, total: 3 } })],
          total: 1,
          counts,
        },
      },
    });
    at("/assets");
    const link = await screen.findByRole("link", { name: "3 open vulnerabilities on dc01.corp.example" });
    expect(link).toHaveAttribute("href", "/vulnerabilities?asset=as-1");
    expect(within(link).getByText("1 critical")).toBeInTheDocument();
  });

  it("filters by status and shows removed hosts on request", async () => {
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("ADMINISTRATOR") },
      ...SHELL,
      "GET /api/v1/assets?limit=50": { status: 200, body: { items: [asset()], total: 1, counts } },
      "GET /api/v1/assets?status=disconnected&limit=50": { status: 200, body: { items: [], total: 0, counts } },
      "GET /api/v1/assets?status=disconnected&include_removed=true&limit=50": {
        status: 200,
        body: { items: [asset({ agent_status: "disconnected", removed_at: "2026-11-27T11:00:00Z" })], total: 1, counts },
      },
    });
    const user = userEvent.setup();
    at("/assets");
    await screen.findByText("dc01.corp.example");
    await user.selectOptions(screen.getByLabelText("Agent status"), "disconnected");
    expect(await screen.findByText("No hosts match these filters.")).toBeInTheDocument();
    await user.click(screen.getByLabelText("Include removed hosts"));
    expect(await screen.findByText("REMOVED")).toBeInTheDocument();
    expect(sent.map((r) => r.path)).toContain("/api/v1/assets?status=disconnected&include_removed=true&limit=50");
  });

  it("explains where assets come from when there are none", async () => {
    fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("SECURITY_ENGINEER") },
      ...SHELL,
      "GET /api/v1/assets?limit=50": { status: 200, body: { items: [], total: 0, counts: { ...counts, total: 0, active: 0, disconnected: 0, removed: 0 } } },
    });
    at("/assets");
    const empty = await screen.findByText(/No assets yet/);
    expect(within(empty).getByRole("link", { name: "Integrations" })).toHaveAttribute("href", "/integrations");
  });
});

const detection = (over: Record<string, unknown> = {}) => ({
  id: "de-1",
  detected_at: "2026-11-28T21:00:00Z",
  severity: "high",
  rule_id: "5712",
  rule_level: 10,
  title: "sshd: brute force trying to get access to the system.",
  rule_groups: ["sshd", "authentication_failures"],
  mitre_techniques: ["T1110.001"],
  mitre_tactics: ["Credential Access"],
  host_name: "web01.corp.example",
  host_ip: "10.20.1.15",
  agent_id: "003",
  asset_id: "as-3",
  location: "/var/log/auth.log",
  full_log: "<script>alert(1)</script> Invalid user admin from 203.0.113.9",
  provenance: "LIVE",
  integration_id: "in-2",
  integration_name: "Wazuh indexer",
  connector: "wazuh_indexer",
  source_ref: "1764363600.2",
  observed_at: "2026-11-28T21:01:00Z",
  ...over,
});

describe("Detections", () => {
  const last24 = { critical: 1, high: 4, medium: 9, low: 30 };

  it("lists alerts with severity, technique, host and source, and shows the raw log as text", async () => {
    fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("ADMINISTRATOR") },
      ...SHELL,
      "GET /api/v1/detections?limit=50": {
        status: 200,
        body: { items: [detection(), detection({ id: "de-2", severity: "critical", title: "Executable dropped", asset_id: null, host_name: "unknown-host", provenance: "SIMULATED", mitre_techniques: [] })], total: 2, last_24_hours: last24 },
      },
    });
    const user = userEvent.setup();
    at("/detections");
    expect(await screen.findByText("sshd: brute force trying to get access to the system.")).toBeInTheDocument();
    expect(screen.getByText("30")).toBeInTheDocument();
    const link = screen.getByRole("link", { name: "T1110.001" });
    expect(link).toHaveAttribute("href", "https://attack.mitre.org/techniques/T1110/001/");
    expect(link).toHaveAttribute("rel", expect.stringContaining("noopener"));
    expect(screen.getByText("not in Assets")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "in Assets" })).toHaveAttribute("href", "/assets?q=web01.corp.example");
    expect(screen.getByText("SIMULATED")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "sshd: brute force trying to get access to the system." }));
    // The log came from a monitored host: rendered as text, never as markup.
    expect(screen.getByText(/<script>alert\(1\)<\/script> Invalid user admin/)).toBeInTheDocument();
    expect(document.querySelector("pre script")).toBeNull();
  });

  it("filters to critical and high", async () => {
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("ADMINISTRATOR") },
      ...SHELL,
      "GET /api/v1/detections?limit=50": { status: 200, body: { items: [detection()], total: 1, last_24_hours: last24 } },
      "GET /api/v1/detections?severity=critical&severity=high&limit=50": { status: 200, body: { items: [], total: 0, last_24_hours: last24 } },
    });
    const user = userEvent.setup();
    at("/detections");
    await screen.findByText("sshd: brute force trying to get access to the system.");
    await user.selectOptions(screen.getByRole("combobox", { name: "Severity" }), "critical_high");
    expect(await screen.findByText("No alerts match these filters.")).toBeInTheDocument();
    expect(sent.map((r) => r.path)).toContain("/api/v1/detections?severity=critical&severity=high&limit=50");
  });
});

const account = (over: Record<string, unknown> = {}) => ({
  id: "u-7",
  email: "smoke-engineer@example.com",
  display_name: "Smoke Engineer",
  role: "SECURITY_ENGINEER",
  is_active: true,
  mfa_enabled: true,
  must_change_password: false,
  locked: false,
  last_login_at: "2026-11-28T10:00:00Z",
  ...over,
});

describe("Administration: removing accounts", () => {
  it("deactivates an account, reversibly", async () => {
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated() },
      ...SHELL,
      "GET /api/v1/users": { status: 200, body: { items: [account({ id: "u-1", email: "derrick@example.com", display_name: "Derrick Mack", role: "ADMINISTRATOR" }), account()] } },
      "PATCH /api/v1/users/u-7": { status: 200, body: account({ is_active: false }) },
    });
    const user = userEvent.setup();
    at("/administration");
    const table = await screen.findByRole("table");
    const mine = within(table).getByText("Derrick Mack").closest("tr") as HTMLElement;
    expect(within(mine).getByText("You")).toBeInTheDocument(); // no actions on your own account
    const row = within(table).getByText("Smoke Engineer").closest("tr") as HTMLElement;
    await user.click(within(row).getByRole("button", { name: "Deactivate" }));
    expect(await screen.findByText(/Smoke Engineer is deactivated/)).toBeInTheDocument();
    expect(sent.find((r) => r.method === "PATCH")?.body).toEqual({ is_active: false });
  });

  it("deletes an account only after a second, explicit confirmation", async () => {
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated() },
      ...SHELL,
      "GET /api/v1/users": [
        { status: 200, body: { items: [account()] } },
        { status: 200, body: { items: [] } },
      ],
      "DELETE /api/v1/users/u-7": { status: 204 },
    });
    const user = userEvent.setup();
    at("/administration");
    await user.click(await screen.findByRole("button", { name: "Delete" }));
    expect(sent.some((r) => r.method === "DELETE")).toBe(false);
    expect(screen.getByText(/for good\?/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Delete permanently" }));
    expect(await screen.findByText("smoke-engineer@example.com deleted.")).toBeInTheDocument();
    expect(sent.some((r) => r.method === "DELETE" && r.path === "/api/v1/users/u-7")).toBe(true);
  });
});

describe("Administration", () => {
  it("creates an account and shows its one-time password once", async () => {
    fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated() },
      ...SHELL,
      "GET /api/v1/users": { status: 200, body: { items: [] } },
      "POST /api/v1/users": {
        status: 201,
        body: {
          user: {
            id: "u-5",
            email: "new@example.com",
            display_name: "New Analyst",
            role: "SECURITY_ANALYST",
            is_active: true,
            mfa_enabled: false,
            must_change_password: true,
            locked: false,
            last_login_at: null,
          },
          temporary_password: "abcd-efgh-jkmn-pqrs",
          expires_at: "2026-11-30T10:00:00Z",
        },
      },
    });
    const user = userEvent.setup();
    at("/administration");
    await user.type(await screen.findByLabelText("Email"), "new@example.com");
    await user.type(screen.getByLabelText("Name"), "New Analyst");
    const roles = within(screen.getByLabelText("Role")).getAllByRole("option").map((o) => o.textContent);
    expect(roles).not.toContain("Administrator"); // granted only with a second approver
    await user.click(screen.getByRole("button", { name: "Create account" }));
    expect(await screen.findByText("abcd-efgh-jkmn-pqrs")).toBeInTheDocument();
  });
});

describe("Vulnerabilities", () => {
  const open = {
    critical: 1,
    high: 2,
    medium: 0,
    low: 0,
    unscored: 1,
    opened_last_7_days: 3,
    overdue: 1,
    due_within_7_days: 2,
    forensic_triage: 1,
    in_kev: 1,
    excepted: 0,
  };
  const finding = (over: Record<string, unknown> = {}) => ({
    id: "f-1",
    cve: "CVE-2024-6387",
    severity: "critical",
    score: 9.8,
    score_version: "3.1",
    under_evaluation: false,
    category: "Packages",
    package_name: "openssh-server",
    package_version: "8.7p1",
    package_arch: "x86_64",
    package_path: null,
    condition: "Package less than 9.8p1",
    fixed_version: "9.8p1",
    title: "<img src=x onerror=alert(1)> regreSSHion",
    reference: "https://nvd.nist.gov/vuln/detail/CVE-2024-6387",
    published_at: null,
    tool_detected_at: "2026-11-30T10:00:00Z",
    agent_id: "001",
    host_name: "web01.corp.example",
    asset_id: "as-1",
    status: "open",
    first_seen_at: "2026-11-29T10:00:00Z",
    opened_at: "2026-11-29T10:00:00Z",
    last_seen_at: "2026-11-30T10:00:00Z",
    resolved_at: null,
    provenance: "LIVE",
    integration_id: "in-2",
    integration_name: "Wazuh indexer",
    source_ref: "001_openssh_CVE-2024-6387",
    remediation_tier: "14d",
    due_at: "2026-12-13T10:00:00Z",
    forensic_triage: false,
    remediation_basis:
      "publicly exposed (assumed: exposure not set) · not in KEV · not automatable · total control",
    kev: false,
    kev_date_added: null,
    kev_ransomware: null,
    kev_forensic_triage: null,
    epss: 0.42,
    epss_percentile: 0.97,
    exception: null,
    ...over,
  });
  const group = (over: Record<string, unknown> = {}) => ({
    package_name: "openssl",
    condition: "Package less than 3.0.13",
    fixed_version: "3.0.13",
    versions: ["3.0.7"],
    cves: ["CVE-2023-0286", "CVE-2023-0215"],
    cve_count: 2,
    hosts: ["dc01.corp.example", "web01.corp.example"],
    host_count: 2,
    finding_count: 3,
    worst_severity: "high",
    max_score: 7.4,
    earliest_due_at: "2026-12-02T10:00:00Z",
    most_urgent_tier: "3d",
    kev: false,
    forensic_triage: 0,
    ...over,
  });

  it("groups findings into upgrades by default, then shows each finding of one package", async () => {
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("ADMINISTRATOR") },
      ...SHELL,
      "GET /api/v1/vulnerabilities": { status: 200, body: { items: [finding()], total: 1, open } },
      "GET /api/v1/vulnerabilities?limit=50": { status: 200, body: { items: [finding()], total: 1, open } },
      "GET /api/v1/vulnerabilities/by-package?limit=50": { status: 200, body: { items: [group()], total: 1 } },
      "GET /api/v1/vulnerabilities?package=openssl": {
        status: 200,
        body: { items: [finding({ id: "f-2", cve: "CVE-2023-0286", package_name: "openssl", severity: "high", score: 7.4, condition: "Package less than 3.0.13", fixed_version: "3.0.13" })], total: 1, open },
      },
      "GET /api/v1/vulnerabilities?package=openssl&limit=50": {
        status: 200,
        body: { items: [finding({ id: "f-2", cve: "CVE-2023-0286", package_name: "openssl", severity: "high", score: 7.4, condition: "Package less than 3.0.13", fixed_version: "3.0.13" })], total: 1, open },
      },
    });
    const user = userEvent.setup();
    at("/vulnerabilities");
    expect(await screen.findByText("openssl")).toBeInTheDocument();
    expect(screen.getByText("3.0.13")).toBeInTheDocument(); // "Upgrade to 3.0.13"
    expect(screen.getByRole("link", { name: "CVE-2023-0286" })).toHaveAttribute("href", "https://nvd.nist.gov/vuln/detail/CVE-2023-0286");
    expect(screen.getByRole("button", { name: "By remediation" })).toHaveAttribute("aria-pressed", "true");
    // The tiles count everything open.
    expect(screen.getByText("new · 7 days")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Show each finding for openssl" }));
    expect(await screen.findByRole("button", { name: "CVE-2023-0286" })).toBeInTheDocument();
    expect(screen.getByText("PACKAGE openssl")).toBeInTheDocument();
    expect(sent.map((r) => r.path)).toContain("/api/v1/vulnerabilities?package=openssl&limit=50");
  });

  it("shows network findings by their Greenbone test, port and fix, as text", async () => {
    const oid = "1.3.6.1.4.1.25623.1.0.104999";
    const network = finding({
      id: "n-1",
      kind: "network_vulnerability",
      cve: "CVE-2023-48795",
      severity: "medium",
      score: 5.9,
      category: "Network",
      package_name: null,
      package_version: null,
      package_arch: null,
      condition: null,
      fixed_version: null,
      title: "SSH Terrapin",
      agent_id: null,
      integration_name: "Greenbone lab",
      source_ref: `10.20.1.15|22/tcp|${oid}|CVE-2023-48795`,
      network: {
        host_ip: "10.20.1.15",
        port: 22,
        protocol: "tcp",
        port_label: "22/tcp",
        nvt_oid: oid,
        nvt_name: "SSH Terrapin <script>alert(1)</script>",
        qod: 80,
        solution_type: "VendorFix",
        solution: "Update the SSH server.",
      },
    });
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("SECURITY_ENGINEER") },
      ...SHELL,
      "GET /api/v1/vulnerabilities": { status: 200, body: { items: [network], total: 1, open } },
      "GET /api/v1/vulnerabilities?limit=50": { status: 200, body: { items: [network], total: 1, open } },
      "GET /api/v1/vulnerabilities/by-package?limit=50": {
        status: 200,
        body: {
          items: [group({ kind: "network_vulnerability", nvt_oid: oid, package_name: "SSH Terrapin", condition: "Update the SSH server.", fixed_version: null, versions: ["22/tcp"], cves: ["CVE-2023-48795"], cve_count: 1 })],
          total: 1,
        },
      },
      [`GET /api/v1/vulnerabilities?nvt=${oid}`]: { status: 200, body: { items: [network], total: 1, open } },
      [`GET /api/v1/vulnerabilities?nvt=${oid}&limit=50`]: { status: 200, body: { items: [network], total: 1, open } },
      "GET /api/v1/vulnerabilities?kind=network_vulnerability": { status: 200, body: { items: [network], total: 1, open } },
      "GET /api/v1/vulnerabilities?kind=network_vulnerability&limit=50": { status: 200, body: { items: [network], total: 1, open } },
      "GET /api/v1/vulnerabilities/by-package?kind=network_vulnerability&limit=50": { status: 200, body: { items: [], total: 0 } },
    });
    const user = userEvent.setup();
    at("/vulnerabilities");
    // A network remediation is one Greenbone test and its fix, with the ports it was found on.
    expect(await screen.findByRole("button", { name: "Show each finding for SSH Terrapin" })).toBeInTheDocument();
    expect(screen.getByText("NETWORK")).toBeInTheDocument();
    expect(screen.getByText("22/tcp")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Show each finding for SSH Terrapin" }));
    expect(await screen.findByText("TEST SSH Terrapin")).toBeInTheDocument();
    expect(sent.map((r) => r.path)).toContain(`/api/v1/vulnerabilities?nvt=${oid}&limit=50`);
    // The finding names where it was found, and the scanner's words stay text.
    await user.click(await screen.findByRole("button", { name: "CVE-2023-48795" }));
    expect(screen.getByText("10.20.1.15 · 22/tcp")).toBeInTheDocument();
    expect(screen.getByText("80% quality of detection")).toBeInTheDocument();
    expect(screen.getByText("VendorFix: Update the SSH server.")).toBeInTheDocument();
    expect(screen.getAllByText(/SSH Terrapin <script>alert\(1\)<\/script>/).length).toBeGreaterThan(0);
    expect(document.querySelector("script")).toBeNull();
    // The source filter asks for network scans only.
    await user.click(screen.getByRole("button", { name: "show all" }));
    await user.selectOptions(screen.getByRole("combobox", { name: "Source" }), "network_vulnerability");
    await waitFor(() => expect(sent.map((r) => r.path)).toContain("/api/v1/vulnerabilities?kind=network_vulnerability&limit=50"));
  });

  it("records a FedRAMP evaluation on a finding, starting from Palisade's suggestion", async () => {
    const evaluation = {
      id: "e-1",
      evaluated_at: "2026-11-30T10:00:00Z",
      evaluated_by: "Erin Engineer",
      internet_reachable: true,
      likely_exploitable: true,
      pain: 4,
      false_positive: false,
      mitigation: "none",
      potential_agency_impact: null,
      notes: null,
      next_reduction_at: null,
      next_reduction_target: null,
    };
    const suggestion = {
      internet_reachable: true,
      internet_reachable_why: "The host is marked publicly exposed on Assets.",
      likely_exploitable: true,
      likely_exploitable_why: "The CVE is in CISA's Known Exploited Vulnerabilities catalog.",
    };
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("SECURITY_ENGINEER") },
      ...SHELL,
      "GET /api/v1/vulnerabilities": { status: 200, body: { items: [finding()], total: 1, open } },
      "GET /api/v1/vulnerabilities?limit=50": { status: 200, body: { items: [finding()], total: 1, open } },
      "GET /api/v1/vulnerabilities/by-package?limit=50": { status: 200, body: { items: [], total: 0 } },
      "GET /api/v1/vulnerabilities/f-1/evaluations": { status: 200, body: { items: [], suggestion } },
      "POST /api/v1/vulnerabilities/f-1/evaluations": { status: 201, body: evaluation },
    });
    const user = userEvent.setup();
    at("/vulnerabilities");
    await user.click(await screen.findByRole("button", { name: "By host" }));
    await user.click(await screen.findByRole("button", { name: "CVE-2024-6387" }));
    const panel = await screen.findByRole("region", { name: "FedRAMP evaluation" });
    expect(within(panel).getByText(/Not evaluated yet/)).toBeInTheDocument();
    await user.click(within(panel).getByRole("button", { name: "Evaluate" }));
    // Pre-filled from what Palisade knows, with the reason shown; the engineer decides.
    const lev = within(panel).getByRole("group", { name: "Likely exploitable (LEV)?" });
    expect(within(lev).getByRole("radio", { name: "Yes" })).toBeChecked();
    expect(within(panel).getByText(/in CISA's Known Exploited Vulnerabilities catalog/)).toBeInTheDocument();
    const save = within(panel).getByRole("button", { name: "Save the evaluation" });
    expect(save).toBeDisabled(); // a rating is the engineer's to choose
    await user.selectOptions(
      within(panel).getByRole("combobox", { name: "Potential Agency Impact N-rating (PAIN)" }),
      "4",
    );
    await user.click(save);
    const post = sent.find((r) => r.method === "POST" && r.path.endsWith("/evaluations"));
    expect(post?.body).toMatchObject({
      internet_reachable: true,
      likely_exploitable: true,
      pain: 4,
      false_positive: false,
      mitigation: "none",
      next_reduction_at: null,
    });
  });

  it("asks why a finding is a false positive and sends no rating for it", async () => {
    const suggestion = {
      internet_reachable: false,
      internet_reachable_why: "The host's exposure is not set on Assets: decide from what you know.",
      likely_exploitable: false,
      likely_exploitable_why: "Not known to be exploited.",
    };
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("SECURITY_ENGINEER") },
      ...SHELL,
      "GET /api/v1/vulnerabilities": { status: 200, body: { items: [finding()], total: 1, open } },
      "GET /api/v1/vulnerabilities?limit=50": { status: 200, body: { items: [finding()], total: 1, open } },
      "GET /api/v1/vulnerabilities/by-package?limit=50": { status: 200, body: { items: [], total: 0 } },
      "GET /api/v1/vulnerabilities/f-1/evaluations": { status: 200, body: { items: [], suggestion } },
      "POST /api/v1/vulnerabilities/f-1/evaluations": {
        status: 422,
        body: { error: { code: "x", message: "Refused for the test." } },
      },
    });
    const user = userEvent.setup();
    at("/vulnerabilities");
    await user.click(await screen.findByRole("button", { name: "By host" }));
    await user.click(await screen.findByRole("button", { name: "CVE-2024-6387" }));
    const panel = await screen.findByRole("region", { name: "FedRAMP evaluation" });
    await user.click(within(panel).getByRole("button", { name: "Evaluate" }));
    await user.click(within(panel).getByRole("checkbox", { name: /False positive/ }));
    expect(within(panel).queryByRole("combobox", { name: /PAIN/ })).toBeNull();
    const save = within(panel).getByRole("button", { name: "Save the evaluation" });
    expect(save).toBeDisabled(); // the reason is required
    await user.type(within(panel).getByLabelText("Why it is a false positive"), "Not loaded.");
    await user.click(save);
    expect(await within(panel).findByRole("alert")).toHaveTextContent("Refused for the test.");
    const post = sent.find((r) => r.method === "POST" && r.path.endsWith("/evaluations"));
    expect(post?.body).toMatchObject({ false_positive: true, pain: null, notes: "Not loaded." });
  });

  it("shows the current evaluation and the earlier ones, read-only for an auditor", async () => {
    const base = {
      evaluated_by: "Erin Engineer",
      internet_reachable: true,
      likely_exploitable: true,
      false_positive: false,
      potential_agency_impact: null,
      notes: null,
      next_reduction_at: null,
      next_reduction_target: null,
    };
    const items = [
      { ...base, id: "e-1", evaluated_at: "2026-11-20T10:00:00Z", pain: 5, mitigation: "none" },
      {
        ...base,
        id: "e-2",
        evaluated_at: "2026-11-28T10:00:00Z",
        pain: 3,
        mitigation: "partial",
        potential_agency_impact: "Session data on the web tier.",
        next_reduction_at: "2026-12-10T12:00:00Z",
        next_reduction_target: 1,
      },
    ];
    const suggestion = {
      internet_reachable: true,
      internet_reachable_why: "x",
      likely_exploitable: true,
      likely_exploitable_why: "y",
    };
    fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("AUDITOR") },
      ...SHELL,
      "GET /api/v1/vulnerabilities": { status: 200, body: { items: [finding()], total: 1, open } },
      "GET /api/v1/vulnerabilities?limit=50": { status: 200, body: { items: [finding()], total: 1, open } },
      "GET /api/v1/vulnerabilities/by-package?limit=50": { status: 200, body: { items: [], total: 0 } },
      "GET /api/v1/vulnerabilities/f-1/evaluations": { status: 200, body: { items, suggestion } },
    });
    const user = userEvent.setup();
    at("/vulnerabilities");
    await user.click(await screen.findByRole("button", { name: "By host" }));
    await user.click(await screen.findByRole("button", { name: "CVE-2024-6387" }));
    const panel = await screen.findByRole("region", { name: "FedRAMP evaluation" });
    expect(
      within(panel).getByText(/PAIN-3 · likely exploitable · internet-reachable · Partially mitigated, by Erin Engineer/),
    ).toBeInTheDocument();
    expect(within(panel).getByText("Agency impact: Session data on the web tier.")).toBeInTheDocument();
    expect(within(panel).getByText(/Next: down to PAIN-1 by/)).toBeInTheDocument();
    const earlier = within(panel).getByRole("list", { name: "Earlier evaluations" });
    expect(within(earlier).getByText(/PAIN-5 · likely exploitable/)).toBeInTheDocument();
    expect(within(panel).queryByRole("button", { name: /Evaluate/ })).toBeNull();
  });

  it("shows a network result without a CVE by its test, with its own deadline policy", async () => {
    const oid = "1.3.6.1.4.1.25623.1.0.105611";
    const weak = finding({
      id: "w-1",
      kind: "network_weakness",
      cve: null,
      severity: "medium",
      score: 4.3,
      category: "Network",
      package_name: null,
      package_version: null,
      package_arch: null,
      condition: null,
      fixed_version: null,
      title: "Weak RDP encryption",
      agent_id: null,
      remediation_tier: "90d",
      remediation_policy: "adr-0020",
      remediation_basis: "no CVE · internal (assumed: exposure not set) · medium (4.3)",
      integration_name: "Greenbone lab",
      source_ref: `10.20.1.20|3389/tcp|${oid}`,
      network: {
        host_ip: "10.20.1.20",
        port: 3389,
        protocol: "tcp",
        port_label: "3389/tcp",
        nvt_oid: oid,
        nvt_name: "Weak RDP encryption",
        qod: 80,
        solution_type: "Mitigation",
        solution: "Require TLS 1.2 or later for RDP.",
      },
    });
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("SECURITY_ENGINEER") },
      ...SHELL,
      "GET /api/v1/vulnerabilities": { status: 200, body: { items: [weak], total: 1, open } },
      "GET /api/v1/vulnerabilities?limit=50": { status: 200, body: { items: [weak], total: 1, open } },
      "GET /api/v1/vulnerabilities/by-package?limit=50": {
        status: 200,
        body: {
          items: [group({ kind: "network_weakness", nvt_oid: oid, package_name: "Weak RDP encryption", condition: "Require TLS 1.2 or later for RDP.", fixed_version: null, versions: ["3389/tcp"], cves: [], cve_count: 0, most_urgent_tier: "90d" })],
          total: 1,
        },
      },
      [`GET /api/v1/vulnerabilities?nvt=${oid}&limit=50`]: { status: 200, body: { items: [weak], total: 1, open } },
      "GET /api/v1/vulnerabilities?kind=network_weakness&limit=50": { status: 200, body: { items: [weak], total: 1, open } },
      "GET /api/v1/vulnerabilities/by-package?kind=network_weakness&limit=50": { status: 200, body: { items: [], total: 0 } },
    });
    const user = userEvent.setup();
    at("/vulnerabilities");
    // The remediation is the test, marked as having no CVE.
    expect(await screen.findByRole("button", { name: "Show each finding for Weak RDP encryption" })).toBeInTheDocument();
    expect(screen.getByText("NO CVE")).toBeInTheDocument();
    expect(screen.getByText("None")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Show each finding for Weak RDP encryption" }));
    expect(sent.map((r) => r.path)).toContain(`/api/v1/vulnerabilities?nvt=${oid}&limit=50`);
    // The row says so where the CVE would be, and the details name the policy and the reason.
    await user.click(await screen.findByRole("button", { name: "No CVE" }));
    expect(screen.getByText("90 days, from when it opened")).toBeInTheDocument();
    expect(screen.getByText(/Results without a CVE \(ADR-0020\)/)).toBeInTheDocument();
    expect(screen.getByText("no CVE · internal (assumed: exposure not set) · medium (4.3)")).toBeInTheDocument();
    expect(screen.queryByText("EPSS")).toBeNull();
    expect(screen.queryByText("Reference")).toBeNull();
    // The source filter can ask for these alone.
    await user.click(screen.getByRole("button", { name: "show all" }));
    await user.selectOptions(screen.getByRole("combobox", { name: "Source" }), "network_weakness");
    await waitFor(() => expect(sent.map((r) => r.path)).toContain("/api/v1/vulnerabilities?kind=network_weakness&limit=50"));
  });

  it("puts deadlines first: KEV, forensic triage, overdue, and the reason why", async () => {
    const kev = finding({
      id: "f-9",
      cve: "CVE-2021-44228",
      package_name: "log4j",
      remediation_tier: "3d_triage",
      due_at: "2020-01-01T00:00:00Z",
      forensic_triage: true,
      remediation_basis: "publicly exposed · in KEV since 2021-12-10 · automatable · total control",
      kev: true,
      kev_date_added: "2021-12-10",
      kev_ransomware: true,
      epss: 0.944,
    });
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("SECURITY_ENGINEER") },
      ...SHELL,
      "GET /api/v1/vulnerabilities": { status: 200, body: { items: [kev], total: 1, open } },
      "GET /api/v1/vulnerabilities?limit=50": { status: 200, body: { items: [kev], total: 1, open } },
      "GET /api/v1/vulnerabilities/by-package?limit=50": { status: 200, body: { items: [], total: 0 } },
      "GET /api/v1/vulnerabilities?overdue=true": { status: 200, body: { items: [kev], total: 1, open } },
      "GET /api/v1/vulnerabilities?overdue=true&limit=50": { status: 200, body: { items: [kev], total: 1, open } },
      "GET /api/v1/vulnerabilities/f-9": { status: 200, body: { ...kev, events: [] } },
      "GET /api/v1/vulnerabilities/intelligence": {
        status: 200,
        body: {
          feeds: [
            { feed: "kev", last_attempt_at: "2026-11-30T12:00:00Z", last_success_at: "2026-11-30T12:00:00Z", version: "2026.11.27", records: 1808, detail: "read from www.cisa.gov" },
            { feed: "epss", last_attempt_at: "2026-11-30T13:00:00Z", last_success_at: "2026-11-30T12:00:00Z", version: "2026-11-30", records: 3, detail: "api.first.org timed out" },
          ],
        },
      },
    });
    const user = userEvent.setup();
    at("/vulnerabilities");
    await user.click(await screen.findByRole("button", { name: "By host" }));
    const table = await screen.findByRole("table");
    expect(within(table).getByText("3 days + forensic triage")).toBeInTheDocument();
    expect(within(table).getByText(/overdue by \d+ days/)).toBeInTheDocument();
    expect(within(table).getByText("KEV")).toBeInTheDocument();
    expect(within(table).getByText("EPSS 94%")).toBeInTheDocument();
    expect(screen.getByText("overdue")).toBeInTheDocument(); // a tile
    expect(await screen.findByText(/CISA KEV catalog 2026.11.27 \(1808 entries\)/)).toBeInTheDocument();
    expect(screen.getByText(/Last EPSS attempt failed: api.first.org timed out/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "CVE-2021-44228" }));
    expect(screen.getByText(/in KEV since 2021-12-10/)).toBeInTheDocument();
    expect(screen.getByText(/already compromised/)).toBeInTheDocument();
    expect(screen.getByText(/known ransomware use/)).toBeInTheDocument();
    await user.selectOptions(screen.getByRole("combobox", { name: "Deadline" }), "overdue");
    expect(sent.map((r) => r.path)).toContain("/api/v1/vulnerabilities?overdue=true&limit=50");
  });

  it("lets an engineer ask to accept a finding's risk, which goes to Approvals", async () => {
    const f = finding({ id: "f-2", cve: "CVE-2024-6387" });
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("SECURITY_ENGINEER") },
      ...SHELL,
      "GET /api/v1/vulnerabilities": { status: 200, body: { items: [f], total: 1, open } },
      "GET /api/v1/vulnerabilities?limit=50": { status: 200, body: { items: [f], total: 1, open } },
      "GET /api/v1/vulnerabilities/by-package?limit=50": { status: 200, body: { items: [], total: 0 } },
      "GET /api/v1/vulnerabilities/f-2": { status: 200, body: { ...f, events: [] } },
      "POST /api/v1/vulnerabilities/f-2/exceptions": {
        status: 202,
        body: {
          id: "ap-1",
          action: "finding.risk_exception",
          description: "Accept the risk",
          target_type: "finding",
          target_label: "CVE-2024-6387 on dc01",
          payload: { days: 21 },
          reason: "x",
          status: "PENDING",
          requested_by: { id: "u", label: "erin@example.com" },
          requested_at: "2026-11-30T12:00:00Z",
          expires_at: "2026-12-01T12:00:00Z",
          decided_by: null,
          decided_at: null,
          decision_note: null,
          can_decide: false,
          can_cancel: true,
        },
      },
    });
    const user = userEvent.setup();
    at("/vulnerabilities");
    await user.click(await screen.findByRole("button", { name: "By host" }));
    await user.click(await screen.findByRole("button", { name: "CVE-2024-6387" }));
    expect(screen.getByText(/up to 90 days/)).toBeInTheDocument();
    const ask = screen.getByRole("button", { name: "Ask to accept the risk" });
    expect(ask).toBeDisabled();
    await user.type(
      screen.getByLabelText("Why, and what protects it meanwhile"),
      "Vendor appliance; the certified build ships in March.",
    );
    const days = screen.getByLabelText("Days");
    await user.clear(days);
    await user.type(days, "21");
    await user.click(ask);
    expect(await screen.findByText(/Sent for approval/)).toBeInTheDocument();
    const post = sent.find((r) => r.method === "POST" && r.path.endsWith("/exceptions"));
    expect(post?.body).toEqual({
      reason: "Vendor appliance; the certified build ships in March.",
      days: 21,
    });
  });

  it("shows accepted risk in place of a missed deadline, and never offers it for triage", async () => {
    const excepted = finding({
      id: "f-3",
      cve: "CVE-2024-6387",
      due_at: "2020-01-01T00:00:00Z",
      exception: {
        id: "ex-1",
        status: "active",
        granted_at: "2026-11-30T12:00:00Z",
        expires_at: "2026-12-30T12:00:00Z",
        days: 30,
        reason: "Vendor appliance; the certified build ships in March.",
        requested_by: "erin@example.com",
        approved_by: "vince@example.com",
        revoked_at: null,
        revoked_by: null,
        revoke_reason: null,
      },
    });
    const triage = finding({
      id: "f-4",
      cve: "CVE-2021-44228",
      package_name: "log4j",
      remediation_tier: "3d_triage",
      forensic_triage: true,
      kev: true,
    });
    fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("SECURITY_ENGINEER") },
      ...SHELL,
      "GET /api/v1/vulnerabilities": { status: 200, body: { items: [excepted, triage], total: 2, open } },
      "GET /api/v1/vulnerabilities?limit=50": { status: 200, body: { items: [excepted, triage], total: 2, open } },
      "GET /api/v1/vulnerabilities/by-package?limit=50": { status: 200, body: { items: [], total: 0 } },
      "GET /api/v1/vulnerabilities/f-3": { status: 200, body: { ...excepted, events: [] } },
      "GET /api/v1/vulnerabilities/f-4": { status: 200, body: { ...triage, events: [] } },
    });
    const user = userEvent.setup();
    at("/vulnerabilities");
    await user.click(await screen.findByRole("button", { name: "By host" }));
    const table = await screen.findByRole("table");
    expect(within(table).getByText("Risk accepted")).toBeInTheDocument();
    expect(within(table).queryByText(/overdue by/)).toBeNull();
    await user.click(screen.getByRole("button", { name: "CVE-2024-6387" }));
    expect(screen.getByText(/approved by vince@example.com/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "CVE-2021-44228" }));
    expect(screen.getByText(/No risk exception is possible/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Ask to accept the risk" })).toBeNull();
  });

  it("opens a finding to show its description as text and its history", async () => {
    fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("ADMINISTRATOR") },
      ...SHELL,
      "GET /api/v1/vulnerabilities": { status: 200, body: { items: [finding()], total: 1, open } },
      "GET /api/v1/vulnerabilities?limit=50": { status: 200, body: { items: [finding()], total: 1, open } },
      "GET /api/v1/vulnerabilities/by-package?limit=50": { status: 200, body: { items: [], total: 0 } },
      "GET /api/v1/vulnerabilities/f-1": {
        status: 200,
        body: { ...finding(), events: [{ kind: "opened", at: "2026-11-29T10:00:00Z" }, { kind: "resolved", at: "2026-11-29T12:00:00Z" }, { kind: "reopened", at: "2026-11-30T09:00:00Z" }] },
      },
    });
    const user = userEvent.setup();
    at("/vulnerabilities");
    await user.click(await screen.findByRole("button", { name: "By host" }));
    await user.click(await screen.findByRole("button", { name: "CVE-2024-6387" }));
    // From the tool's feed: rendered as text, never as markup.
    expect(screen.getByText("<img src=x onerror=alert(1)> regreSSHion")).toBeInTheDocument();
    expect(document.querySelector("dd img")).toBeNull();
    expect(await screen.findByText("reopened")).toBeInTheDocument();
    expect(screen.getByText("in Assets")).toHaveAttribute("href", "/assets?q=web01.corp.example");
    expect(screen.getByText("LIVE")).toBeInTheDocument();
  });

  it("filters to findings that came back after being fixed", async () => {
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("ADMINISTRATOR") },
      ...SHELL,
      "GET /api/v1/vulnerabilities": { status: 200, body: { items: [finding()], total: 1, open } },
      "GET /api/v1/vulnerabilities?limit=50": { status: 200, body: { items: [finding()], total: 1, open } },
      "GET /api/v1/vulnerabilities/by-package?limit=50": { status: 200, body: { items: [group()], total: 1 } },
      "GET /api/v1/vulnerabilities?status=reopened": { status: 200, body: { items: [], total: 0, open } },
      "GET /api/v1/vulnerabilities?status=reopened&limit=50": { status: 200, body: { items: [], total: 0, open } },
      "GET /api/v1/vulnerabilities/by-package?status=reopened&limit=50": { status: 200, body: { items: [], total: 0 } },
    });
    const user = userEvent.setup();
    at("/vulnerabilities");
    await screen.findByText("openssl");
    await user.selectOptions(screen.getByLabelText("Status"), "reopened");
    expect(await screen.findByText("No vulnerabilities match these filters.")).toBeInTheDocument();
    expect(sent.map((r) => r.path)).toContain("/api/v1/vulnerabilities/by-package?status=reopened&limit=50");
  });

  it("says how findings arrive when there are none", async () => {
    fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("ADMINISTRATOR") },
      ...SHELL,
      "GET /api/v1/vulnerabilities": { status: 200, body: { items: [], total: 0, open: { ...open, critical: 0, high: 0, unscored: 0, opened_last_7_days: 0 } } },
      "GET /api/v1/vulnerabilities?limit=50": { status: 200, body: { items: [], total: 0, open: { ...open, critical: 0, high: 0, unscored: 0, opened_last_7_days: 0 } } },
      "GET /api/v1/vulnerabilities/by-package?limit=50": { status: 200, body: { items: [], total: 0 } },
    });
    at("/vulnerabilities");
    expect(await screen.findByText(/No vulnerabilities yet/)).toBeInTheDocument();
  });
});

describe("Exceptions", () => {
  const ex = (over: Record<string, unknown> = {}) => ({
    id: "ex-1",
    status: "active",
    granted_at: "2026-11-30T12:00:00Z",
    expires_at: new Date(Date.now() + 10 * 86_400_000).toISOString(),
    days: 30,
    reason: "Vendor appliance; the certified build ships in March.",
    requested_by: "erin@example.com",
    approved_by: "vince@example.com",
    revoked_at: null,
    revoked_by: null,
    revoke_reason: null,
    finding_id: "f-1",
    cve: "CVE-2024-6387",
    package_name: "openssh-server",
    host_name: "dc01.corp.example",
    finding_status: "open",
    remediation_tier: "14d",
    due_at: "2026-12-13T10:00:00Z",
    ...over,
  });
  const counts = { active: 1, expiring_within_7_days: 0, expired: 0, revoked: 0 };

  it("lets a Vulnerability Manager revoke one early, with a reason", async () => {
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("VULNERABILITY_MANAGER") },
      ...SHELL,
      "GET /api/v1/exceptions?status=active": [
        { status: 200, body: { items: [ex()], counts } },
        { status: 200, body: { items: [], counts: { ...counts, active: 0, revoked: 1 } } },
      ],
      "POST /api/v1/exceptions/ex-1/revoke": {
        status: 200,
        body: ex({ status: "revoked", revoked_at: "2026-12-01T00:00:00Z", revoked_by: "vince@example.com", revoke_reason: "fixed build arrived" }),
      },
    });
    const user = userEvent.setup();
    at("/exceptions");
    expect(await screen.findByText("CVE-2024-6387")).toBeInTheDocument();
    expect(screen.getByText(/days left of 30/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Revoke" }));
    await user.type(screen.getByLabelText("Why end it now"), "fixed build arrived");
    await user.click(screen.getByRole("button", { name: "Revoke exception" }));
    expect(await screen.findByText(/Revoked\. The deadline for CVE-2024-6387/)).toBeInTheDocument();
    const post = sent.find((r) => r.method === "POST" && r.path.endsWith("/revoke"));
    expect(post?.body).toEqual({ reason: "fixed build arrived" });
  });

  it("shows exceptions to an engineer without a way to revoke them", async () => {
    fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("SECURITY_ENGINEER") },
      ...SHELL,
      "GET /api/v1/exceptions?status=active": { status: 200, body: { items: [ex()], counts } },
    });
    at("/exceptions");
    expect(await screen.findByText("CVE-2024-6387")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Revoke" })).toBeNull();
  });

  it("names an exception for a result without a CVE by its test", async () => {
    const weak = ex({
      cve: null,
      title: "Weak RDP encryption",
      package_name: null,
      port: "3389/tcp",
      remediation_tier: "90d",
    });
    fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("SECURITY_ENGINEER") },
      ...SHELL,
      "GET /api/v1/exceptions?status=active": { status: 200, body: { items: [weak], counts } },
    });
    at("/exceptions");
    const link = await screen.findByRole("link", { name: "Weak RDP encryption" });
    expect(link).toHaveAttribute("href", "/vulnerabilities?q=Weak%20RDP%20encryption");
    expect(screen.getByText(/port 3389\/tcp/)).toBeInTheDocument();
    expect(screen.getByText(/Deadline: 90 days/)).toBeInTheDocument();
  });
});

describe("Manager Report", () => {
  const [from, to] = periodFor("this-month", TEST_NOW);
  const reportPath = `/api/v1/reports/vulnerabilities?from=${from}&to=${to}`;
  const csvPath = `/api/v1/reports/vulnerabilities/export?from=${from}&to=${to}`;
  const outcomes = (o: Record<string, unknown> = {}) => ({
    due: 5,
    met: 1,
    missed: 2,
    excepted: 1,
    pending: 1,
    on_time_rate: 1 / 3,
    ...o,
  });
  const report = (over: Record<string, unknown> = {}) => ({
    period_from: "2026-11-01",
    period_to: "2026-12-01",
    generated_at: "2026-11-30T12:00:00Z",
    outcomes: outcomes(),
    by_tier: [
      {
        tier: "14d",
        outcomes: outcomes(),
        remediated: 2,
        mean_days_to_remediate: 13,
        median_days_to_remediate: 13,
      },
      {
        tier: "60d",
        outcomes: outcomes({ due: 0, met: 0, missed: 0, excepted: 0, pending: 0, on_time_rate: null }),
        remediated: 0,
        mean_days_to_remediate: null,
        median_days_to_remediate: null,
      },
    ],
    opened: 5,
    remediated: 2,
    backlog: { open: 3, overdue: 1, excepted: 1, overdue_in_kev: 1, by_tier: { "14d": 3 } },
    exceptions: { granted: 1, ended: 0, revoked: 0, in_force_now: 1 },
    weeks: [{ starts: "2026-11-01", opened: 5, remediated: 2 }],
    hosts: [{ host: "db01.corp.example", open: 3, overdue: 1, in_kev: 1 }],
    basis: "LIVE and IMPORTED findings only.",
    ...over,
  });

  it("leads with the on-time rate, then tiers, the backlog and hosts; exports the evidence", async () => {
    const created: string[] = [];
    Object.defineProperty(URL, "createObjectURL", {
      configurable: true,
      writable: true,
      value: () => {
        created.push("blob");
        return "blob:report";
      },
    });
    Object.defineProperty(URL, "revokeObjectURL", {
      configurable: true,
      writable: true,
      value: () => undefined,
    });
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("VULNERABILITY_MANAGER") },
      ...SHELL,
      [`GET ${reportPath}`]: { status: 200, body: report() },
      [`GET ${csvPath}`]: { status: 200, body: "cve,outcome" },
    });
    const user = userEvent.setup();
    at("/report");
    const tiles = await screen.findByLabelText("Deadlines in this period");
    expect(within(tiles).getByText("33%")).toBeInTheDocument(); // on time
    expect(screen.getByText("14 days")).toBeInTheDocument();
    expect(screen.queryByText("60 days")).toBeNull(); // nothing in that tier
    expect(screen.getByText("db01.corp.example")).toBeInTheDocument();
    expect(screen.getAllByText("13.0 d")).toHaveLength(2); // mean and median
    await user.click(screen.getByRole("button", { name: "Export the evidence (CSV)" }));
    await waitFor(() => expect(created).toHaveLength(1));
    expect(from).toMatch(/^\d{4}-\d{2}-01$/);
    expect(sent.map((r) => r.path)).toContain(csvPath);
  });

  it("sets FedRAMP's class and package link, then downloads each report", async () => {
    const created: string[] = [];
    Object.defineProperty(URL, "createObjectURL", {
      configurable: true,
      writable: true,
      value: () => {
        created.push("blob");
        return "blob:fedramp";
      },
    });
    Object.defineProperty(URL, "revokeObjectURL", {
      configurable: true,
      writable: true,
      value: () => undefined,
    });
    const settings = {
      configured: false,
      certification_class: "C",
      package_uri: null,
      vdt_reported_to: null,
      avi_reported_to: null,
      updated_at: null,
      updated_by: null,
      unevaluated: 3,
    };
    const configured = {
      ...settings,
      configured: true,
      certification_class: "D",
      package_uri: "https://trust.example.com/package.json",
      updated_at: "2026-11-30T12:00:00Z",
      updated_by: "Maya Manager",
    };
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("VULNERABILITY_MANAGER") },
      ...SHELL,
      [`GET ${reportPath}`]: { status: 200, body: report() },
      "GET /api/v1/fedramp/settings": [
        { status: 200, body: settings },
        { status: 200, body: configured },
      ],
      "PUT /api/v1/fedramp/settings": { status: 200, body: configured },
      "GET /api/v1/fedramp/reports/vdt": { status: 200, body: { vulnerabilities: [] } },
    });
    const user = userEvent.setup();
    at("/report");
    const section = await screen.findByRole("region", { name: "FedRAMP vulnerability reports" });
    expect(within(section).getByText(/3 open findings/)).toBeInTheDocument();
    expect(within(section).getByText(/claims compliance with no framework/)).toBeInTheDocument();
    const vdt = within(section).getByRole("button", {
      name: "Download the Vulnerability Detail Report (JSON)",
    });
    expect(vdt).toBeDisabled(); // no package link yet
    await user.click(within(section).getByRole("button", { name: "Change FedRAMP settings" }));
    await user.selectOptions(within(section).getByRole("combobox", { name: "Certification class" }), "D");
    await user.type(
      within(section).getByLabelText("Certification Package Overview link (https)"),
      "https://trust.example.com/package.json",
    );
    await user.click(within(section).getByRole("button", { name: "Save" }));
    const put = sent.find((r) => r.method === "PUT");
    expect(put?.body).toEqual({
      certification_class: "D",
      package_uri: "https://trust.example.com/package.json",
    });
    expect(await within(section).findByText("https://trust.example.com/package.json")).toBeInTheDocument();
    expect(within(section).getByText(/Class D timeframes/)).toBeInTheDocument();
    await user.click(
      within(section).getByRole("button", { name: "Download the Vulnerability Detail Report (JSON)" }),
    );
    await waitFor(() => expect(created).toHaveLength(1));
    expect(sent.map((r) => r.path)).toContain("/api/v1/fedramp/reports/vdt");
  });

  it("shows FedRAMP reports to an auditor without the settings form", async () => {
    fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("AUDITOR") },
      ...SHELL,
      [`GET ${reportPath}`]: { status: 200, body: report() },
      "GET /api/v1/fedramp/settings": {
        status: 200,
        body: {
          configured: true,
          certification_class: "C",
          package_uri: "https://trust.example.com/package.json",
          vdt_reported_to: "2026-11-30T12:00:00Z",
          avi_reported_to: null,
          updated_at: null,
          updated_by: null,
          unevaluated: 0,
        },
      },
    });
    at("/report");
    const section = await screen.findByRole("region", { name: "FedRAMP vulnerability reports" });
    expect(within(section).getByText("Every open finding is evaluated")).toBeInTheDocument();
    expect(within(section).queryByRole("button", { name: "Change FedRAMP settings" })).toBeNull();
    expect(within(section).getByText(/Continues from/)).toBeInTheDocument();
    expect(within(section).getByText(/The first covers the last month/)).toBeInTheDocument();
  });

  it("downloads the POA&M in OSCAL, with simulated data only when ticked", async () => {
    const created: string[] = [];
    Object.defineProperty(URL, "createObjectURL", {
      configurable: true,
      writable: true,
      value: () => {
        created.push("blob");
        return "blob:poam";
      },
    });
    Object.defineProperty(URL, "revokeObjectURL", {
      configurable: true,
      writable: true,
      value: () => undefined,
    });
    const live = "/api/v1/reports/poam?closed_days=90&include_simulated=false";
    const withSimulated = "/api/v1/reports/poam?closed_days=0&include_simulated=true";
    const nothing = "No findings are in scope, and an OSCAL POA&M needs at least one item.";
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("VULNERABILITY_MANAGER") },
      ...SHELL,
      [`GET ${reportPath}`]: { status: 200, body: report() },
      [`GET ${live}`]: { status: 200, body: { "plan-of-action-and-milestones": {} } },
      [`GET ${withSimulated}`]: {
        status: 409,
        body: { error: { code: "nothing_to_export", message: nothing } },
      },
    });
    const user = userEvent.setup();
    at("/report");
    const section = await screen.findByRole("region", {
      name: "Plan of Action and Milestones (OSCAL)",
    });
    expect(within(section).getByText(/claims compliance with no framework/)).toBeInTheDocument();
    const download = within(section).getByRole("button", {
      name: "Download the POA&M (OSCAL JSON)",
    });
    await user.click(download);
    await waitFor(() => expect(created).toHaveLength(1));
    expect(sent.map((r) => r.path)).toContain(live);
    expect(
      within(section).getByText(/^Downloaded poam-\d{4}-\d{2}-\d{2}\.json\.$/),
    ).toBeInTheDocument();
    // Simulated data only when asked; nothing in scope is said plainly, not downloaded empty.
    await user.selectOptions(
      within(section).getByRole("combobox", { name: "Closed findings" }),
      "0",
    );
    await user.click(within(section).getByRole("checkbox", { name: /Include simulated data/ }));
    await user.click(download);
    expect(await within(section).findByRole("alert")).toHaveTextContent("needs at least one item");
    expect(created).toHaveLength(1);
  });

  it("gives an executive the numbers, without hosts or an export", async () => {
    fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("EXECUTIVE") },
      ...SHELL,
      [`GET ${reportPath}`]: { status: 200, body: report({ hosts: null }) },
    });
    at("/report");
    const tiles = await screen.findByLabelText("Deadlines in this period");
    expect(within(tiles).getByText("33%")).toBeInTheDocument();
    expect(screen.queryByText("db01.corp.example")).toBeNull();
    expect(screen.queryByRole("button", { name: /Export/ })).toBeNull();
    expect(screen.queryByRole("button", { name: /POA&M/ })).toBeNull();
  });
});

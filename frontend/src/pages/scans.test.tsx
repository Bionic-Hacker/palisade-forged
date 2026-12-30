import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../app/App";
import { authenticated, fakeApi, SHELL } from "../test/fakeApi";
import { FOLLOW_MS } from "./Scans";

// Scans under approval (ADR-0023).

function at(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );
}

const greenbone = {
  id: "in-gb",
  connector: "openvas",
  connector_name: "Greenbone OpenVAS",
  name: "Greenbone lab",
  base_url: "https://greenbone-gmp:9390",
  mode: "LIVE",
  data_provenance: "LIVE",
  status: "ACTIVE",
  verify_tls: false,
  tls_pin: "AB:CD",
  tls_pinned_at: "2026-12-18T10:00:00Z",
  tls_trusted: true,
  credential_set: true,
  credential_fingerprint: "hmac:1234abcd",
  credential_set_at: "2026-12-18T10:00:00Z",
  scan_login_set: true,
  health: "HEALTHY",
  health_detail: null,
  last_checked_at: null,
  last_synced_at: null,
  sync_detail: null,
  vulnerability_index: null,
  created_by: "erin@example.com",
  created_at: "2026-12-18T10:00:00Z",
  updated_at: "2026-12-18T10:00:00Z",
  disconnected_at: null,
};

const scope = (over: Record<string, unknown> = {}) => ({
  id: "sc-1",
  integration_id: "in-gb",
  integration_name: "Greenbone lab",
  simulated: false,
  name: "Lab servers",
  networks: ["10.20.1.0/24"],
  excluded: ["10.20.1.1/32"],
  addresses: 256,
  days: 31,
  start_minute: 1320,
  end_minute: 300,
  timezone: "America/Chicago",
  hours: "Mon to Fri, 22:00 to 05:00 (overnight), America/Chicago",
  open_now: false,
  next_open: "2026-12-19T04:00:00Z",
  cadence_days: 7,
  next_run_at: "2026-12-25T04:00:00Z",
  status: "ACTIVE",
  busy: false,
  proposed_by: "erin@example.com",
  approved_by: "ezra@example.com",
  created_at: "2026-12-18T10:00:00Z",
  replaces_id: null,
  retired_at: null,
  retired_by: null,
  ...over,
});

const run = (over: Record<string, unknown> = {}) => ({
  id: "run-1",
  scope_id: "sc-1",
  scope_name: "Lab servers",
  integration_id: "in-gb",
  targets: ["10.20.1.15/32"],
  status: "QUEUED",
  requested_by: "maya@example.com",
  reason: "verify the OpenSSH fix",
  requested_at: "2026-12-18T11:00:00Z",
  started_at: null,
  finished_at: null,
  progress: null,
  stop_requested: false,
  stopped_by: null,
  detail: "waiting for the scope's hours",
  gmp_task_id: null,
  ...over,
});

const overview = (over: Record<string, unknown> = {}) => ({
  scopes: [scope()],
  runs: [run()],
  scan_logins: { "in-gb": true },
  ...over,
});

const pending = {
  id: "ap-9",
  action: "scan.scope",
  description: "Let Palisade scan these networks, at these hours, with Greenbone",
  target_type: "scan_scope",
  target_id: "sc-2",
  target_label: "Lab servers on Greenbone lab",
  payload: {
    scope_id: "sc-2",
    networks: ["10.20.1.0/24"],
    excluded: ["10.20.1.1/32"],
    addresses: 256,
    hours: "Mon to Fri, 22:00 to 05:00 (overnight), America/Chicago",
    cadence_days: 7,
    replaces_id: null,
  },
  reason: "Weekly coverage of the lab servers",
  status: "PENDING",
  requested_by: { id: "u-2", label: "erin@example.com" },
  requested_at: "2026-12-18T10:00:00Z",
  expires_at: "2026-12-19T10:00:00Z",
  decided_by: null,
  decided_at: null,
  decision_note: null,
  can_decide: true,
  can_cancel: false,
};

describe("Scans", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("follows a running scan on its own, and stops once nothing is open", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const running = run({ status: "RUNNING", progress: 30, started_at: "2026-12-18T11:01:00Z", detail: "Greenbone: Running" });
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("VULNERABILITY_MANAGER") },
      ...SHELL,
      "GET /api/v1/scans": [
        { status: 200, body: overview({ runs: [running] }) },
        { status: 200, body: overview({ runs: [{ ...running, progress: 60 }] }) },
        { status: 200, body: overview({ runs: [{ ...running, status: "DONE", progress: null, detail: "Greenbone: Done" }] }) },
      ],
    });
    at("/scans");
    expect(await screen.findByText(/Running · 30%/)).toBeInTheDocument();
    expect(screen.getByText(/Updating every 10 seconds/)).toBeInTheDocument();
    await vi.advanceTimersByTimeAsync(FOLLOW_MS);
    expect(await screen.findByText(/Running · 60%/)).toBeInTheDocument();
    await vi.advanceTimersByTimeAsync(FOLLOW_MS);
    expect(await screen.findByText("Done")).toBeInTheDocument();
    expect(screen.queryByText(/Updating every 10 seconds/)).not.toBeInTheDocument();
    const reads = () => sent.filter((r) => r.method === "GET" && r.path === "/api/v1/scans").length;
    const after = reads();
    await vi.advanceTimersByTimeAsync(FOLLOW_MS * 3);
    expect(reads()).toBe(after);
  });

  it("proposes a scope, which goes to Approvals rather than taking effect", async () => {
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("SECURITY_ENGINEER") },
      ...SHELL,
      "GET /api/v1/scans": { status: 200, body: overview({ scopes: [], runs: [] }) },
      "GET /api/v1/integrations": { status: 200, body: { items: [greenbone] } },
      "POST /api/v1/scans/scopes": { status: 202, body: pending },
    });
    const user = userEvent.setup();
    at("/scans");
    expect(await screen.findByText(/No approved scope yet, so Palisade scans nothing/)).toBeInTheDocument();
    await user.click(await screen.findByRole("button", { name: "Propose a scope" }));
    const ask = screen.getByRole("button", { name: "Ask for approval" });
    expect(ask).toBeDisabled();
    await user.type(screen.getByLabelText("Name"), "Lab servers");
    await user.type(screen.getByLabelText("Networks to scan"), "10.20.1.0/24");
    await user.type(screen.getByLabelText("Leave out (optional)"), "10.20.1.1/32");
    await user.clear(screen.getByLabelText("Time zone"));
    await user.type(screen.getByLabelText("Time zone"), "America/Chicago");
    await user.type(screen.getByLabelText("Scan it all every (days)"), "7");
    await user.type(screen.getByLabelText("Why (the approver reads this)"), "Weekly coverage of the lab servers");
    await user.click(ask);
    expect(await screen.findByText(/Lab servers is waiting on Approvals/)).toBeInTheDocument();
    const post = sent.find((r) => r.method === "POST" && r.path === "/api/v1/scans/scopes");
    expect(post?.body).toEqual({
      integration_id: "in-gb",
      name: "Lab servers",
      networks: ["10.20.1.0/24"],
      excluded: ["10.20.1.1/32"],
      days: 31,
      start_minute: 1320,
      end_minute: 300,
      timezone: "America/Chicago",
      cadence_days: 7,
      replaces_id: null,
      reason: "Weekly coverage of the lab servers",
    });
  });

  it("queues a scan of one host in a scope, for a Vulnerability Manager", async () => {
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("VULNERABILITY_MANAGER") },
      ...SHELL,
      "GET /api/v1/scans": [
        { status: 200, body: overview({ runs: [] }) },
        { status: 200, body: overview() },
      ],
      "POST /api/v1/scans/runs": { status: 201, body: run() },
    });
    const user = userEvent.setup();
    at("/scans");
    expect(await screen.findByText("10.20.1.0/24")).toBeInTheDocument();
    expect(screen.getByText(/22:00 to 05:00 \(overnight\)/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Retire" })).toBeNull(); // no scans:configure
    expect(screen.queryByRole("button", { name: "Propose a scope" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "Scan" }));
    await user.type(screen.getByLabelText("Only these (optional)"), "10.20.1.15/32");
    await user.click(screen.getByRole("button", { name: "Queue the scan" }));
    expect(await screen.findByText(/starts when the scope's hours open/)).toBeInTheDocument();
    const post = sent.find((r) => r.method === "POST" && r.path === "/api/v1/scans/runs");
    expect(post?.body).toEqual({ scope_id: "sc-1", targets: ["10.20.1.15/32"] });
  });

  it("stops a running scan and retires a scope at once", async () => {
    const running = run({ status: "RUNNING", progress: 40, started_at: "2026-12-18T11:01:00Z", detail: "Greenbone: Running" });
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("SECURITY_ENGINEER") },
      ...SHELL,
      "GET /api/v1/scans": { status: 200, body: overview({ runs: [running] }) },
      "GET /api/v1/integrations": { status: 200, body: { items: [greenbone] } },
      "POST /api/v1/scans/runs/run-1/cancel": { status: 200, body: { ...running, stop_requested: true, stopped_by: "erin@example.com" } },
      "POST /api/v1/scans/scopes/sc-1/retire": { status: 200, body: scope({ status: "RETIRED", retired_at: "2026-12-18T12:00:00Z", retired_by: "erin@example.com" }) },
    });
    const user = userEvent.setup();
    at("/scans");
    expect(await screen.findByText(/Running · 40%/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Stop" }));
    expect(await screen.findByText(/Stopping: the worker stops it in Greenbone/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Retire" }));
    await user.type(screen.getByLabelText("Why retire it"), "network is changing");
    await user.click(screen.getByRole("button", { name: "Retire now" }));
    expect(await screen.findByText(/Lab servers retired/)).toBeInTheDocument();
    expect(sent.find((r) => r.path === "/api/v1/scans/scopes/sc-1/retire")?.body).toEqual({ reason: "network is changing" });
  });

  it("offers no change to a scope while a scan in it is queued or running", async () => {
    fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("SECURITY_ENGINEER") },
      ...SHELL,
      "GET /api/v1/scans": { status: 200, body: overview({ scopes: [scope({ busy: true })] }) },
      "GET /api/v1/integrations": { status: 200, body: { items: [greenbone] } },
    });
    at("/scans");
    const change = await screen.findByRole("button", { name: "Propose a change" });
    expect(change).toBeDisabled();
    expect(change).toHaveAccessibleDescription(/queued or running: cancel it or let it finish/);
    expect(screen.getByRole("button", { name: "Retire" })).toBeEnabled();
  });

  it("says when a scope's Greenbone has no scan login, and how an owner sets one", async () => {
    fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("AUDITOR") },
      ...SHELL,
      "GET /api/v1/scans": { status: 200, body: overview({ scan_logins: { "in-gb": false } }) },
    });
    at("/scans");
    expect(await screen.findByText(/has no scan login yet/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Scan" })).toBeNull(); // read-only
  });

  it("shows the approver everything a scope would allow", async () => {
    fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("SECURITY_ENGINEER") },
      ...SHELL,
      "GET /api/v1/approvals": { status: 200, body: { items: [pending] } },
    });
    at("/approvals");
    expect(await screen.findByText("Lab servers on Greenbone lab")).toBeInTheDocument();
    const asked = screen.getByText("Networks").closest("dl") as HTMLElement;
    expect(within(asked).getByText(/10\.20\.1\.0\/24/)).toBeInTheDocument();
    expect(within(asked).getByText("10.20.1.1/32")).toBeInTheDocument();
    expect(within(asked).getByText(/256 addresses/)).toBeInTheDocument();
    expect(within(asked).getByText(/22:00 to 05:00 \(overnight\)/)).toBeInTheDocument();
    expect(within(asked).getByText("every 7 days")).toBeInTheDocument();
  });
});

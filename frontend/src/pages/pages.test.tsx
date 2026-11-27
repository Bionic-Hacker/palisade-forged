import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import { App } from "../app/App";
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
    },
  ],
};

describe("Integrations", () => {
  it("registers a live tool with a write-only credential", async () => {
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated("SECURITY_ENGINEER") },
      ...SHELL,
      "GET /api/v1/integrations": { status: 200, body: { items: [] } },
      "GET /api/v1/integrations/connectors": { status: 200, body: connectors },
      "POST /api/v1/integrations": { status: 201, body: {} },
    });
    const user = userEvent.setup();
    at("/integrations");
    expect(await screen.findByText(/No tools registered yet/)).toBeInTheDocument();
    await user.type(screen.getByLabelText("Name"), "Wazuh lab");
    await user.selectOptions(screen.getByLabelText("Mode"), "LIVE");
    await user.type(screen.getByLabelText("Server address"), "https://wazuh.lab");
    await user.type(screen.getByLabelText("Credential"), "s3cret");
    await user.click(screen.getByRole("button", { name: "Register integration" }));
    const created = sent.find((r) => r.method === "POST" && r.path === "/api/v1/integrations");
    expect(created?.body).toEqual({ connector: "wazuh", name: "Wazuh lab", mode: "LIVE", base_url: "https://wazuh.lab", credential: "s3cret" });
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

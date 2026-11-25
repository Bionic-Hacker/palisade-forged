import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { AppRoutes } from "../../app/App";
import { isIntegration, type Integration, type IntegrationDetail } from "../../lib/api/integrations";
import type { Role } from "../../lib/types";
import { authenticated, CAPS, jsonResponse, mockApi, profile } from "../../test/fixtures";
import { renderSettled } from "../../test/render";

function integration(overrides: Partial<Integration> = {}): Integration {
  return {
    key: "splunk",
    name: "Splunk",
    provider: "Splunk",
    category: "siem",
    auth_method: "HEC token",
    mode: "real",
    status: "not_configured",
    provenance: "LOCAL",
    real_provenance: "REAL_EXTERNAL",
    permissions_requested: ["search"],
    permissions_granted: [],
    prerequisites: [{ kind: "account", text: "A Splunk instance" }],
    settings_required: ["PALISADE_SPLUNK_URL", "PALISADE_SPLUNK_TOKEN"],
    data_sources: ["Search results"],
    actions: [],
    phase: 2,
    notes: "",
    detail: "Settings missing",
    last_tested_at: null,
    last_success_at: null,
    last_error: null,
    last_error_at: null,
    ...overrides,
  };
}

const SOPHOS = integration({
  key: "sophos_central",
  name: "Sophos Central",
  provider: "Sophos",
  category: "endpoint",
  mode: "simulated",
  status: "simulated",
  provenance: "SIMULATED",
  settings_required: [],
});

async function renderAs(role: Role, onTest = vi.fn()) {
  vi.spyOn(globalThis, "fetch").mockImplementation(
    mockApi({
      "POST /api/v1/auth/refresh": () => jsonResponse(authenticated(profile({ role, mfa_enabled: true }))),
      "/api/v1/health": () => jsonResponse({ status: "ok", version: "0.1.0" }),
      "/api/v1/platform/capabilities": () => jsonResponse({ items: CAPS }),
      "/api/v1/integrations": () => jsonResponse({ items: [integration(), SOPHOS] }),
      "POST /api/v1/integrations/splunk/test": () => {
        onTest();
        const tested: IntegrationDetail = {
          ...integration({ status: "error", last_tested_at: "2026-11-25T20:00:00Z", last_error: "Settings missing" }),
          recent_tests: [],
        };
        return jsonResponse(tested);
      },
    }),
  );
  await renderSettled(
    <MemoryRouter initialEntries={["/integrations"]}>
      <AppRoutes />
    </MemoryRouter>,
  );
  await screen.findByRole("heading", { name: "Splunk" });
}

describe("integrations page", () => {
  it("shows each integration's status, provenance and the setting names it needs, never values", async () => {
    await renderAs("ANALYST");
    const splunk = screen.getByRole("listitem", { name: "Splunk" });
    expect(within(splunk).getByText("Not configured")).toBeInTheDocument();
    expect(within(splunk).getByText("PALISADE_SPLUNK_TOKEN")).toBeInTheDocument();
    const sophos = screen.getByRole("listitem", { name: "Sophos Central" });
    expect(within(sophos).getAllByText("Simulated").length).toBeGreaterThan(0);
    expect(screen.queryByRole("button", { name: "Run connection test" })).not.toBeInTheDocument();
  });

  it("lets a security engineer run a connection test and shows the result", async () => {
    const onTest = vi.fn();
    await renderAs("SECURITY_ENGINEER", onTest);
    const splunk = screen.getByRole("listitem", { name: "Splunk" });
    await userEvent.click(within(splunk).getByRole("button", { name: "Run connection test" }));
    expect(onTest).toHaveBeenCalledOnce();
    expect(await within(splunk).findByText("Error")).toBeInTheDocument();
    expect(within(splunk).getByText(/Last error: Settings missing/)).toBeInTheDocument();
  });

  it("rejects a response with an unknown status", () => {
    expect(isIntegration(integration())).toBe(true);
    expect(isIntegration({ ...integration(), status: "connected-ish" })).toBe(false);
  });
});

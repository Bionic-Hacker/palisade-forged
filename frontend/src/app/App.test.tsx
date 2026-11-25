import { screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { authenticated, CAPS, jsonResponse, mockApi } from "../test/fixtures";
import { renderSettled } from "../test/render";
import { AppRoutes } from "./App";
import { MODULES, SECTIONS } from "./modules";

const SPEC_NAV = [
  "Executive Security Overview", "Security Operations Center", "Vulnerability Management",
  "Endpoint Security", "Cloud Security Engineering", "AI Application Security",
  "AI Agent & MCP Security", "Identity & Access Management", "Threat Modeling",
  "Security Automation", "DevSecOps & CI/CD", "Integrations", "Governance & Risk",
  "Reports & Engineering Evidence", "System Administration",
];

const LOCAL = { environment: "local", deployed: false, region: null };

async function renderAt(path: string, caps = CAPS, environment: object = LOCAL) {
  vi.spyOn(globalThis, "fetch").mockImplementation(
    mockApi({
      "POST /api/v1/auth/refresh": () => jsonResponse(authenticated()),
      "/api/v1/health": () => jsonResponse({ status: "ok", version: "0.1.0" }),
      "/api/v1/platform/capabilities": () => jsonResponse({ items: caps }),
      "/api/v1/platform/environment": () => jsonResponse(environment),
    }),
  );
  const view = await renderSettled(
    <MemoryRouter initialEntries={[path]}>
      <AppRoutes />
    </MemoryRouter>,
  );
  await screen.findByText(/API online/); // let async effects settle
  return view;
}

describe("navigation", () => {
  it("matches the spec's navigation order exactly", async () => {
    await renderAt("/");
    const nav = screen.getByRole("navigation", { name: "Primary" });
    expect(within(nav).getAllByRole("link").map((l) => l.textContent)).toEqual(SPEC_NAV);
    expect(SECTIONS.map((s) => s.label)).toEqual(SPEC_NAV);
  });

  it("places every module in exactly one section", () => {
    const placed = SECTIONS.flatMap((s) => s.pages);
    expect([...placed].sort()).toEqual(MODULES.map((m) => m.path).sort());
  });

  it("shows the section's pages as tabs", async () => {
    await renderAt("/threats");
    const tabs = screen.getByRole("navigation", { name: "Section" });
    expect(within(tabs).getAllByRole("link").map((l) => l.textContent)).toEqual([
      "Threats", "Incidents", "WAF", "Edge Security", "Certificates",
    ]);
  });

  it("states that no AWS resources are connected, when the API says it runs locally", async () => {
    await renderAt("/");
    expect(await screen.findByText(/No AWS resources are connected/)).toBeInTheDocument();
  });

  it("names the AWS environment when the API runs there", async () => {
    await renderAt("/", CAPS, { environment: "dev", deployed: true, region: "us-east-2" });
    expect(await screen.findByText("AWS dev environment")).toBeInTheDocument();
    expect(screen.getByText(/\(us-east-2\)\. Real AWS resources; data is synthetic\./)).toBeInTheDocument();
    expect(screen.queryByText(/No AWS resources are connected/)).not.toBeInTheDocument();
  });
});

describe("dashboard", () => {
  it("shows live API status and the capability register with provenance", async () => {
    await renderAt("/");
    expect(await screen.findByText(/API online/)).toBeInTheDocument();
    const table = await screen.findByRole("table");
    expect(within(table).getByText("Health endpoint")).toBeInTheDocument();
    expect(within(table).getByText("Simulated")).toBeInTheDocument();
    expect(within(table).getByText("Real AWS")).toBeInTheDocument();
  });

  it("shows every phase complete", async () => {
    await renderAt("/");
    expect(screen.getByText(/Phase 2, complete/)).toBeInTheDocument();
    expect(screen.getByText(/Phase 6, complete/)).toBeInTheDocument();
    expect(screen.getByText(/Phase 7, complete/)).toBeInTheDocument();
    expect(screen.getByText(/Phase 8, complete/)).toBeInTheDocument();
    expect(screen.getByText(/Phase 10, complete/)).toBeInTheDocument();
    expect(screen.getByText(/Phase 9, complete/)).toBeInTheDocument();
    expect(screen.getByText(/Phase 3, complete/)).toBeInTheDocument();
    expect(screen.getByText(/Phase 4, complete/)).toBeInTheDocument();
    expect(screen.getByText(/Phase 5, complete/)).toBeInTheDocument();
    expect(screen.getByText(/Phase 11, complete/)).toBeInTheDocument();
    expect(screen.getByText(/Phase 12, complete/)).toBeInTheDocument();
    expect(screen.queryByText(/, next/)).not.toBeInTheDocument();
  });
});

describe("module pages once built", () => {
  it("say where a built module's data lives instead of promising it", async () => {
    const built = ["aws.edge", "aws.network", "platform.security_headers", "platform.client_ip"].map((key) => ({
      key,
      name: key,
      area: "Edge",
      provenance: key.startsWith("aws.") ? "REAL_AWS" : "LOCAL",
      status: "implemented",
      phase: 5,
      note: "Built.",
    })) as unknown as typeof CAPS;
    await renderAt("/edge", built);
    expect(await screen.findByText(/runs in AWS only during a deploy window/)).toBeInTheDocument();
    expect(screen.queryByText(/shows no data until then/)).not.toBeInTheDocument();
  });
});

describe("module pages", () => {
  it("show only the module's own capabilities and no fabricated data", async () => {
    // A module whose capabilities are not all built says so; WAF, Threats and the rest have pages.
    const edge = {
      key: "aws.edge",
      name: "CloudFront edge",
      area: "Edge",
      provenance: "REAL_AWS",
      status: "planned",
      phase: 5,
      note: "Terraform.",
    } as const;
    await renderAt("/edge", [...CAPS, edge]);
    expect(screen.getByRole("heading", { level: 1, name: "Edge Security" })).toBeInTheDocument();
    const table = await screen.findByRole("table");
    expect(within(table).getByText("CloudFront edge")).toBeInTheDocument();
    expect(within(table).getByText("Real AWS")).toBeInTheDocument();
    expect(within(table).queryByText("Health endpoint")).not.toBeInTheDocument();
    expect(within(table).queryByText("AWS WAF on CloudFront")).not.toBeInTheDocument();
    expect(screen.getByText(/shows no data until then/)).toBeInTheDocument();
  });

  it("renders an actionable error when the API is down", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(
      mockApi({
        "POST /api/v1/auth/refresh": () => jsonResponse(authenticated()),
        "/api/v1/health": () => {
          throw new TypeError("Failed to fetch");
        },
        "/api/v1/platform/capabilities": () => {
          throw new TypeError("Failed to fetch");
        },
      }),
    );
    await renderSettled(
      <MemoryRouter initialEntries={["/apis"]}>
        <AppRoutes />
      </MemoryRouter>,
    );
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("The API could not be reached");
    expect(alert).toHaveTextContent("make dev");
  });

  it("handles unknown routes", async () => {
    await renderAt("/does-not-exist");
    expect(screen.getByRole("heading", { name: "Page not found" })).toBeInTheDocument();
  });
});

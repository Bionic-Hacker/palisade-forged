import { render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { App } from "./App";

function mockApi(responses: Record<string, { status: number; body?: unknown }>) {
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    const answer = responses[url] ?? { status: 404 };
    return new Response(JSON.stringify(answer.body ?? {}), { status: answer.status });
  });
}

describe("App", () => {
  it("shows both checks healthy when the API and database answer", async () => {
    mockApi({
      "/api/v1/health": { status: 200, body: { status: "ok", version: "0.1.0" } },
      "/api/v1/ready": { status: 200, body: { status: "ready" } },
    });
    render(<App />);
    const checks = screen.getByRole("region", { name: "Service checks" });
    expect(await within(checks).findByText("API version 0.1.0")).toBeInTheDocument();
    expect(await within(checks).findByText("Database reachable as the application role")).toBeInTheDocument();
    expect(within(checks).getAllByText("Healthy")).toHaveLength(2);
  });

  it("reports the database as unavailable when readiness fails", async () => {
    mockApi({
      "/api/v1/health": { status: 200, body: { status: "ok", version: "0.1.0" } },
      "/api/v1/ready": { status: 503 },
    });
    render(<App />);
    expect(await screen.findByText("Unavailable")).toBeInTheDocument();
    expect(screen.getByText("/api/v1/ready answered 503")).toBeInTheDocument();
  });

  it("only calls same-origin API paths", async () => {
    mockApi({});
    render(<App />);
    await screen.findAllByText("Unavailable");
    const calls = vi.mocked(fetch).mock.calls.map(([input]) => String(input));
    expect(calls.every((url) => url.startsWith("/api/"))).toBe(true);
  });
});

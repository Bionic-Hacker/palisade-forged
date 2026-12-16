import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import { App } from "../app/App";
import { TEST_NOW } from "../test/clock";
import { authenticated, fakeApi, SHELL } from "../test/fakeApi";
import { periodFor } from "./Report";

function at(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );
}

const outcomes = (o: Record<string, unknown> = {}) => ({
  due: 10,
  met: 8,
  missed: 2,
  excepted: 0,
  pending: 3,
  on_time_rate: 0.8,
  ...o,
});

const report = (over: Record<string, unknown> = {}) => ({
  period_from: "2026-12-01",
  period_to: "2026-12-02",
  generated_at: "2026-12-01T12:00:00Z",
  outcomes: outcomes(),
  by_tier: [],
  opened: 7,
  remediated: 5,
  backlog: {
    open: 9,
    overdue: 2,
    excepted: 1,
    overdue_in_kev: 1,
    by_tier: { "3d_triage": 1, "14d": 6, "60d": 2 },
  },
  exceptions: { granted: 1, ended: 0, revoked: 0, in_force_now: 1 },
  weeks: [
    { starts: "2026-11-17", opened: 2, remediated: 1 },
    { starts: "2026-11-24", opened: 4, remediated: 3 },
    { starts: "2026-12-01", opened: 1, remediated: 1 },
  ],
  hosts: [
    { host: "web01.corp.example", open: 5, overdue: 1, in_kev: 1 },
    { host: "db01.corp.example", open: 3, overdue: 0, in_kev: 0 },
  ],
  basis: "LIVE and IMPORTED findings only.",
  ...over,
});

const OPEN = {
  critical: 2,
  high: 3,
  medium: 4,
  low: 1,
  unscored: 0,
  opened_last_7_days: 3,
  overdue: 2,
  due_within_7_days: 1,
  forensic_triage: 1,
  in_kev: 1,
  excepted: 1,
};
const ASSET_COUNTS = {
  total: 6,
  active: 4,
  disconnected: 1,
  never_connected: 1,
  other: 0,
  removed: 0,
};

function routes(reportPath: string) {
  return {
    "GET /api/v1/vulnerabilities?limit=1": {
      status: 200,
      body: { items: [], total: 0, open: OPEN },
    },
    "GET /api/v1/assets?limit=1": {
      status: 200,
      body: { items: [], total: 0, counts: ASSET_COUNTS },
    },
    "GET /api/v1/detections?limit=1": {
      status: 200,
      body: {
        items: [],
        total: 0,
        last_24_hours: { critical: 1, high: 2, medium: 0, low: 5 },
      },
    },
    [`GET ${reportPath}`]: { status: 200, body: report() },
    "GET /api/v1/health": {
      status: 200,
      body: { status: "ok", version: "0.1.0" },
    },
    "GET /api/v1/ready": { status: 200, body: { status: "ready" } },
  };
}

describe("Command Overview dashboard", () => {
  const [from, to] = periodFor("this-month", TEST_NOW);
  const thisMonth = `/api/v1/reports/vulnerabilities?from=${from}&to=${to}`;

  it("shows the figures and charts from live data, each in words as well as shapes", async () => {
    fakeApi({
      "POST /api/v1/auth/refresh": {
        status: 200,
        body: authenticated("SECURITY_ENGINEER"),
      },
      ...SHELL,
      ...routes(thisMonth),
    });
    at("/");
    const glance = await screen.findByLabelText("At a glance");
    expect(within(glance).getByText("10")).toBeInTheDocument(); // open: 2 + 3 + 4 + 1
    expect(within(glance).getByText("4 / 6")).toBeInTheDocument();
    expect(within(glance).getByText("80%")).toBeInTheDocument();

    expect(
      await screen.findByRole("img", {
        name: "Deadlines met on time: 80%, target 90%",
      }),
    ).toBeInTheDocument();
    expect(
      screen.getByText("8 met · 2 missed · 0 accepted"),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("img", {
        name: "Open findings by severity: Critical 2, High 3, Medium 4, Low 1",
      }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("img", {
        name: "Hosts by agent status: Active 4, Disconnected 1, Never connected 1",
      }),
    ).toBeInTheDocument();

    const trend = screen.getByRole("table", {
      name: "Findings opened and fixed, week by week",
    });
    expect(within(trend).getAllByRole("row")).toHaveLength(4);

    const backlog = screen.getByRole("list", {
      name: "Open findings by deadline",
    });
    expect(within(backlog).getByText("14 days")).toBeInTheDocument();
    expect(within(backlog).getByText("6")).toBeInTheDocument();

    const hosts = screen.getByRole("list", {
      name: "Hosts with the most open findings",
    });
    expect(within(hosts).getByText("web01.corp.example")).toBeInTheDocument();
    expect(
      within(hosts).getByText("1 overdue, 1 in CISA KEV"),
    ).toBeInTheDocument();

    const alerts = screen.getByRole("list", {
      name: "Alerts in the last 24 hours by severity",
    });
    expect(within(alerts).getByText("5")).toBeInTheDocument();
  });

  it("switches the trend between lines and bars, and the period for the report charts", async () => {
    const [lastFrom, lastTo] = periodFor("last-month", TEST_NOW);
    const lastMonth = `/api/v1/reports/vulnerabilities?from=${lastFrom}&to=${lastTo}`;
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": {
        status: 200,
        body: authenticated("SECURITY_ENGINEER"),
      },
      ...SHELL,
      ...routes(thisMonth),
      [`GET ${lastMonth}`]: {
        status: 200,
        body: report({ outcomes: outcomes({ on_time_rate: 1 }) }),
      },
    });
    const user = userEvent.setup();
    at("/");
    const line = await screen.findByRole("button", { name: "Line" });
    const bars = screen.getByRole("button", { name: "Bars" });
    expect(line).toHaveAttribute("aria-pressed", "true");
    await user.click(bars);
    expect(bars).toHaveAttribute("aria-pressed", "true");
    expect(line).toHaveAttribute("aria-pressed", "false");

    await user.selectOptions(screen.getByLabelText("Period"), "last-month");
    expect(
      await screen.findByRole("img", {
        name: "Deadlines met on time: 100%, target 90%",
      }),
    ).toBeInTheDocument();
    expect(sent.map((r) => r.path)).toContain(lastMonth);
  });

  it("asks only for what the role may read: an executive gets the report charts and nothing else", async () => {
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": {
        status: 200,
        body: authenticated("EXECUTIVE"),
      },
      ...SHELL,
      ...routes(thisMonth),
    });
    at("/");
    expect(
      await screen.findByRole("img", { name: /Deadlines met on time/ }),
    ).toBeInTheDocument();
    const paths = sent.map((r) => r.path);
    expect(paths).toContain(thisMonth);
    expect(paths).not.toContain("/api/v1/vulnerabilities?limit=1");
    expect(paths).not.toContain("/api/v1/assets?limit=1");
    expect(paths).not.toContain("/api/v1/detections?limit=1");
    expect(
      screen.queryByRole("img", { name: /Open findings by severity/ }),
    ).toBeNull();
    expect(
      screen.queryByRole("list", { name: /Alerts in the last 24 hours/ }),
    ).toBeNull();
  });

  it("says plainly when no deadline fell due, rather than drawing an empty gauge as 0%", async () => {
    fakeApi({
      "POST /api/v1/auth/refresh": {
        status: 200,
        body: authenticated("EXECUTIVE"),
      },
      ...SHELL,
      [`GET ${thisMonth}`]: {
        status: 200,
        body: report({
          outcomes: outcomes({ due: 0, met: 0, missed: 0, on_time_rate: null }),
        }),
      },
    });
    at("/");
    expect(
      await screen.findByRole("img", {
        name: "Deadlines met on time: no deadlines fell due in this period",
      }),
    ).toBeInTheDocument();
  });
});

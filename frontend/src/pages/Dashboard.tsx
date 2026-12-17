// The Command Overview dashboard: the headline figures and charts, each drawn only for a role
// that may read its data (the server refuses the rest anyway). Everything comes from endpoints
// the other pages already use; nothing here is sample data.

import { useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { useSession } from "../auth/session";
import {
  isAssetPage,
  isDetectionPage,
  isVulnerabilityPage,
  isVulnerabilityReport,
  type Tier,
} from "../lib/api/schemas";
import { Bars, Donut, Gauge, Trend, type Bar, type Slice } from "../ui/charts";
import { TIER_LABELS } from "../ui/deadline";
import {
  Button,
  ButtonRow,
  Figures,
  Loading,
  Notice,
  Section,
  type Figure,
  type FigureTone,
} from "../ui/primitives";
import { periodFor } from "./Report";
import { useResource, type Resource } from "./useResource";

const PERIODS: [string, string][] = [
  ["this-month", "This month so far"],
  ["last-month", "Last month"],
  ["90-days", "Last 90 days"],
];

const TIER_ORDER: Tier[] = [
  "3d_triage",
  "3d",
  "14d",
  "30d",
  "60d",
  "90d",
  "upgrade",
];
/** Only results without a CVE get these (ADR-0020): shown when something is in them. */
const NON_CVE_ONLY: Tier[] = ["30d", "90d"];
const TIER_TONE: Record<Tier, string> = {
  "3d_triage": "sev-critical",
  "3d": "sev-critical",
  "14d": "sev-medium",
  "30d": "sev-medium",
  "60d": "bronze",
  "90d": "nickel",
  upgrade: "sev-low",
};

/** A chart's card body while its data loads or if it fails. */
function Waiting<T>({
  r,
  what,
  children,
}: {
  r: Resource<T>;
  what: string;
  children: (data: T) => ReactNode;
}) {
  if (r.state === "loading") return <Loading what={what} />;
  if (r.state === "error") return <Notice tone="error">{r.message}</Notice>;
  return <>{children(r.data)}</>;
}

export function Dashboard() {
  const session = useSession();
  const [period, setPeriod] = useState("this-month");
  const [mode, setMode] = useState<"line" | "bars">("line");
  const [from, to] = periodFor(period);

  const canVulns = session.can("vulnerabilities:read");
  const canReport = session.can("reports:read");
  const canAssets = session.can("assets:read");
  const canAlerts = session.can("alerts:read");
  if (!canVulns && !canReport && !canAssets && !canAlerts) return null;

  return (
    <Panels
      {...{
        canVulns,
        canReport,
        canAssets,
        canAlerts,
        period,
        setPeriod,
        mode,
        setMode,
        from,
        to,
      }}
    />
  );
}

function Panels({
  canVulns,
  canReport,
  canAssets,
  canAlerts,
  period,
  setPeriod,
  mode,
  setMode,
  from,
  to,
}: {
  canVulns: boolean;
  canReport: boolean;
  canAssets: boolean;
  canAlerts: boolean;
  period: string;
  setPeriod: (p: string) => void;
  mode: "line" | "bars";
  setMode: (m: "line" | "bars") => void;
  from: string;
  to: string;
}) {
  // limit=1: these calls are for their counts, which cover every open finding, host or alert.
  const [vulns] = useResource(
    canVulns ? "/api/v1/vulnerabilities?limit=1" : null,
    isVulnerabilityPage,
  );
  const [assets] = useResource(
    canAssets ? "/api/v1/assets?limit=1" : null,
    isAssetPage,
  );
  const [alerts] = useResource(
    canAlerts ? "/api/v1/detections?limit=1" : null,
    isDetectionPage,
  );
  const [report] = useResource(
    canReport ? `/api/v1/reports/vulnerabilities?from=${from}&to=${to}` : null,
    isVulnerabilityReport,
  );

  const risk = (n: number): FigureTone => (n > 0 ? "bad" : "good");
  const figures: Figure[] = [];
  if (vulns.state === "ready") {
    const o = vulns.data.open;
    const open = o.critical + o.high + o.medium + o.low + o.unscored;
    figures.push(
      { label: "open findings", value: open },
      { label: "overdue", value: o.overdue, tone: risk(o.overdue) },
      { label: "in CISA KEV", value: o.in_kev, tone: risk(o.in_kev) },
      {
        label: "due · 7 days",
        value: o.due_within_7_days,
        tone: o.due_within_7_days > 0 ? "warn" : "good",
      },
    );
  }
  if (assets.state === "ready")
    figures.push({
      label: "hosts active",
      value: `${assets.data.counts.active} / ${assets.data.counts.total}`,
      tone: assets.data.counts.total > 0 ? "good" : "neutral",
    });
  if (report.state === "ready" && report.data.outcomes.on_time_rate !== null) {
    const rate = report.data.outcomes.on_time_rate;
    figures.push({
      label: "on time",
      value: `${Math.round(rate * 100)}%`,
      tone: rate >= 0.9 ? "good" : "bad",
    });
  }

  return (
    <>
      {figures.length > 0 && (
        <Figures label="At a glance" items={figures} columns="lg:grid-cols-6" />
      )}

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        {canReport && (
          <Section
            title="Deadlines met on time"
            aside={
              <label className="flex items-center gap-2">
                <span className="sr-only">Period</span>
                <select
                  value={period}
                  onChange={(e) => setPeriod(e.target.value)}
                  className="rounded-flat border border-rule-strong bg-canvas px-2 py-1 text-xs text-ink"
                >
                  {PERIODS.map(([value, name]) => (
                    <option key={value} value={value}>
                      {name}
                    </option>
                  ))}
                </select>
              </label>
            }
          >
            <Waiting r={report} what="the report">
              {(r) => (
                <div className="flex flex-col gap-2">
                  <Gauge
                    label="Deadlines met on time"
                    rate={r.outcomes.on_time_rate}
                  />
                  <p className="m-0 text-center text-xs text-ink-muted">
                    {r.outcomes.met} met · {r.outcomes.missed} missed ·{" "}
                    {r.outcomes.excepted} accepted
                  </p>
                </div>
              )}
            </Waiting>
          </Section>
        )}
        {canVulns && (
          <Section
            title="Open by severity"
            aside={<Link to="/vulnerabilities">All findings</Link>}
          >
            <Waiting r={vulns} what="findings">
              {(v) => {
                const o = v.open;
                const slices: Slice[] = [
                  {
                    label: "Critical",
                    value: o.critical,
                    tone: "sev-critical",
                  },
                  {
                    label: "High",
                    value: o.high,
                    tone: "sev-high",
                    light: true,
                  },
                  {
                    label: "Medium",
                    value: o.medium,
                    tone: "sev-medium",
                  },
                  {
                    label: "Low",
                    value: o.low,
                    tone: "sev-low",
                  },
                ];
                if (o.unscored > 0)
                  slices.push({
                    label: "Unscored",
                    value: o.unscored,
                    tone: "rule-strong",
                  });
                return (
                  <Donut
                    label="Open findings by severity"
                    slices={slices}
                    centre="open"
                  />
                );
              }}
            </Waiting>
          </Section>
        )}
        {canAssets && (
          <Section title="Hosts" aside={<Link to="/assets">All hosts</Link>}>
            <Waiting r={assets} what="hosts">
              {(a) => {
                const c = a.counts;
                const slices: Slice[] = [
                  {
                    label: "Active",
                    value: c.active,
                    tone: "ok",
                  },
                  {
                    label: "Disconnected",
                    value: c.disconnected,
                    tone: "sev-medium",
                  },
                  {
                    label: "Never connected",
                    value: c.never_connected,
                    tone: "sev-low",
                  },
                ];
                if (c.other > 0)
                  slices.push({
                    label: "Other",
                    value: c.other,
                    tone: "nickel",
                  });
                return (
                  <Donut
                    label="Hosts by agent status"
                    slices={slices}
                    centre="hosts"
                  />
                );
              }}
            </Waiting>
          </Section>
        )}
      </div>

      {canReport && (
        <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
          <Section
            title="Opened and fixed"
            className="xl:col-span-2"
            aside={
              <ButtonRow>
                {(["line", "bars"] as const).map((m) => (
                  <Button
                    key={m}
                    size="sm"
                    variant={mode === m ? "primary" : "default"}
                    aria-pressed={mode === m}
                    onClick={() => setMode(m)}
                  >
                    {m === "line" ? "Line" : "Bars"}
                  </Button>
                ))}
              </ButtonRow>
            }
          >
            <Waiting r={report} what="the trend">
              {(r) => <Trend weeks={r.weeks} mode={mode} />}
            </Waiting>
          </Section>
          <Section title="Open by deadline">
            <Waiting r={report} what="the backlog">
              {(r) => {
                const bars: Bar[] = TIER_ORDER.filter(
                  (t) =>
                    !NON_CVE_ONLY.includes(t) ||
                    (r.backlog.by_tier[t] ?? 0) > 0,
                ).map((t) => ({
                  label: TIER_LABELS[t],
                  value: r.backlog.by_tier[t] ?? 0,
                  tone: TIER_TONE[t],
                }));
                return (
                  <Bars
                    label="Open findings by deadline"
                    bars={bars}
                    empty="Nothing open."
                  />
                );
              }}
            </Waiting>
          </Section>
        </div>
      )}

      {(canReport || canAlerts) && (
        <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
          {canReport && (
            <Section title="Hosts with the most open findings">
              <Waiting r={report} what="hosts">
                {(r) =>
                  r.hosts === null ? (
                    <p className="m-0 py-6 text-[15px] text-ink-muted">
                      Your role does not include hosts.
                    </p>
                  ) : (
                    <Bars
                      label="Hosts with the most open findings"
                      empty="No host has an open finding."
                      bars={r.hosts.slice(0, 6).map((h) => ({
                        label: h.host,
                        value: h.open,
                        tone:
                          h.overdue > 0 || h.in_kev > 0
                            ? "sev-critical"
                            : "bronze",
                        note: `${h.overdue} overdue, ${h.in_kev} in CISA KEV`,
                      }))}
                    />
                  )
                }
              </Waiting>
            </Section>
          )}
          {canAlerts && (
            <Section
              title="Alerts in the last 24 hours"
              aside={<Link to="/detections">All alerts</Link>}
            >
              <Waiting r={alerts} what="alerts">
                {(d) => (
                  <Bars
                    label="Alerts in the last 24 hours by severity"
                    empty="No alerts in the last 24 hours."
                    bars={[
                      {
                        label: "Critical",
                        value: d.last_24_hours.critical,
                        tone: "sev-critical",
                      },
                      {
                        label: "High",
                        value: d.last_24_hours.high,
                        tone: "sev-high",
                        light: true,
                      },
                      {
                        label: "Medium",
                        value: d.last_24_hours.medium,
                        tone: "sev-medium",
                      },
                      {
                        label: "Low",
                        value: d.last_24_hours.low,
                        tone: "sev-low",
                      },
                    ]}
                  />
                )}
              </Waiting>
            </Section>
          )}
        </div>
      )}
    </>
  );
}

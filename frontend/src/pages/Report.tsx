import { useState } from "react";
import { useSession } from "../auth/session";
import {
  isVulnerabilityReport,
  type DeadlineOutcomes,
  type VulnerabilityReport,
} from "../lib/api/schemas";
import {
  Button,
  Empty,
  Label,
  Loading,
  Notice,
  PageHeader,
  Section,
  SelectField,
  When,
} from "../ui/primitives";
import { TIER_LABELS } from "../ui/deadline";
import { errorText, useResource } from "./useResource";

const DAY = 86_400_000;
const iso = (d: Date) => d.toISOString().slice(0, 10);

/** [from, to) in UTC days for each choice. */
export function periodFor(
  choice: string,
  now: Date = new Date(),
): [string, string] {
  const today = new Date(
    Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()),
  );
  const tomorrow = new Date(today.getTime() + DAY);
  if (choice === "last-month") {
    const start = new Date(
      Date.UTC(today.getUTCFullYear(), today.getUTCMonth() - 1, 1),
    );
    const end = new Date(
      Date.UTC(today.getUTCFullYear(), today.getUTCMonth(), 1),
    );
    return [iso(start), iso(end)];
  }
  if (choice === "90-days")
    return [iso(new Date(tomorrow.getTime() - 90 * DAY)), iso(tomorrow)];
  // this month so far
  return [
    iso(new Date(Date.UTC(today.getUTCFullYear(), today.getUTCMonth(), 1))),
    iso(tomorrow),
  ];
}

const pct = (rate: number | null) =>
  rate === null ? "—" : `${Math.round(rate * 100)}%`;
const days = (n: number | null) => (n === null ? "—" : `${n.toFixed(1)} d`);

function Headline({ o }: { o: DeadlineOutcomes }) {
  const tiles: [string, string, boolean][] = [
    [
      "on time",
      pct(o.on_time_rate),
      o.on_time_rate !== null && o.on_time_rate < 0.9,
    ],
    ["deadlines met", String(o.met), false],
    ["missed", String(o.missed), o.missed > 0],
    ["risk accepted", String(o.excepted), false],
    ["still ahead", String(o.pending), false],
  ];
  return (
    <dl
      className="grid grid-cols-2 gap-px border border-rule bg-rule sm:grid-cols-5"
      aria-label="Deadlines in this period"
    >
      {tiles.map(([label, value, alarm]) => (
        <div key={label} className="bg-panel px-4 py-3">
          <dt className="font-mono text-[10px] tracking-[0.08em] text-ink-faint uppercase">
            {label}
          </dt>
          <dd
            className={`mt-1 font-mono text-2xl ${alarm ? "text-sev-critical" : "text-ink"}`}
          >
            {value}
          </dd>
        </div>
      ))}
    </dl>
  );
}

function ByTier({ report }: { report: VulnerabilityReport }) {
  const rows = report.by_tier.filter(
    (t) =>
      t.outcomes.due > 0 ||
      t.remediated > 0 ||
      (report.backlog.by_tier[t.tier] ?? 0) > 0,
  );
  if (rows.length === 0)
    return <Empty>No deadlines, fixes or open findings in this period.</Empty>;
  return (
    <div className="overflow-x-auto">
      <table>
        <thead>
          <tr>
            <th scope="col">Deadline</th>
            <th scope="col">Due</th>
            <th scope="col">Met</th>
            <th scope="col">Missed</th>
            <th scope="col">Accepted</th>
            <th scope="col">On time</th>
            <th scope="col">Fixed</th>
            <th scope="col">Mean to fix</th>
            <th scope="col">Median to fix</th>
            <th scope="col">Open now</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((t) => (
            <tr key={t.tier}>
              <td>{TIER_LABELS[t.tier]}</td>
              <td className="font-mono">{t.outcomes.due}</td>
              <td className="font-mono">{t.outcomes.met}</td>
              <td
                className={`font-mono ${t.outcomes.missed ? "text-sev-critical" : ""}`}
              >
                {t.outcomes.missed}
              </td>
              <td className="font-mono">{t.outcomes.excepted}</td>
              <td className="font-mono">{pct(t.outcomes.on_time_rate)}</td>
              <td className="font-mono">{t.remediated}</td>
              <td className="font-mono">{days(t.mean_days_to_remediate)}</td>
              <td className="font-mono">{days(t.median_days_to_remediate)}</td>
              <td className="font-mono">
                {report.backlog.by_tier[t.tier] ?? 0}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Weeks({ report }: { report: VulnerabilityReport }) {
  const peak = Math.max(
    1,
    ...report.weeks.flatMap((w) => [w.opened, w.remediated]),
  );
  const bar = (n: number, cls: string) => (
    <span className="flex items-center gap-2">
      {/* SVG geometry, not an inline style: the CSP drops style attributes. */}
      <svg width="120" height="8" aria-hidden="true">
        <rect
          className={cls}
          width={Math.round((n / peak) * 120)}
          height="8"
        />
      </svg>
      <span className="font-mono text-xs">{n}</span>
    </span>
  );
  return (
    <div className="overflow-x-auto">
      <table>
        <thead>
          <tr>
            <th scope="col">Week of</th>
            <th scope="col">Opened</th>
            <th scope="col">Fixed</th>
          </tr>
        </thead>
        <tbody>
          {report.weeks.map((w) => (
            <tr key={w.starts}>
              <td className="font-mono text-xs">{w.starts}</td>
              <td>{bar(w.opened, "fill-sev-medium")}</td>
              <td>{bar(w.remediated, "fill-ok")}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function Report() {
  const session = useSession();
  const [choice, setChoice] = useState("this-month");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [from, to] = periodFor(choice);
  const query = `from=${from}&to=${to}`;
  const [report] = useResource(
    `/api/v1/reports/vulnerabilities?${query}`,
    isVulnerabilityReport,
  );

  const exportCsv = async () => {
    setBusy(true);
    setError(null);
    try {
      const blob = await session.download(
        `/api/v1/reports/vulnerabilities/export?${query}`,
      );
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `vulnerability-report-${from}-to-${to}.csv`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <PageHeader
        crumb="01 OVERVIEW / MANAGER REPORT"
        title="Manager Report"
        description="Remediation deadlines met, missed and accepted, how long fixes take, and what is open now. Built from live and imported findings only: never simulated or demonstration data."
        actions={
          <div className="flex items-end gap-3">
            <SelectField
              label="Period"
              value={choice}
              onChange={(e) => setChoice(e.target.value)}
            >
              <option value="this-month">This month so far</option>
              <option value="last-month">Last month</option>
              <option value="90-days">Last 90 days</option>
            </SelectField>
            {session.can("reports:export") && (
              <Button
                size="sm"
                disabled={busy}
                onClick={() => void exportCsv()}
              >
                Export the evidence (CSV)
              </Button>
            )}
          </div>
        }
      />
      {error && (
        <Notice tone="error" role="alert">
          {error}
        </Notice>
      )}
      {report.state === "loading" && <Loading what="the report" />}
      {report.state === "error" && (
        <Notice tone="error">{report.message}</Notice>
      )}
      {report.state === "ready" && (
        <>
          <Headline o={report.data.outcomes} />
          <Section
            title="By deadline"
            aside={
              <>
                {report.data.period_from} to {report.data.period_to} (exclusive)
                · generated <When iso={report.data.generated_at} />
              </>
            }
          >
            <ByTier report={report.data} />
          </Section>
          <Section title="Now">
            <dl className="grid grid-cols-2 gap-x-6 gap-y-1 text-[13px] sm:grid-cols-4">
              <dt className="text-ink-faint">Open</dt>
              <dd className="font-mono">{report.data.backlog.open}</dd>
              <dt className="text-ink-faint">Overdue</dt>
              <dd
                className={`font-mono ${report.data.backlog.overdue ? "text-sev-critical" : ""}`}
              >
                {report.data.backlog.overdue}
              </dd>
              <dt className="text-ink-faint">Overdue and in CISA KEV</dt>
              <dd
                className={`font-mono ${report.data.backlog.overdue_in_kev ? "text-sev-critical" : ""}`}
              >
                {report.data.backlog.overdue_in_kev}
              </dd>
              <dt className="text-ink-faint">Risk accepted</dt>
              <dd className="font-mono">{report.data.backlog.excepted}</dd>
              <dt className="text-ink-faint">Opened this period</dt>
              <dd className="font-mono">{report.data.opened}</dd>
              <dt className="text-ink-faint">Fixed this period</dt>
              <dd className="font-mono">{report.data.remediated}</dd>
              <dt className="text-ink-faint">Exceptions granted · revoked</dt>
              <dd className="font-mono">
                {report.data.exceptions.granted} ·{" "}
                {report.data.exceptions.revoked}
              </dd>
              <dt className="text-ink-faint">Exceptions in force</dt>
              <dd className="font-mono">
                {report.data.exceptions.in_force_now}
              </dd>
            </dl>
          </Section>
          <Section title="Week by week">
            <Weeks report={report.data} />
          </Section>
          {report.data.hosts && (
            <Section title="Hosts" aside="the most overdue first">
              {report.data.hosts.length === 0 ? (
                <Empty>Nothing open.</Empty>
              ) : (
                <div className="overflow-x-auto">
                  <table>
                    <thead>
                      <tr>
                        <th scope="col">Host</th>
                        <th scope="col">Open</th>
                        <th scope="col">Overdue</th>
                        <th scope="col">In CISA KEV</th>
                      </tr>
                    </thead>
                    <tbody>
                      {report.data.hosts.map((h) => (
                        <tr key={h.host}>
                          <td>{h.host}</td>
                          <td className="font-mono">{h.open}</td>
                          <td
                            className={`font-mono ${h.overdue ? "text-sev-critical" : ""}`}
                          >
                            {h.overdue}
                          </td>
                          <td className="font-mono">{h.in_kev}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Section>
          )}
          <p className="text-xs text-ink-faint">
            <Label tone="muted">HOW IT IS COUNTED</Label> {report.data.basis} On
            time is met ÷ (met + missed); accepted risk is shown but not counted
            either way.
          </p>
        </>
      )}
    </>
  );
}

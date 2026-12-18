import type { ExceptionSummary, Tier } from "../lib/api/schemas";

/** Every deadline tier, most urgent first: BOD 26-04's five (ADR-0013), plus the 30 and 90 days
 * that only results without a CVE get (ADR-0020). */
export const TIER_LABELS: Record<Tier, string> = {
  "3d_triage": "3 days + forensic triage",
  "3d": "3 days",
  "14d": "14 days",
  "30d": "30 days",
  "60d": "60 days",
  "90d": "90 days",
  upgrade: "Next system upgrade",
};

const DAY = 24 * 60 * 60 * 1000;

/** Whole days until `iso` (negative once past), measured from `now`. */
export function daysUntil(iso: string, now: number = Date.now()): number {
  const ms = new Date(iso).getTime() - now;
  return ms >= 0 ? Math.ceil(ms / DAY) : -Math.ceil(-ms / DAY);
}

export function dueText(iso: string | null, now: number = Date.now()): string {
  if (!iso) return "no deadline";
  const days = daysUntil(iso, now);
  if (days < 0) return `overdue by ${-days} ${-days === 1 ? "day" : "days"}`;
  if (days === 0) return "due today";
  return `due in ${days} ${days === 1 ? "day" : "days"}`;
}

/** A finding's deadline: its tier and how long is left. Red once overdue or with triage. With a
 * risk exception in force (ADR-0014), the deadline still shows, with when the exception ends. */
export function Deadline({
  tier,
  due,
  triage,
  resolved = false,
  exception = null,
}: {
  tier: Tier | null;
  due: string | null;
  triage: boolean;
  resolved?: boolean;
  exception?: ExceptionSummary | null;
}) {
  if (!tier)
    return <span className="text-xs text-ink-faint">Not worked out yet</span>;
  if (exception && !resolved)
    return (
      <span className="flex flex-col gap-0.5">
        <span className="inline-flex self-start rounded-[4px] border border-rule-strong px-1.5 py-0.5 font-mono text-[12px] tracking-[0.08em] whitespace-nowrap text-ink-muted uppercase">
          Risk accepted
        </span>
        <span className="text-xs whitespace-nowrap text-ink-faint">
          until {new Date(exception.expires_at).toLocaleDateString()} ·{" "}
          {TIER_LABELS[tier].toLowerCase()} deadline
        </span>
      </span>
    );
  const left = due === null ? null : daysUntil(due);
  const overdue = !resolved && left !== null && left < 0;
  // Red once overdue, yellow in its last three days, green while on track.
  const soon = !resolved && !overdue && left !== null && left <= 3;
  const urgent = overdue || triage || tier === "3d";
  return (
    <span className="flex flex-col gap-0.5">
      <span
        className={`inline-flex self-start rounded-[4px] border px-1.5 py-0.5 font-mono text-[12px] tracking-[0.08em] whitespace-nowrap uppercase ${
          urgent
            ? "border-sev-critical text-sev-critical"
            : "border-rule-strong text-ink-muted"
        }`}
      >
        {TIER_LABELS[tier]}
      </span>
      {!resolved && (
        <span
          className={`text-xs whitespace-nowrap ${
            overdue
              ? "font-medium text-sev-critical"
              : soon
                ? "font-medium text-sev-medium"
                : due === null
                  ? "text-ink-faint"
                  : "text-ok"
          }`}
        >
          {dueText(due)}
        </span>
      )}
    </span>
  );
}

/** "KEV" when CISA lists the CVE as exploited in the wild; EPSS as a percentage. */
export function Exploitation({
  kev,
  epss,
}: {
  kev: boolean;
  epss: number | null;
}) {
  return (
    <span className="flex flex-wrap items-center gap-1">
      {kev && (
        <span
          className="rounded-[4px] border border-sev-critical bg-sev-critical/10 px-1 font-mono text-[12px] tracking-[0.08em] text-sev-critical"
          title="In CISA's Known Exploited Vulnerabilities catalog"
        >
          KEV
        </span>
      )}
      {epss !== null && (
        <span
          className="font-mono text-[12px] text-ink-faint"
          title="FIRST EPSS: the probability of exploitation in the next 30 days"
        >
          EPSS {(epss * 100).toFixed(epss < 0.1 ? 1 : 0)}%
        </span>
      )}
    </span>
  );
}

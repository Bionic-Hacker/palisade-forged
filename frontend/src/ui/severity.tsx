import type { Severity } from "../lib/api/schemas";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

// Red for critical and high (critical solid, high outlined, so the two still read apart), yellow
// for medium, light gray for low. The word is always shown: colour is never the only signal.
const SEVERITY_STYLE: Record<Severity, string> = {
  critical:
    "border-sev-critical bg-sev-critical font-semibold text-on-critical",
  high: "border-sev-high bg-sev-high/10 text-sev-high",
  medium: "border-sev-medium bg-sev-medium/10 text-sev-medium",
  low: "border-sev-low/60 bg-sev-low/10 text-sev-low",
};

/** The severity a CVSS base score falls in (FIRST's CVSS v3 and v4 bands); null below 0.1. */
export function severityForScore(score: number | null): Severity | null {
  if (score === null || score < 0.1) return null;
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  return "low";
}

/** A severity label; `null` is a finding the tool has not scored yet. */
export function SeverityBadge({
  severity,
  detail,
}: {
  severity: Severity | null;
  /** Shown beside the severity, e.g. the rule level ("L12") or the score ("9.8"). */
  detail?: string | undefined;
}) {
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-[4px] border px-1.5 py-0.5 font-mono text-[10px] tracking-[0.08em] whitespace-nowrap uppercase ${
        severity
          ? SEVERITY_STYLE[severity]
          : "border-rule-strong text-ink-faint"
      }`}
    >
      {severity ?? "unscored"}
      {detail !== undefined && <span>{detail}</span>}
    </span>
  );
}

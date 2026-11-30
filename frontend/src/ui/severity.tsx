import type { Severity } from "../lib/api/schemas";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

const SEVERITY_STYLE: Record<Severity, string> = {
  critical: "border-sev-critical text-sev-critical",
  high: "border-sev-high text-sev-high",
  medium: "border-sev-medium text-sev-medium",
  low: "border-rule-strong text-ink-muted",
};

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
      className={`inline-flex items-center gap-1 border px-1.5 py-0.5 font-mono text-[10px] tracking-[0.08em] whitespace-nowrap uppercase ${
        severity
          ? SEVERITY_STYLE[severity]
          : "border-rule-strong text-ink-faint"
      }`}
    >
      {severity ?? "unscored"}
      {detail !== undefined && <span className="text-ink-faint">{detail}</span>}
    </span>
  );
}

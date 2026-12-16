// Charts for the dashboards, drawn as SVG from the theme's tokens: no chart library, nothing
// inline that the strict CSP would refuse, and every colour follows the light and dark themes.
// Each chart says what it shows in words too (an aria-label and a legend or a hidden table), so
// colour and shape are never the only way to read it.

import type { ReactNode } from "react";

export interface Slice {
  label: string;
  value: number;
  /** The slice's colour as a token name, e.g. "ok" or "sev-critical". */
  tone: string;
  /** Drawn lighter, to tell apart two slices of one colour (high beside critical). */
  light?: boolean;
}

// Spelled out so Tailwind sees every class it must generate. Medium and low use their chart
// colours (a true yellow, a light gray): these marks carry no words, so they need not be as dark
// as text must be on white.
const STROKE: Record<string, string> = {
  "sev-critical": "stroke-sev-critical",
  "sev-high": "stroke-sev-high",
  "sev-medium": "stroke-sev-medium-fill",
  "sev-low": "stroke-sev-low-fill",
  ok: "stroke-ok",
  bronze: "stroke-bronze",
  nickel: "stroke-nickel",
  "rule-strong": "stroke-rule-strong",
};
const FILL: Record<string, string> = {
  "sev-critical": "fill-sev-critical",
  "sev-high": "fill-sev-high",
  "sev-medium": "fill-sev-medium-fill",
  "sev-low": "fill-sev-low-fill",
  ok: "fill-ok",
  bronze: "fill-bronze",
  nickel: "fill-nickel",
  "rule-strong": "fill-rule-strong",
  gold: "fill-gold",
};
const shade = (light?: boolean) => (light ? 0.55 : 1);

const MONTHS = [
  "Jan",
  "Feb",
  "Mar",
  "Apr",
  "May",
  "Jun",
  "Jul",
  "Aug",
  "Sep",
  "Oct",
  "Nov",
  "Dec",
];
/** "2026-12-01" → "Dec 1", read from the string so no time zone can shift the day. */
export function shortDay(isoDay: string): string {
  const month = MONTHS.at(Number(isoDay.slice(5, 7)) - 1) ?? "";
  return `${month} ${Number(isoDay.slice(8, 10))}`;
}

/** A ring split by share, with its total in the middle and a legend beside it. */
export function Donut({
  label,
  slices,
  centre,
}: {
  label: string;
  slices: Slice[];
  centre: string;
}) {
  const total = slices.reduce((sum, s) => sum + s.value, 0);
  let start = 0;
  const summary = slices.map((s) => `${s.label} ${s.value}`).join(", ");
  return (
    <div className="flex flex-wrap items-center gap-6">
      <svg
        viewBox="0 0 120 120"
        className="h-36 w-36 flex-none"
        role="img"
        aria-label={`${label}: ${summary}`}
      >
        <circle
          cx="60"
          cy="60"
          r="44"
          fill="none"
          strokeWidth="16"
          className="stroke-rule"
        />
        {total > 0 &&
          slices
            .filter((s) => s.value > 0)
            .map((s) => {
              const share = (s.value / total) * 100;
              const offset = -start;
              start += share;
              return (
                <circle
                  key={s.label}
                  cx="60"
                  cy="60"
                  r="44"
                  fill="none"
                  strokeWidth="16"
                  pathLength={100}
                  strokeDasharray={`${share} ${100 - share}`}
                  strokeDashoffset={offset}
                  transform="rotate(-90 60 60)"
                  strokeOpacity={shade(s.light)}
                  className={STROKE[s.tone]}
                />
              );
            })}
        <text
          x="60"
          y="58"
          textAnchor="middle"
          className="fill-ink-strong font-mono text-[22px] font-medium"
        >
          {total}
        </text>
        <text
          x="60"
          y="76"
          textAnchor="middle"
          className="fill-ink-muted text-[11px] tracking-[0.08em] uppercase"
        >
          {centre}
        </text>
      </svg>
      <ul
        className="m-0 flex min-w-[140px] flex-1 list-none flex-col gap-2 p-0 text-[15px]"
        aria-label={`${label} legend`}
      >
        {slices.map((s) => (
          <li key={s.label} className="flex items-center gap-2.5">
            <svg width="10" height="10" aria-hidden="true">
              <rect
                width="10"
                height="10"
                rx="2"
                fillOpacity={shade(s.light)}
                className={FILL[s.tone]}
              />
            </svg>
            <span className="flex-1 text-ink-soft">{s.label}</span>
            <span className="font-mono text-ink-strong">{s.value}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** A half-ring from 0% to 100%: green at the target or above, yellow within 15 points, red below. */
export function Gauge({
  label,
  rate,
  target = 0.9,
}: {
  label: string;
  rate: number | null;
  target?: number;
}) {
  const shown = rate === null ? null : Math.round(rate * 100);
  const tone =
    rate === null
      ? "stroke-rule-strong"
      : rate >= target
        ? "stroke-ok"
        : rate >= target - 0.15
          ? "stroke-sev-medium"
          : "stroke-sev-critical";
  const arc = "M 20 100 A 80 80 0 0 1 180 100";
  return (
    <svg
      viewBox="0 0 200 122"
      className="mx-auto h-auto w-full max-w-[260px]"
      role="img"
      aria-label={
        shown === null
          ? `${label}: no deadlines fell due in this period`
          : `${label}: ${shown}%, target ${Math.round(target * 100)}%`
      }
    >
      <path
        d={arc}
        fill="none"
        strokeWidth="16"
        strokeLinecap="round"
        className="stroke-rule"
      />
      {shown !== null && shown > 0 && (
        <path
          d={arc}
          fill="none"
          strokeWidth="16"
          strokeLinecap="round"
          pathLength={100}
          strokeDasharray={`${shown} 100`}
          className={tone}
        />
      )}
      <text
        x="100"
        y="88"
        textAnchor="middle"
        className="fill-ink-strong font-mono text-[32px] font-medium"
      >
        {shown === null ? "—" : `${shown}%`}
      </text>
      <text
        x="100"
        y="112"
        textAnchor="middle"
        className="fill-ink-muted text-[12px] tracking-[0.08em] uppercase"
      >
        target {Math.round(target * 100)}%
      </text>
    </svg>
  );
}

export interface Bar {
  label: string;
  value: number;
  /** A token name, as for a slice. */
  tone: string;
  light?: boolean;
  note?: string;
  /** Where the label links to, if anywhere. */
  href?: ReactNode;
}

/** Horizontal bars against the largest value, each with its number. */
export function Bars({
  label,
  bars,
  empty,
}: {
  label: string;
  bars: Bar[];
  empty: string;
}) {
  const max = Math.max(1, ...bars.map((b) => b.value));
  if (bars.every((b) => b.value === 0))
    return <p className="m-0 py-6 text-[15px] text-ink-muted">{empty}</p>;
  return (
    <ul className="m-0 flex list-none flex-col gap-3 p-0" aria-label={label}>
      {bars.map((b) => (
        <li
          key={b.label}
          className="grid grid-cols-[minmax(0,9rem)_minmax(0,1fr)_3rem] items-center gap-3 text-[15px]"
        >
          <span className="truncate text-ink-soft" title={b.label}>
            {b.href ?? b.label}
          </span>
          <svg
            viewBox="0 0 100 10"
            preserveAspectRatio="none"
            className="h-3 w-full"
            aria-hidden="true"
          >
            <rect width="100" height="10" rx="3" className="fill-rule" />
            {b.value > 0 && (
              <rect
                width={Math.max(2, (b.value / max) * 100)}
                height="10"
                rx="3"
                fillOpacity={shade(b.light)}
                className={FILL[b.tone]}
              />
            )}
          </svg>
          <span className="text-right font-mono text-ink-strong">
            {b.value}
            {b.note && <span className="sr-only"> {b.note}</span>}
          </span>
        </li>
      ))}
    </ul>
  );
}

export interface Week {
  starts: string;
  opened: number;
  remediated: number;
}

/** Opened against fixed, week by week, as lines or as paired bars. */
export function Trend({
  weeks,
  mode,
}: {
  weeks: Week[];
  mode: "line" | "bars";
}) {
  const W = 600;
  const H = 220;
  const left = 36;
  const right = 12;
  const top = 12;
  const bottom = 30;
  const plotW = W - left - right;
  const plotH = H - top - bottom;
  const peak = Math.max(1, ...weeks.flatMap((w) => [w.opened, w.remediated]));
  const step = peak <= 4 ? 1 : Math.ceil(peak / 4);
  const max = step * Math.ceil(peak / step);
  const ticks = Array.from(
    { length: Math.round(max / step) + 1 },
    (_, i) => i * step,
  );
  const n = Math.max(1, weeks.length);
  const slot = plotW / n;
  const x = (i: number) => left + slot * (i + 0.5);
  const y = (v: number) => top + plotH - (v / max) * plotH;
  const line = (key: "opened" | "remediated") =>
    weeks.map((w, i) => `${x(i)},${y(w[key])}`).join(" ");
  const every = Math.ceil(n / 8);
  return (
    <figure className="m-0 flex flex-col gap-3">
      <svg
        viewBox={`0 0 ${W} ${H}`}
        className="h-auto w-full"
        role="img"
        aria-label="Findings opened and fixed, week by week"
      >
        {ticks.map((t) => (
          <g key={t}>
            <line
              x1={left}
              x2={W - right}
              y1={y(t)}
              y2={y(t)}
              className="stroke-rule"
              strokeWidth="1"
            />
            <text
              x={left - 8}
              y={y(t) + 4}
              textAnchor="end"
              className="fill-ink-faint font-mono text-[13px]"
            >
              {t}
            </text>
          </g>
        ))}
        {weeks.map((w, i) =>
          i % every === 0 ? (
            <text
              key={w.starts}
              x={x(i)}
              y={H - 8}
              textAnchor="middle"
              className="fill-ink-faint text-[13px]"
            >
              {shortDay(w.starts)}
            </text>
          ) : null,
        )}
        {mode === "line" ? (
          <>
            <polygon
              points={`${x(0)},${y(0)} ${line("opened")} ${x(weeks.length - 1)},${y(0)}`}
              className="fill-gold"
              fillOpacity="0.12"
            />
            <polyline
              points={line("opened")}
              fill="none"
              strokeWidth="2.5"
              className="stroke-gold"
            />
            <polyline
              points={line("remediated")}
              fill="none"
              strokeWidth="2.5"
              strokeDasharray="6 4"
              className="stroke-ok"
            />
            {weeks.map((w, i) => (
              <g key={w.starts}>
                <circle
                  cx={x(i)}
                  cy={y(w.opened)}
                  r="3.5"
                  className="fill-gold"
                />
                <circle
                  cx={x(i)}
                  cy={y(w.remediated)}
                  r="3.5"
                  className="fill-ok"
                />
              </g>
            ))}
          </>
        ) : (
          weeks.map((w, i) => {
            const bw = Math.min(22, slot * 0.32);
            return (
              <g key={w.starts}>
                <rect
                  x={x(i) - bw - 1}
                  y={y(w.opened)}
                  width={bw}
                  height={y(0) - y(w.opened)}
                  rx="2"
                  className="fill-gold"
                />
                <rect
                  x={x(i) + 1}
                  y={y(w.remediated)}
                  width={bw}
                  height={y(0) - y(w.remediated)}
                  rx="2"
                  className="fill-ok"
                />
              </g>
            );
          })
        )}
      </svg>
      <figcaption className="flex flex-wrap gap-5 text-xs text-ink-muted">
        <span className="flex items-center gap-2">
          <svg width="18" height="6" aria-hidden="true">
            <rect width="18" height="6" rx="2" className="fill-gold" />
          </svg>
          Opened
        </span>
        <span className="flex items-center gap-2">
          <svg width="18" height="6" aria-hidden="true">
            <rect width="18" height="6" rx="2" className="fill-ok" />
          </svg>
          Fixed
        </span>
      </figcaption>
      <table className="sr-only">
        <caption>Findings opened and fixed, week by week</caption>
        <thead>
          <tr>
            <th scope="col">Week of</th>
            <th scope="col">Opened</th>
            <th scope="col">Fixed</th>
          </tr>
        </thead>
        <tbody>
          {weeks.map((w) => (
            <tr key={w.starts}>
              <td>{w.starts}</td>
              <td>{w.opened}</td>
              <td>{w.remediated}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </figure>
  );
}

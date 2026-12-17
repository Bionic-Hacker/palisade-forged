// Tools for the list pages' tables: paging, a choice of columns, and export to CSV.
// Nothing is kept in browser storage (ADR-0007): page size and column choices last for the visit.

import { useState, type ReactNode } from "react";

const cx = (...parts: (string | false | null | undefined)[]) =>
  parts.filter(Boolean).join(" ");

export const PAGE_SIZES = [25, 50, 100, 200] as const;

/**
 * Paging that starts again at the first page whenever `filters` changes (a new search or filter
 * must not leave you on page 7 of a shorter list). Derived, not reset in an effect.
 */
export function usePaging(filters: string, initialSize = 50) {
  const [size, setSize] = useState(initialSize);
  const [at, setAt] = useState({ filters, offset: 0 });
  const offset = at.filters === filters ? at.offset : 0;
  return {
    size,
    offset,
    setOffset: (next: number) => setAt({ filters, offset: Math.max(0, next) }),
    setSize: (next: number) => {
      setSize(next);
      setAt({ filters, offset: 0 });
    },
    /** The API's paging parameters, to add to the request. */
    params: (p: URLSearchParams) => {
      p.set("limit", String(size));
      if (offset > 0) p.set("offset", String(offset));
      return p;
    },
  };
}

export type Paging = ReturnType<typeof usePaging>;

/** "Rows per page", "1–50 of 420", and previous and next. */
export function Pager({
  paging,
  total,
  shown,
  label,
}: {
  paging: Paging;
  total: number;
  shown: number;
  label: string;
}) {
  const { size, offset } = paging;
  const first = total === 0 ? 0 : offset + 1;
  const last = offset + shown;
  return (
    <nav
      aria-label={`${label} pages`}
      className="flex flex-wrap items-center justify-end gap-x-5 gap-y-2 pt-3 text-[14px] text-ink-muted"
    >
      <label className="flex items-center gap-2">
        Rows per page
        <select
          value={size}
          onChange={(e) => paging.setSize(Number(e.target.value))}
          className="rounded-flat border border-rule-strong bg-canvas px-2 py-1 text-ink"
        >
          {PAGE_SIZES.map((n) => (
            <option key={n} value={n}>
              {n}
            </option>
          ))}
        </select>
      </label>
      <span aria-live="polite" className="font-mono text-ink">
        {first}–{last} of {total}
      </span>
      <span className="flex gap-1">
        <button
          type="button"
          aria-label="Previous page"
          disabled={offset === 0}
          onClick={() => paging.setOffset(offset - size)}
          className="grid h-8 w-8 cursor-pointer place-items-center rounded-flat border border-rule-strong text-ink hover:border-nickel hover:bg-hover disabled:cursor-default disabled:opacity-40"
        >
          ‹
        </button>
        <button
          type="button"
          aria-label="Next page"
          disabled={last >= total}
          onClick={() => paging.setOffset(offset + size)}
          className="grid h-8 w-8 cursor-pointer place-items-center rounded-flat border border-rule-strong text-ink hover:border-nickel hover:bg-hover disabled:cursor-default disabled:opacity-40"
        >
          ›
        </button>
      </span>
    </nav>
  );
}

export interface ColumnChoice {
  key: string;
  label: string;
}

/** Which optional columns show. Columns that identify a row are not offered: they always show. */
export function useColumns(hiddenAtFirst: string[] = []) {
  const [hidden, setHidden] = useState<ReadonlySet<string>>(
    new Set(hiddenAtFirst),
  );
  return {
    shows: (key: string) => !hidden.has(key),
    toggle: (key: string) =>
      setHidden((prev) => {
        const next = new Set(prev);
        if (next.has(key)) next.delete(key);
        else next.add(key);
        return next;
      }),
  };
}

export type Columns = ReturnType<typeof useColumns>;

/** A "Columns" menu of checkboxes, as a disclosure: no script needed to open it. */
export function ColumnMenu({
  choices,
  columns,
}: {
  choices: ColumnChoice[];
  columns: Columns;
}) {
  return (
    <details className="relative">
      <summary className="flex h-9 cursor-pointer list-none items-center gap-2 rounded-flat border border-rule-strong px-3 text-[14px] font-medium text-ink hover:border-nickel hover:bg-hover">
        Columns
        <svg
          width="12"
          height="12"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="2.2"
          aria-hidden="true"
        >
          <path d="m6 9 6 6 6-6" />
        </svg>
      </summary>
      <fieldset className="absolute right-0 z-20 mt-1 flex min-w-[220px] flex-col gap-2 rounded-card border border-rule-strong bg-panel p-3">
        <legend className="sr-only">Columns to show</legend>
        {choices.map((c) => (
          <label
            key={c.key}
            className="flex cursor-pointer items-center gap-2.5 text-[14px] text-ink"
          >
            <input
              type="checkbox"
              aria-label={`Show the ${c.label} column`}
              checked={columns.shows(c.key)}
              onChange={() => columns.toggle(c.key)}
            />
            {c.label}
          </label>
        ))}
      </fieldset>
    </details>
  );
}

/**
 * One CSV cell. A value a spreadsheet would read as a formula (=, +, -, @, tab or carriage
 * return first) gets a leading apostrophe, so a host or package name from a tool can never run
 * as a formula in Excel or Sheets (OWASP: CSV injection). Then quoted as RFC 4180 asks.
 */
export function csvCell(
  value: string | number | boolean | null | undefined,
): string {
  if (value === null || value === undefined) return "";
  let text = String(value);
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

export function toCsv(
  header: string[],
  rows: (string | number | boolean | null | undefined)[][],
): string {
  return (
    [header, ...rows].map((r) => r.map(csvCell).join(",")).join("\r\n") + "\r\n"
  );
}

/** Download the rows on screen, with the columns on screen, as a CSV file. */
export function ExportButton({
  filename,
  build,
  className,
}: {
  filename: string;
  build: () => {
    header: string[];
    rows: (string | number | boolean | null | undefined)[][];
  };
  className?: string;
}) {
  const download = () => {
    const { header, rows } = build();
    const url = URL.createObjectURL(
      new Blob([toCsv(header, rows)], { type: "text/csv;charset=utf-8" }),
    );
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };
  return (
    <button
      type="button"
      onClick={download}
      className={cx(
        "flex h-9 cursor-pointer items-center gap-2 rounded-flat border border-bronze px-3 text-[14px] font-medium text-brass hover:bg-hover",
        className,
      )}
    >
      Export CSV
      <svg
        width="14"
        height="14"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="2"
        aria-hidden="true"
      >
        <path d="M12 4v11m0 0-4-4m4 4 4-4M5 19h14" />
      </svg>
    </button>
  );
}

/** The row above a table: what it holds on the left, column and export tools on the right. */
export function TableTools({
  children,
  note,
}: {
  children: ReactNode;
  note?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 pb-3">
      <span className="text-[14px] text-ink-muted">{note}</span>
      <div className="flex flex-wrap items-center gap-2">{children}</div>
    </div>
  );
}

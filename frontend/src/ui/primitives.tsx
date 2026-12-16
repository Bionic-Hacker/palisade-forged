// The Palisade Forged design system: obsidian teal and verdigris surfaces, gold and polished
// bronze for brand, selection and the primary action, brushed nickel outlines. Content sits on
// cards with softly rounded corners and no shadows. Severity colours appear only for risk and
// health, and always next to a text label.

import {
  useId,
  type ButtonHTMLAttributes,
  type InputHTMLAttributes,
  type ReactNode,
  type SelectHTMLAttributes,
  type TextareaHTMLAttributes,
} from "react";

const cx = (...parts: (string | false | null | undefined)[]) =>
  parts.filter(Boolean).join(" ");

// --- Brand -----------------------------------------------------------------------------------

/** The shield and stakes, in polished gold: light catching the top edge, bronze at the base. */
export function Mark({ size = 26 }: { size?: number }) {
  const id = useId();
  const gold = `${id}-gold`;
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
    >
      <defs>
        <linearGradient id={gold} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#f3dc8e" />
          <stop offset="0.5" stopColor="#d4af37" />
          <stop offset="1" stopColor="#b8863b" />
        </linearGradient>
      </defs>
      <path
        d="M12 1.8 21 5v7c0 5-3.8 8.6-9 10.2C6.8 20.6 3 17 3 12V5z"
        fill="#d4af37"
        fillOpacity="0.1"
        stroke={`url(#${gold})`}
        strokeWidth="1.5"
      />
      <path
        d="M8 17v-6.5l1-1.3 1 1.3V17M11 17V8l1-1.4L13 8v9M14 17v-6.5l1-1.3 1 1.3V17"
        stroke={`url(#${gold})`}
        strokeWidth="1.4"
      />
      <path d="M6.5 17.5h11" stroke="#b8863b" strokeWidth="1.5" />
    </svg>
  );
}

/** The wordmark; `onDark` for the verdigris sidebar, which is dark in both themes. */
export function Wordmark({ onDark = false }: { onDark?: boolean }) {
  return (
    <span
      className={cx(
        "flex items-center gap-3 text-[15px] tracking-[0.3em]",
        onDark ? "text-sidebar-ink" : "text-ink",
      )}
    >
      <Mark />
      <span className="font-semibold">PALISADE</span>
      <span
        className={cx("-ml-1", onDark ? "text-sidebar-gold" : "text-brass")}
      >
        FORGED
      </span>
    </span>
  );
}

// --- Actions ---------------------------------------------------------------------------------

type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "default" | "primary" | "danger";
  size?: "md" | "sm";
};

export function Button({
  variant = "default",
  size = "md",
  className,
  type = "button",
  ...rest
}: ButtonProps) {
  return (
    <button
      type={type}
      className={cx(
        "rounded-flat border font-medium tracking-[0.02em] whitespace-nowrap cursor-pointer disabled:cursor-not-allowed disabled:opacity-45",
        size === "md" ? "h-10 px-[18px] text-[15px]" : "h-8 px-3 text-xs",
        variant === "primary" &&
          "border-gold bg-gold font-semibold text-on-gold hover:border-gold-bright hover:bg-gold-bright",
        variant === "default" &&
          "border-rule-strong bg-transparent text-ink hover:border-nickel hover:bg-hover",
        variant === "danger" &&
          "border-sev-critical/60 bg-transparent text-sev-critical hover:bg-sev-critical/10",
        className,
      )}
      {...rest}
    />
  );
}

/** A row of related buttons, a little apart. */
export function ButtonRow({
  children,
  className,
}: {
  children: ReactNode;
  className?: string;
}) {
  return (
    <div className={cx("flex flex-wrap gap-2", className)}>{children}</div>
  );
}

// --- Forms -----------------------------------------------------------------------------------

const control =
  "w-full rounded-flat border border-rule-strong bg-canvas px-3 py-2.5 text-sm text-ink placeholder:text-ink-faint focus-visible:border-brass";

interface FieldShell {
  label: string;
  hint?: ReactNode;
  error?: string | null;
}

function FieldFrame({
  id,
  label,
  hint,
  error,
  children,
}: FieldShell & { id: string; children: ReactNode }) {
  return (
    <div className="flex flex-col gap-1.5">
      <label htmlFor={id} className="text-xs text-ink-muted">
        {label}
      </label>
      {children}
      {error ? (
        <span id={`${id}-error`} className="text-xs text-sev-critical">
          {error}
        </span>
      ) : hint ? (
        <span id={`${id}-hint`} className="text-xs text-ink-faint">
          {hint}
        </span>
      ) : null}
    </div>
  );
}

export function TextField({
  label,
  hint,
  error,
  className,
  ...input
}: FieldShell & InputHTMLAttributes<HTMLInputElement>) {
  const id = useId();
  return (
    <FieldFrame id={id} label={label} hint={hint} error={error ?? null}>
      <input
        id={id}
        aria-invalid={error ? true : undefined}
        aria-describedby={
          error ? `${id}-error` : hint ? `${id}-hint` : undefined
        }
        className={cx(control, className)}
        {...input}
      />
    </FieldFrame>
  );
}

export function SelectField({
  label,
  hint,
  error,
  children,
  className,
  ...select
}: FieldShell & SelectHTMLAttributes<HTMLSelectElement>) {
  const id = useId();
  return (
    <FieldFrame id={id} label={label} hint={hint} error={error ?? null}>
      <select id={id} className={cx(control, className)} {...select}>
        {children}
      </select>
    </FieldFrame>
  );
}

export function TextAreaField({
  label,
  hint,
  error,
  className,
  ...area
}: FieldShell & TextareaHTMLAttributes<HTMLTextAreaElement>) {
  const id = useId();
  return (
    <FieldFrame id={id} label={label} hint={hint} error={error ?? null}>
      <textarea
        id={id}
        className={cx(control, "min-h-[72px] resize-y", className)}
        {...area}
      />
    </FieldFrame>
  );
}

// --- Page structure --------------------------------------------------------------------------

export function PageHeader({
  crumb,
  title,
  description,
  actions,
}: {
  crumb: string;
  title: string;
  description?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-5">
      <div className="flex flex-col gap-1.5">
        <span className="font-mono text-[13px] tracking-[0.08em] text-ink-faint">
          {crumb}
        </span>
        <h1 id="page-title">{title}</h1>
        {description && (
          <p className="m-0 max-w-[72ch] text-[15px] text-ink-muted">
            {description}
          </p>
        )}
      </div>
      {actions}
    </div>
  );
}

export function Section({
  title,
  aside,
  children,
  className,
}: {
  title: string;
  aside?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  const id = useId();
  return (
    <section
      aria-labelledby={id}
      className={cx(
        "flex flex-col gap-4 rounded-card border border-rule-strong bg-panel px-5 pt-4 pb-5 sm:px-6",
        className,
      )}
    >
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-2">
        <h2 id={id}>{title}</h2>
        {aside && <div className="text-xs text-ink-muted">{aside}</div>}
      </div>
      {children}
    </section>
  );
}

// --- Status ----------------------------------------------------------------------------------

export type Tone = "ok" | "warn" | "bad" | "info" | "neutral" | "brass";

const toneDot: Record<Tone, string> = {
  ok: "bg-ok",
  warn: "bg-sev-medium-fill",
  bad: "bg-sev-critical",
  info: "bg-info",
  neutral: "border border-ink-faint",
  brass: "bg-brass",
};

/** A square status mark, always with its words: colour is never the only signal. */
export function Status({
  tone,
  children,
}: {
  tone: Tone;
  children: ReactNode;
}) {
  return (
    <span className="inline-flex items-center gap-2">
      <span
        className={cx(
          "inline-block h-2 w-2 flex-none rounded-full",
          toneDot[tone],
        )}
        aria-hidden="true"
      />
      <span>{children}</span>
    </span>
  );
}

/** A small bordered label. */
export function Label({
  children,
  tone = "brass",
}: {
  children: ReactNode;
  tone?: "brass" | "muted" | "bad";
}) {
  return (
    <span
      className={cx(
        "inline-block self-start rounded-[4px] border px-[5px] py-px align-[1px] font-mono text-[12px] font-medium tracking-[0.08em]",
        tone === "brass" && "border-brass-dim text-brass",
        tone === "muted" && "border-rule-strong text-ink-muted",
        tone === "bad" && "border-sev-critical/50 text-sev-critical",
      )}
    >
      {children}
    </span>
  );
}

export function Notice({
  tone = "info",
  children,
  role,
}: {
  tone?: "info" | "error" | "success";
  children: ReactNode;
  role?: "alert" | "status";
}) {
  return (
    <div
      role={role ?? (tone === "error" ? "alert" : "status")}
      className={cx(
        "rounded-flat border border-rule-strong border-l-4 bg-panel px-4 py-3 text-[15px]",
        tone === "info" && "border-l-brass",
        tone === "error" && "border-l-sev-critical",
        tone === "success" && "border-l-ok",
      )}
    >
      {children}
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="py-7 text-[15px] text-ink-muted">{children}</div>;
}

export function Loading({ what }: { what: string }) {
  return (
    <div role="status" className="py-7 text-[15px] text-ink-faint">
      Loading {what}…
    </div>
  );
}

// --- Figures ---------------------------------------------------------------------------------

/** What a figure means: bad (red), warn (yellow), good (green), or neutral. */
export type FigureTone = "bad" | "warn" | "good" | "neutral";

export interface Figure {
  label: string;
  value: string | number;
  tone?: FigureTone;
  note?: string;
}

const figureText: Record<FigureTone, string> = {
  bad: "text-sev-critical",
  warn: "text-sev-medium",
  good: "text-ok",
  neutral: "text-ink-strong",
};
const figureMark: Record<FigureTone, string> = {
  bad: "bg-sev-critical",
  warn: "bg-sev-medium-fill",
  good: "bg-ok",
  neutral: "bg-bronze",
};

/** A row of figure cards: a small label, a large number in the colour of what it means. */
export function Figures({
  label,
  items,
  columns = "lg:grid-cols-4",
}: {
  label?: string;
  items: Figure[];
  columns?: string;
}) {
  return (
    <dl
      className={cx("grid grid-cols-2 gap-3 sm:grid-cols-3", columns)}
      aria-label={label}
    >
      {items.map(({ label: name, value, tone = "neutral", note }) => (
        <div
          key={name}
          className="flex flex-col rounded-card border border-rule-strong bg-panel px-4 py-3"
        >
          <dt className="flex items-center gap-2 text-[13px] font-medium tracking-[0.08em] text-ink-muted uppercase">
            <span
              className={cx("h-2 w-2 flex-none rounded-full", figureMark[tone])}
              aria-hidden="true"
            />
            {name}
          </dt>
          <dd
            className={cx(
              "m-0 mt-1.5 font-mono text-2xl font-medium",
              figureText[tone],
            )}
          >
            {value}
          </dd>
          {note && <dd className="m-0 text-xs text-ink-faint">{note}</dd>}
        </div>
      ))}
    </dl>
  );
}

// --- Formatting ------------------------------------------------------------------------------

const dateTime = new Intl.DateTimeFormat(undefined, {
  year: "numeric",
  month: "short",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
});

export function When({ iso }: { iso: string | null }) {
  if (!iso) return <span className="text-ink-faint">Never</span>;
  return (
    <time dateTime={iso} className="font-mono text-xs text-ink-soft">
      {dateTime.format(new Date(iso))}
    </time>
  );
}

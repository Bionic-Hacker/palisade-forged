import { useEffect, useState } from "react";
import { apiGet, isHealth, isReadiness, type Health, type Validator } from "../lib/api/client";

type Check = { state: "checking" } | { state: "ok"; detail: string } | { state: "down"; detail: string };

function useCheck<T>(path: string, validate: Validator<T>, describe: (body: T) => string): Check {
  const [check, setCheck] = useState<Check>({ state: "checking" });
  useEffect(() => {
    const controller = new AbortController();
    apiGet(path, validate, controller.signal)
      .then((body) => setCheck({ state: "ok", detail: describe(body) }))
      .catch((error: unknown) => {
        if (controller.signal.aborted) return;
        setCheck({ state: "down", detail: error instanceof Error ? error.message : "unreachable" });
      });
    return () => controller.abort();
  }, [path, validate, describe]);
  return check;
}

const describeHealth = (body: Health) => `API version ${body.version}`;
const describeReady = (): string => "Database reachable as the application role";

function Mark() {
  return (
    <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#C9AB72" strokeWidth="1.4" aria-hidden="true">
      <path d="M12 1.8 21 5v7c0 5-3.8 8.6-9 10.2C6.8 20.6 3 17 3 12V5z" />
      <path d="M8 17v-6.5l1-1.3 1 1.3V17M11 17V8l1-1.4L13 8v9M14 17v-6.5l1-1.3 1 1.3V17" />
      <path d="M6.5 17.5h11" />
    </svg>
  );
}

function StatusRow({ label, check }: { label: string; check: Check }) {
  const colour =
    check.state === "ok" ? "bg-ok" : check.state === "down" ? "bg-sev-critical" : "bg-ink-faint";
  const word = check.state === "ok" ? "Healthy" : check.state === "down" ? "Unavailable" : "Checking";
  return (
    <div className="grid grid-cols-1 gap-1 sm:grid-cols-[180px_minmax(0,1fr)] sm:gap-6 border-b border-rule py-4 text-[13px] last:border-b-0">
      <span className="text-ink-faint">{label}</span>
      <span className="flex flex-wrap items-center gap-x-3">
        <span className={`inline-block h-1.5 w-1.5 ${colour}`} aria-hidden="true" />
        <span>{word}</span>
        {check.state !== "checking" && (
          <span className="font-mono text-xs text-ink-muted">{check.detail}</span>
        )}
      </span>
    </div>
  );
}

export function App() {
  const health = useCheck("/api/v1/health", isHealth, describeHealth);
  const ready = useCheck("/api/v1/ready", isReadiness, describeReady);

  return (
    <div className="min-h-screen">
      <header className="flex min-h-[60px] flex-wrap items-center gap-x-6 gap-y-2 border-b border-rule bg-bar px-6 py-2.5">
        <span className="flex items-center gap-3 text-[13px] tracking-[0.3em]">
          <Mark />
          <span className="font-semibold">PALISADE</span>
          <span className="-ml-1 text-brass">FORGED</span>
        </span>
        <span className="border border-brass-dim px-2 py-1 font-mono text-[10px] tracking-[0.12em] text-brass">
          LOCAL · PHASE 1 FOUNDATION
        </span>
      </header>
      <main className="mx-auto flex max-w-[960px] flex-col gap-8 px-6 py-10 sm:px-10">
        <div className="flex flex-col gap-1.5">
          <span className="font-mono text-[11px] tracking-[0.08em] text-ink-faint">PLATFORM / FOUNDATION</span>
          <h1 className="m-0 text-[30px] leading-tight font-normal tracking-[-0.015em]">Foundation status</h1>
          <p className="m-0 text-[13px] text-ink-muted">
            The secured base every Palisade Forged module is built on. Identity, roles, audit and the
            full interface arrive in the next Phase 1 slices.
          </p>
        </div>
        <section aria-label="Service checks" className="border-t border-rule-strong">
          <StatusRow label="API liveness" check={health} />
          <StatusRow label="API readiness" check={ready} />
        </section>
      </main>
    </div>
  );
}

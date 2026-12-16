import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { useSession } from "../auth/session";
import { apiGet, isHealth, isReadiness } from "../lib/api/client";
import { ROLE_LABELS, type Profile } from "../lib/api/schemas";
import { visibleNavigation } from "../shell/navigation";
import { PageHeader, Section, Status } from "../ui/primitives";
import { Dashboard } from "./Dashboard";

type Check = { state: "checking" } | { state: "ok"; detail: string } | { state: "down"; detail: string };

function useChecks(): { health: Check; ready: Check } {
  const [health, setHealth] = useState<Check>({ state: "checking" });
  const [ready, setReady] = useState<Check>({ state: "checking" });
  useEffect(() => {
    const controller = new AbortController();
    const fail = (set: (c: Check) => void) => (error: unknown) => {
      if (!controller.signal.aborted) set({ state: "down", detail: error instanceof Error ? error.message : "unreachable" });
    };
    apiGet("/api/v1/health", isHealth, controller.signal)
      .then((b) => setHealth({ state: "ok", detail: `API version ${b.version}` }))
      .catch(fail(setHealth));
    apiGet("/api/v1/ready", isReadiness, controller.signal)
      .then(() => setReady({ state: "ok", detail: "Database reachable as the application role" }))
      .catch(fail(setReady));
    return () => controller.abort();
  }, []);
  return { health, ready };
}

function CheckRow({ label, check }: { label: string; check: Check }) {
  const tone = check.state === "ok" ? "ok" : check.state === "down" ? "bad" : "neutral";
  const word = check.state === "ok" ? "Healthy" : check.state === "down" ? "Unavailable" : "Checking";
  return (
    <div className="grid grid-cols-1 gap-1 border-b border-rule py-4 text-[15px] last:border-b-0 sm:grid-cols-[200px_minmax(0,1fr)] sm:gap-6">
      <span className="text-ink-faint">{label}</span>
      <span className="flex flex-wrap items-center gap-x-3">
        <Status tone={tone}>{word}</Status>
        {check.state !== "checking" && <span className="font-mono text-xs text-ink-muted">{check.detail}</span>}
      </span>
    </div>
  );
}

export function Overview({ profile }: { profile: Profile }) {
  const session = useSession();
  const { health, ready } = useChecks();
  const modules = visibleNavigation(session.can).flatMap((g) => g.items).filter((i) => i.path !== "/");
  return (
    <>
      <PageHeader
        crumb="01 OVERVIEW / COMMAND OVERVIEW"
        title={`Good to see you, ${profile.display_name.split(" ")[0] ?? profile.display_name}`}
        description="The secured foundation (identity, tenancy, permissions, approvals, provenance) with live data from your tools: Wazuh's agents, alerts and package vulnerabilities, and Greenbone's network scans, each with a CISA BOD 26-04 deadline."
      />
      <Dashboard />
      <Section title="Platform" aside="Live checks">
        <div aria-label="Service checks" role="region">
          <CheckRow label="API liveness" check={health} />
          <CheckRow label="API readiness" check={ready} />
        </div>
      </Section>
      <Section title="Your access" aside={ROLE_LABELS[profile.role]}>
        <p className="m-0 text-[15px] text-ink-muted">
          Your role decides what you can see and do. The server checks every request; this list shows the modules open to you.
        </p>
        <table>
          <thead>
            <tr>
              <th scope="col">Module</th>
              <th scope="col" className="hidden sm:table-cell">What it does</th>
              <th scope="col">State</th>
            </tr>
          </thead>
          <tbody>
            {modules.map((item) => (
              <tr key={item.path}>
                <td className="whitespace-nowrap">
                  <Link to={item.path}>{item.label}</Link>
                </td>
                <td className="hidden text-ink-muted sm:table-cell">{item.summary}</td>
                <td className="whitespace-nowrap">
                  {item.ready ? <Status tone="ok">Available</Status> : <Status tone="neutral">Planned</Status>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Section>
    </>
  );
}

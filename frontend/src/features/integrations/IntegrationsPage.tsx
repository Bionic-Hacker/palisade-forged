import { useCallback, useState } from "react";
import { useCurrentUser } from "../../app/auth-context";
import { FormError } from "../../components/forms";
import { ProvenanceBadge } from "../../components/ProvenanceBadge";
import { StatTile } from "../../components/secops";
import { ApiError } from "../../lib/api/client";
import {
  testIntegration,
  listIntegrations,
  type Integration,
  type IntegrationCategory,
  type IntegrationStatus,
} from "../../lib/api/integrations";
import type { Role } from "../../lib/types";
import { useApi } from "../../lib/useApi";

const TESTERS: readonly Role[] = ["ADMIN", "SECURITY_ENGINEER"];

const CATEGORY: Record<IntegrationCategory, string> = {
  cloud: "Cloud",
  identity: "Identity",
  siem: "SIEM",
  endpoint: "Endpoint",
  ai: "AI",
  devsecops: "DevSecOps",
  vulnerability_data: "Vulnerability data",
};

const STATUS: Record<IntegrationStatus, { label: string; tone: string }> = {
  connected: { label: "Connected", tone: "text-ok" },
  not_verified: { label: "Configured, not verified", tone: "text-ink" },
  not_configured: { label: "Not configured", tone: "text-ink-muted" },
  error: { label: "Error", tone: "text-fail" },
  simulated: { label: "Simulated", tone: "text-prov-sim" },
};

const when = (iso: string | null) => (iso ? iso.replace("T", " ").slice(0, 16) + " UTC" : "Never");

/** Every external system the platform can talk to, what it needs, and whether it is connected (ADR-0032). */
export function IntegrationsPage() {
  const user = useCurrentUser();
  const load = useCallback((signal: AbortSignal) => listIntegrations(signal), []);
  const result = useApi(load);
  // Results of tests run on this page, replacing the loaded rows they belong to.
  const [tested, setTested] = useState<Record<string, Integration>>({});
  const canTest = TESTERS.includes(user.role);

  return (
    <div className="max-w-7xl space-y-8">
      <header>
        <h1 className="text-2xl font-semibold tracking-tight">Integrations</h1>
        <p className="mt-1 max-w-prose text-ink-muted">
          Every external system Palisade Forged can connect to: what it reads, the permissions it asks for, and what it
          still needs. An integration shows Connected only after a connection test succeeds. Until then its data is
          labelled for what it is, and an integration with no tenant to connect to runs as a labelled simulation.
          Credentials are never shown here; only the names of the settings that hold them.
        </p>
      </header>
      {result.state === "loading" && <p className="text-sm text-ink-muted">Reading integrations…</p>}
      {result.state === "error" && <FormError error={result.error} />}
      {result.state === "ready" && (
        <Registry
          items={result.data.map((i) => tested[i.key] ?? i)}
          canTest={canTest}
          onTested={(i) => setTested((prev) => ({ ...prev, [i.key]: i }))}
        />
      )}
    </div>
  );
}

function Registry({
  items,
  canTest,
  onTested,
}: {
  items: Integration[];
  canTest: boolean;
  onTested: (i: Integration) => void;
}) {
  const count = (s: IntegrationStatus) => items.filter((i) => i.status === s).length;
  const categories = [...new Set(items.map((i) => i.category))];
  return (
    <div className="space-y-8">
      <dl className="grid gap-3 sm:grid-cols-4">
        <StatTile label="Connected" value={count("connected")} tone={count("connected") ? "ok" : undefined} />
        <StatTile label="Configured, not verified" value={count("not_verified")} />
        <StatTile label="Not configured" value={count("not_configured")} />
        <StatTile label="Simulated" value={count("simulated")} note="No tenant to connect to" />
      </dl>
      {count("error") > 0 && (
        <p className="text-sm text-fail">{count("error")} integration(s) failed their last connection test.</p>
      )}
      {categories.map((category) => (
        <section key={category} aria-labelledby={`cat-${category}`} className="space-y-3">
          <h2 id={`cat-${category}`} className="text-lg font-semibold">
            {CATEGORY[category]}
          </h2>
          <ul className="grid gap-4 lg:grid-cols-2">
            {items
              .filter((i) => i.category === category)
              .map((i) => (
                <IntegrationCard key={i.key} integration={i} canTest={canTest} onTested={onTested} />
              ))}
          </ul>
        </section>
      ))}
    </div>
  );
}

function IntegrationCard({
  integration: i,
  canTest,
  onTested,
}: {
  integration: Integration;
  canTest: boolean;
  onTested: (i: Integration) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const status = STATUS[i.status];
  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      onTested(await testIntegration(i.key));
    } catch (e) {
      setError(e instanceof ApiError ? e : new ApiError(0, "unknown", "The test could not be run", null));
    } finally {
      setBusy(false);
    }
  };
  return (
    <li className="space-y-3 rounded-md border border-line bg-surface p-4" aria-labelledby={`int-${i.key}`}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h3 id={`int-${i.key}`} className="font-semibold">
            {i.name}
          </h3>
          <p className="text-xs text-ink-muted">
            {i.provider} · {i.auth_method} · Phase {i.phase}
          </p>
        </div>
        <ProvenanceBadge provenance={i.provenance} />
      </div>
      <p className="text-sm">
        <span className={`font-medium ${status.tone}`}>{status.label}</span>
        {i.detail && <span className="text-ink-muted">. {i.detail}</span>}
      </p>
      {i.notes && <p className="text-sm text-ink-muted">{i.notes}</p>}
      <Details title="Reads" items={i.data_sources} />
      <Details title="Permissions requested" items={i.permissions_requested} mono />
      {i.permissions_granted.length > 0 && <Details title="Permissions granted" items={i.permissions_granted} mono />}
      {i.prerequisites.length > 0 && (
        <Details title="Prerequisites" items={i.prerequisites.map((p) => `${p.kind}: ${p.text}`)} />
      )}
      {i.settings_required.length > 0 && <Details title="Settings" items={i.settings_required} mono />}
      <p className="text-xs text-ink-muted">
        Last test: {when(i.last_tested_at)}
        {i.last_success_at && ` · last success ${when(i.last_success_at)}`}
        {i.last_error && <span className="block text-fail">Last error: {i.last_error}</span>}
      </p>
      {canTest && (
        <div className="space-y-2">
          <button
            type="button"
            onClick={() => void run()}
            disabled={busy}
            className="rounded border border-line px-3 py-1.5 text-sm hover:bg-raised disabled:opacity-60"
          >
            {busy ? "Testing…" : "Run connection test"}
          </button>
          <FormError error={error} />
        </div>
      )}
    </li>
  );
}

function Details({ title, items, mono }: { title: string; items: string[]; mono?: boolean }) {
  if (!items.length) return null;
  return (
    <div className="text-sm">
      <h4 className="text-xs font-medium text-ink-muted">{title}</h4>
      <ul className={`mt-1 flex flex-wrap gap-1.5 ${mono ? "font-mono text-xs" : ""}`}>
        {items.map((item) => (
          <li key={item} className="rounded bg-raised px-1.5 py-0.5">
            {item}
          </li>
        ))}
      </ul>
    </div>
  );
}

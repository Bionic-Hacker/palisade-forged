import { useState, type FormEvent } from "react";
import { useSession } from "../auth/session";
import {
  isConnectorList,
  isHealthCheck,
  isIntegrationList,
  isIntegrationOrApproval,
  isIntegrationRecord,
  type Connector,
  type Health,
  type Integration,
  type Provenance,
} from "../lib/api/schemas";
import {
  Button,
  ButtonRow,
  Empty,
  Label,
  Loading,
  Notice,
  PageHeader,
  Section,
  SelectField,
  Status,
  TextField,
  When,
  type Tone,
} from "../ui/primitives";
import { errorText, useResource } from "./useResource";

const HEALTH: Record<Health, [Tone, string]> = {
  UNKNOWN: ["neutral", "Not checked"],
  HEALTHY: ["ok", "Healthy"],
  DEGRADED: ["warn", "Degraded"],
  DOWN: ["bad", "Down"],
};

const PROVENANCE_NOTE: Record<Provenance, string> = {
  LIVE: "Live data: counts towards posture",
  IMPORTED: "Imported files: counts towards posture",
  MANUAL: "Entered by people",
  SIMULATED: "Simulated: shown, never counted",
  DEMO: "Demo data: shown, never counted",
};

function ProvenanceLabel({ provenance }: { provenance: Provenance }) {
  return <Label tone={provenance === "LIVE" || provenance === "IMPORTED" ? "brass" : "muted"}>{provenance}</Label>;
}

function Register({ connectors, onDone }: { connectors: Connector[]; onDone: (message: string) => void }) {
  const session = useSession();
  const [key, setKey] = useState(connectors[0]?.key ?? "");
  const [name, setName] = useState("");
  const [mode, setMode] = useState<"LIVE" | "SIMULATED">("SIMULATED");
  const [baseUrl, setBaseUrl] = useState("");
  const [credential, setCredential] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const connector = connectors.find((c) => c.key === key);
  const needsAddress = mode === "LIVE" && connector?.ingestion === "pull";
  const takesCredential = mode === "LIVE" && connector && !["none", "ingest_token"].includes(connector.credential);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await session.call("/api/v1/integrations", isIntegrationRecord, {
        method: "POST",
        body: {
          connector: key,
          name: name.trim(),
          mode,
          ...(needsAddress && baseUrl ? { base_url: baseUrl.trim() } : {}),
          ...(takesCredential && credential ? { credential } : {}),
        },
      });
      setName("");
      setBaseUrl("");
      setCredential("");
      onDone(`${name.trim()} registered.`);
    } catch (failure) {
      setError(errorText(failure));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className="grid grid-cols-1 gap-4 md:grid-cols-2" onSubmit={submit}>
      {error && (
        <div className="md:col-span-2">
          <Notice tone="error">{error}</Notice>
        </div>
      )}
      <SelectField label="Tool" value={key} onChange={(e) => setKey(e.target.value)}>
        {connectors.map((c) => (
          <option key={c.key} value={c.key}>
            {c.name}
            {c.open_source ? "" : " (free, not open source)"}
          </option>
        ))}
      </SelectField>
      <TextField label="Name" required maxLength={100} placeholder={connector ? `${connector.name} lab` : ""} value={name} onChange={(e) => setName(e.target.value)} />
      <SelectField
        label="Mode"
        value={mode}
        onChange={(e) => setMode(e.target.value === "LIVE" ? "LIVE" : "SIMULATED")}
        hint={mode === "SIMULATED" ? "A stand-in for demos and training. It never touches the network; its data is labelled SIMULATED." : "A real tool. Its data counts towards posture."}
      >
        <option value="SIMULATED">Simulated</option>
        <option value="LIVE">Live</option>
      </SelectField>
      {needsAddress ? (
        <TextField
          label="Server address"
          type="url"
          required
          placeholder={`https://${connector?.key ?? "tool"}.lab${connector?.default_port ? `:${connector.default_port}` : ""}`}
          hint="The server only, no path. Changing it later destroys the stored credential."
          value={baseUrl}
          onChange={(e) => setBaseUrl(e.target.value)}
        />
      ) : (
        <div className="self-end text-xs text-ink-faint">
          {mode === "LIVE" && connector?.ingestion === "push" && "This tool sends data in. Ingest tokens arrive with ingestion in Phase 2."}
          {mode === "LIVE" && connector?.ingestion === "import" && "Results come in as exported report files."}
        </div>
      )}
      {takesCredential && (
        <TextField
          label="Credential"
          type="password"
          autoComplete="off"
          hint="Write-only: encrypted on arrival, never shown again, destroyed on disconnect."
          value={credential}
          onChange={(e) => setCredential(e.target.value)}
        />
      )}
      <div className="md:col-span-2">
        <Button variant="primary" type="submit" disabled={busy || !name.trim() || (needsAddress && !baseUrl)}>
          {busy ? "Registering…" : "Register integration"}
        </Button>
      </div>
    </form>
  );
}

function Actions({ integration, canManage, onDone }: { integration: Integration; canManage: boolean; onDone: (message: string, tone?: "success" | "info") => void }) {
  const session = useSession();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  if (!canManage || integration.status === "DISCONNECTED") return null;
  const base = `/api/v1/integrations/${integration.id}`;
  const run = async (what: () => Promise<string>) => {
    setBusy(true);
    setError(null);
    try {
      onDone(await what());
    } catch (failure) {
      setError(errorText(failure));
    } finally {
      setBusy(false);
    }
  };
  const lifecycle = (path: string, body: object, done: string) =>
    run(async () => {
      const result = await session.call(path, isIntegrationOrApproval, { method: path.endsWith("disconnect") ? "POST" : "PATCH", body });
      return "description" in result ? "Sent for approval: a second Security Engineer must agree before a live tool stops." : done;
    });
  return (
    <div className="flex flex-col gap-2">
      {error && <Notice tone="error">{error}</Notice>}
      <ButtonRow>
        {integration.status === "ACTIVE" && (
          <Button
            size="sm"
            disabled={busy}
            onClick={() =>
              void run(async () => {
                const check = await session.call(`${base}/health-check`, isHealthCheck, { method: "POST" });
                return `${integration.name}: ${HEALTH[check.outcome][1].toLowerCase()} (${check.detail}).`;
              })
            }
          >
            Check health
          </Button>
        )}
        {integration.status === "ACTIVE" ? (
          <Button size="sm" disabled={busy} onClick={() => void lifecycle(base, { status: "PAUSED" }, `${integration.name} paused.`)}>
            Pause
          </Button>
        ) : (
          <Button size="sm" disabled={busy} onClick={() => void lifecycle(base, { status: "ACTIVE" }, `${integration.name} resumed.`)}>
            Resume
          </Button>
        )}
        <Button variant="danger" size="sm" disabled={busy} onClick={() => void lifecycle(`${base}/disconnect`, {}, `${integration.name} disconnected; its credential is destroyed.`)}>
          Disconnect
        </Button>
      </ButtonRow>
    </div>
  );
}

export function Integrations() {
  const session = useSession();
  const canManage = session.can("integrations:manage");
  const [list, reload] = useResource("/api/v1/integrations", isIntegrationList);
  const [catalog] = useResource("/api/v1/integrations/connectors", isConnectorList);
  const [done, setDone] = useState<string | null>(null);
  const onDone = (message: string) => {
    setDone(message);
    reload();
  };

  return (
    <>
      <PageHeader
        crumb="06 PLATFORM / INTEGRATIONS"
        title="Integrations"
        description="The tools Palisade Forged collects from. Credentials are write-only, health checks cannot be pointed at internal addresses, and switching off a live tool needs a second engineer."
      />
      {done && <Notice tone="success">{done}</Notice>}
      <Section title="Connected" aside={list.state === "ready" ? `${list.data.items.length} registered` : undefined}>
        {list.state === "loading" && <Loading what="integrations" />}
        {list.state === "error" && <Notice tone="error">{list.message}</Notice>}
        {list.state === "ready" &&
          (list.data.items.length === 0 ? (
            <Empty>No tools registered yet.{canManage ? " Register one below, or start with a simulated one." : ""}</Empty>
          ) : (
            <div className="overflow-x-auto">
              <table>
                <thead>
                  <tr>
                    <th scope="col">Integration</th>
                    <th scope="col">Data</th>
                    <th scope="col">Health</th>
                    <th scope="col">Credential</th>
                    {canManage && <th scope="col">Actions</th>}
                  </tr>
                </thead>
                <tbody>
                  {list.data.items.map((i) => (
                    <tr key={i.id}>
                      <td>
                        <div className="flex flex-col gap-1">
                          <span>
                            {i.name} {i.status !== "ACTIVE" && <Label tone="muted">{i.status}</Label>}
                          </span>
                          <span className="text-xs text-ink-muted">{i.connector_name}</span>
                          {i.base_url && <span className="font-mono text-xs text-ink-faint">{i.base_url}</span>}
                        </div>
                      </td>
                      <td>
                        <div className="flex flex-col gap-1">
                          <ProvenanceLabel provenance={i.data_provenance} />
                          <span className="text-xs text-ink-faint">{PROVENANCE_NOTE[i.data_provenance]}</span>
                        </div>
                      </td>
                      <td>
                        <div className="flex flex-col gap-1">
                          <Status tone={HEALTH[i.health][0]}>{HEALTH[i.health][1]}</Status>
                          {i.health_detail && <span className="text-xs text-ink-faint">{i.health_detail}</span>}
                          {i.last_checked_at && <When iso={i.last_checked_at} />}
                        </div>
                      </td>
                      <td>
                        {i.credential_set ? (
                          <span className="font-mono text-xs text-ink-soft">{i.credential_fingerprint}</span>
                        ) : (
                          <span className="text-xs text-ink-faint">None stored</span>
                        )}
                      </td>
                      {canManage && (
                        <td>
                          <Actions integration={i} canManage={canManage} onDone={onDone} />
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ))}
      </Section>
      {canManage && catalog.state === "ready" && (
        <Section title="Register a tool">
          <Register connectors={catalog.data.items} onDone={onDone} />
        </Section>
      )}
      <Section title="Catalog" aside="Free tools only">
        {catalog.state === "loading" && <Loading what="the catalog" />}
        {catalog.state === "error" && <Notice tone="error">{catalog.message}</Notice>}
        {catalog.state === "ready" && (
          <div className="overflow-x-auto">
            <table>
              <thead>
                <tr>
                  <th scope="col">Tool</th>
                  <th scope="col">What it brings</th>
                  <th scope="col">How data arrives</th>
                </tr>
              </thead>
              <tbody>
                {catalog.data.items.map((c) => (
                  <tr key={c.key}>
                    <td className="whitespace-nowrap">
                      <div className="flex flex-col gap-1">
                        <span>{c.name}</span>
                        <span className="text-xs text-ink-faint">{c.open_source ? "Open source" : "Free, not open source"}</span>
                      </div>
                    </td>
                    <td className="text-ink-muted">{c.summary}</td>
                    <td className="whitespace-nowrap text-xs text-ink-soft uppercase">{c.ingestion}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Section>
    </>
  );
}

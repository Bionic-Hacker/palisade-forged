import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { useSession } from "../auth/session";
import {
  isCertificate,
  isConnectorList,
  isHealthCheck,
  isIntegrationList,
  isIntegrationOrApproval,
  isIntegrationRecord,
  isSyncResult,
  type Certificate,
  type Connector,
  type Health,
  type Integration,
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
import { PROVENANCE_NOTE, ProvenanceLabel } from "../ui/provenance";
import { errorText, useResource } from "./useResource";

// Wazuh's own vulnerability state indices: what every real indexer integration reads.
const WAZUH_VULNERABILITY_INDEX = "wazuh-states-vulnerabilities-*";

const HEALTH: Record<Health, [Tone, string]> = {
  UNKNOWN: ["neutral", "Not checked"],
  HEALTHY: ["ok", "Healthy"],
  DEGRADED: ["warn", "Degraded"],
  DOWN: ["bad", "Down"],
};

function Register({
  connectors,
  onDone,
}: {
  connectors: Connector[];
  onDone: (message: string) => void;
}) {
  const session = useSession();
  const [key, setKey] = useState(connectors[0]?.key ?? "");
  const [name, setName] = useState("");
  const [mode, setMode] = useState<"LIVE" | "SIMULATED">("SIMULATED");
  const [baseUrl, setBaseUrl] = useState("");
  const [credential, setCredential] = useState("");
  const [username, setUsername] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const connector = connectors.find((c) => c.key === key);
  const needsAddress = mode === "LIVE" && connector?.ingestion === "pull";
  const takesCredential =
    mode === "LIVE" &&
    connector &&
    !["none", "ingest_token"].includes(connector.credential);
  const takesLogin =
    takesCredential && connector?.credential === "username_password";
  const secret = takesLogin
    ? username && credential
      ? `${username}:${credential}`
      : ""
    : credential;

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
          ...(takesCredential && secret ? { credential: secret } : {}),
        },
      });
      setName("");
      setBaseUrl("");
      setCredential("");
      setUsername("");
      onDone(
        `${name.trim()} registered.${needsAddress && baseUrl.startsWith("https://") ? " Next: check its certificate, then trust it." : ""}`,
      );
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
      <SelectField
        label="Tool"
        value={key}
        onChange={(e) => setKey(e.target.value)}
      >
        {connectors.map((c) => (
          <option key={c.key} value={c.key}>
            {c.name}
            {c.open_source ? "" : " (free, not open source)"}
          </option>
        ))}
      </SelectField>
      <TextField
        label="Name"
        required
        maxLength={100}
        placeholder={connector ? `${connector.name} lab` : ""}
        value={name}
        onChange={(e) => setName(e.target.value)}
      />
      <SelectField
        label="Mode"
        value={mode}
        onChange={(e) =>
          setMode(e.target.value === "LIVE" ? "LIVE" : "SIMULATED")
        }
        hint={
          mode === "SIMULATED"
            ? "A stand-in for demos and training. It never touches the network; its data is labelled SIMULATED."
            : "A real tool. Its data counts towards posture."
        }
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
          {mode === "LIVE" &&
            connector?.ingestion === "push" &&
            "This tool sends data in. Ingest tokens arrive with push ingestion, in a later phase."}
          {mode === "LIVE" &&
            connector?.ingestion === "import" &&
            "Results come in as exported report files."}
        </div>
      )}
      {takesLogin && (
        <>
          <TextField
            label="Username"
            autoComplete="off"
            pattern="[^:]+"
            hint={
              connector?.key === "wazuh"
                ? "A read-only Wazuh API user (make wazuh creates one called palisade)."
                : connector?.key === "wazuh_indexer"
                  ? "An indexer user that can only read the alerts (make wazuh creates one called palisade)."
                  : "The tool's API user."
            }
            value={username}
            onChange={(e) => setUsername(e.target.value)}
          />
          <TextField
            label="Password"
            type="password"
            autoComplete="off"
            hint="Write-only: encrypted on arrival, never shown again, destroyed on disconnect."
            value={credential}
            onChange={(e) => setCredential(e.target.value)}
          />
        </>
      )}
      {takesCredential && !takesLogin && (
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
        <Button
          variant="primary"
          type="submit"
          disabled={busy || !name.trim() || (needsAddress && !baseUrl)}
        >
          {busy ? "Registering…" : "Register integration"}
        </Button>
      </div>
    </form>
  );
}

function CertificatePanel({
  integration,
  onDone,
}: {
  integration: Integration;
  onDone: (message: string) => void;
}) {
  const session = useSession();
  const [cert, setCert] = useState<Certificate | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const base = `/api/v1/integrations/${integration.id}/tls`;
  const run = async (what: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try {
      await what();
    } catch (failure) {
      setError(errorText(failure));
    } finally {
      setBusy(false);
    }
  };
  const read = () =>
    run(async () =>
      setCert(
        await session.call(`${base}/inspect`, isCertificate, {
          method: "POST",
        }),
      ),
    );
  return (
    <div className="flex flex-col gap-3 border border-rule bg-canvas p-3 text-[15px]">
      {error && <Notice tone="error">{error}</Notice>}
      {!cert ? (
        <ButtonRow>
          <Button size="sm" disabled={busy} onClick={() => void read()}>
            {busy ? "Reading…" : "Read the server's certificate"}
          </Button>
          {integration.tls_pin && (
            <Button
              size="sm"
              variant="danger"
              disabled={busy}
              onClick={() =>
                void run(async () => {
                  await session.call(`${base}/pin`, isIntegrationRecord, {
                    method: "DELETE",
                  });
                  onDone(
                    `${integration.name}: pin removed. Its login will not be sent until a certificate is trusted again.`,
                  );
                })
              }
            >
              Forget the pin
            </Button>
          )}
        </ButtonRow>
      ) : (
        <>
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
            <dt className="text-ink-faint">SHA-256</dt>
            <dd className="font-mono text-xs break-all text-ink">
              {cert.sha256}
            </dd>
            <dt className="text-ink-faint">Subject</dt>
            <dd>{cert.subject}</dd>
            <dt className="text-ink-faint">Issuer</dt>
            <dd>
              {cert.issuer}{" "}
              {cert.self_signed && <Label tone="muted">SELF-SIGNED</Label>}
            </dd>
            <dt className="text-ink-faint">Valid</dt>
            <dd>
              <When iso={cert.not_before} /> to <When iso={cert.not_after} />
            </dd>
            <dt className="text-ink-faint">Key</dt>
            <dd>{cert.key}</dd>
          </dl>
          {cert.matches_pin === true && (
            <Notice tone="success">This is the pinned certificate.</Notice>
          )}
          {cert.matches_pin === false && (
            <Notice tone="error">
              This is NOT the pinned certificate. If the server&apos;s
              certificate was not deliberately replaced, stop and find out why.
            </Notice>
          )}
          {cert.matches_pin !== true && (
            <>
              <p className="text-ink-muted">
                Compare this fingerprint with the one on the server itself (
                <code className="font-mono text-xs">
                  {integration.connector === "openvas" ? "make greenbone-login" : "make wazuh-login"}
                </code>{" "}
                prints it). Trust it only if every pair of characters matches: from
                then on, the stored login is sent only to a server presenting
                exactly this certificate.
              </p>
              <ButtonRow>
                <Button
                  size="sm"
                  variant="primary"
                  disabled={busy}
                  onClick={() =>
                    void run(async () => {
                      await session.call(`${base}/pin`, isIntegrationRecord, {
                        method: "PUT",
                        body: { sha256: cert.sha256 },
                      });
                      onDone(
                        `${integration.name}: certificate trusted. Check health to sign in.`,
                      );
                    })
                  }
                >
                  Trust this certificate
                </Button>
                <Button size="sm" disabled={busy} onClick={() => setCert(null)}>
                  Cancel
                </Button>
              </ButtonRow>
            </>
          )}
        </>
      )}
    </div>
  );
}

function Actions({
  integration,
  connector,
  canManage,
  onDone,
}: {
  integration: Integration;
  connector: Connector | undefined;
  canManage: boolean;
  onDone: (message: string, tone?: "success" | "info") => void;
}) {
  const session = useSession();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showCert, setShowCert] = useState(false);
  const [showLogin, setShowLogin] = useState(false);
  const takesLogin =
    integration.mode === "LIVE" &&
    connector !== undefined &&
    !["none", "ingest_token"].includes(connector.credential);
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
      const result = await session.call(path, isIntegrationOrApproval, {
        method: path.endsWith("disconnect") ? "POST" : "PATCH",
        body,
      });
      return "description" in result
        ? "Sent for approval: a second Security Engineer must agree before a live tool stops."
        : done;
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
                const check = await session.call(
                  `${base}/health-check`,
                  isHealthCheck,
                  { method: "POST" },
                );
                return `${integration.name}: ${HEALTH[check.outcome][1].toLowerCase()} (${check.detail}).`;
              })
            }
          >
            Check health
          </Button>
        )}
        {integration.status === "ACTIVE" &&
          (connector?.syncs_assets ||
            connector?.syncs_alerts ||
            connector?.syncs_scan_results) && (
            <Button
              size="sm"
              disabled={busy}
              onClick={() =>
                void run(async () => {
                  const sync = await session.call(
                    `${base}/sync`,
                    isSyncResult,
                    { method: "POST" },
                  );
                  return `${integration.name} synced (${sync.provenance}): ${sync.detail}.`;
                })
              }
            >
              {connector?.syncs_scan_results
                ? "Sync scan results"
                : connector?.syncs_vulnerabilities
                  ? "Sync alerts and vulnerabilities"
                  : connector?.syncs_alerts
                    ? "Sync alerts"
                    : "Sync assets"}
            </Button>
          )}
        {integration.mode === "LIVE" &&
          integration.base_url?.startsWith("https://") && (
            <Button
              size="sm"
              disabled={busy}
              aria-expanded={showCert}
              onClick={() => setShowCert((v) => !v)}
            >
              Certificate
            </Button>
          )}
        {takesLogin && (
          <Button
            size="sm"
            disabled={busy}
            aria-expanded={showLogin}
            onClick={() => setShowLogin((v) => !v)}
          >
            Replace login
          </Button>
        )}
        {integration.status === "ACTIVE" ? (
          <Button
            size="sm"
            disabled={busy}
            onClick={() =>
              void lifecycle(
                base,
                { status: "PAUSED" },
                `${integration.name} paused.`,
              )
            }
          >
            Pause
          </Button>
        ) : (
          <Button
            size="sm"
            disabled={busy}
            onClick={() =>
              void lifecycle(
                base,
                { status: "ACTIVE" },
                `${integration.name} resumed.`,
              )
            }
          >
            Resume
          </Button>
        )}
        <Button
          variant="danger"
          size="sm"
          disabled={busy}
          onClick={() =>
            void lifecycle(
              `${base}/disconnect`,
              {},
              `${integration.name} disconnected; its credential is destroyed.`,
            )
          }
        >
          Disconnect
        </Button>
      </ButtonRow>
      {showLogin && connector && (
        <LoginPanel
          integration={integration}
          connector={connector}
          onDone={(message) => {
            setShowLogin(false);
            onDone(message);
          }}
        />
      )}
      {showCert && (
        <CertificatePanel
          integration={integration}
          onDone={(message) => {
            setShowCert(false);
            onDone(message);
          }}
        />
      )}
    </div>
  );
}

function LoginPanel({
  integration,
  connector,
  onDone,
}: {
  integration: Integration;
  connector: Connector;
  onDone: (message: string) => void;
}) {
  const session = useSession();
  const [username, setUsername] = useState("");
  const [secret, setSecret] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const pair = connector.credential === "username_password";
  const credential = pair
    ? username && secret
      ? `${username}:${secret}`
      : ""
    : secret;
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await session.call(
        `/api/v1/integrations/${integration.id}/credential`,
        isIntegrationRecord,
        {
          method: "PUT",
          body: { credential },
        },
      );
      onDone(`${integration.name}: login replaced. Check health to try it.`);
    } catch (failure) {
      setError(errorText(failure));
    } finally {
      setBusy(false);
    }
  };
  return (
    <form
      onSubmit={(e) => void submit(e)}
      className="flex flex-col gap-3 border border-rule bg-canvas p-3 text-[15px]"
      aria-label={`Replace the login for ${integration.name}`}
    >
      {error && <Notice tone="error">{error}</Notice>}
      {pair && (
        <TextField
          label="Username"
          autoComplete="off"
          pattern="[^:]+"
          required
          value={username}
          onChange={(e) => setUsername(e.target.value)}
        />
      )}
      <TextField
        label={pair ? "Password" : "Credential"}
        type="password"
        autoComplete="off"
        required
        hint="Replaces the stored one at once; the old one is destroyed."
        value={secret}
        onChange={(e) => setSecret(e.target.value)}
      />
      <ButtonRow>
        <Button
          size="sm"
          variant="primary"
          type="submit"
          disabled={busy || !credential}
        >
          {busy ? "Saving…" : "Save login"}
        </Button>
      </ButtonRow>
    </form>
  );
}

function Trust({ integration }: { integration: Integration }) {
  if (integration.mode !== "LIVE" || !integration.base_url) return null;
  if (!integration.base_url.startsWith("https://"))
    return (
      <span className="text-xs text-sev-high">
        Plain http: no login is sent
      </span>
    );
  if (integration.tls_pin)
    return (
      <span className="text-xs text-ink-faint" title={integration.tls_pin}>
        Certificate pinned{" "}
        <span className="font-mono">{integration.tls_pin.slice(0, 11)}…</span>
      </span>
    );
  if (integration.verify_tls)
    return (
      <span className="text-xs text-ink-faint">
        Certificate checked by a public CA
      </span>
    );
  return (
    <span className="text-xs text-sev-high">
      Certificate not trusted: no login is sent
    </span>
  );
}

export function Integrations() {
  const session = useSession();
  const canManage = session.can("integrations:manage");
  const [list, reload] = useResource("/api/v1/integrations", isIntegrationList);
  const [catalog] = useResource(
    "/api/v1/integrations/connectors",
    isConnectorList,
  );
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
      <Section
        title="Connected"
        aside={
          list.state === "ready"
            ? `${list.data.items.length} registered`
            : undefined
        }
      >
        {list.state === "loading" && <Loading what="integrations" />}
        {list.state === "error" && <Notice tone="error">{list.message}</Notice>}
        {list.state === "ready" &&
          (list.data.items.length === 0 ? (
            <Empty>
              No tools registered yet.
              {canManage
                ? " Register one below, or start with a simulated one."
                : ""}
            </Empty>
          ) : (
            <div className="overflow-x-auto">
              <table>
                <thead>
                  <tr>
                    <th scope="col">Integration</th>
                    <th scope="col">Data</th>
                    <th scope="col">Health</th>
                    <th scope="col">Access</th>
                    {canManage && <th scope="col">Actions</th>}
                  </tr>
                </thead>
                <tbody>
                  {list.data.items.map((i) => (
                    <tr key={i.id}>
                      <td>
                        <div className="flex flex-col gap-1">
                          <span>
                            {i.name}{" "}
                            {i.status !== "ACTIVE" && (
                              <Label tone="muted">{i.status}</Label>
                            )}
                          </span>
                          <span className="text-xs text-ink-muted">
                            {i.connector_name}
                          </span>
                          {i.base_url && (
                            <span className="font-mono text-xs text-ink-faint">
                              {i.base_url}
                            </span>
                          )}
                        </div>
                      </td>
                      <td>
                        <div className="flex flex-col gap-1">
                          <ProvenanceLabel provenance={i.data_provenance} />
                          <span className="text-xs text-ink-faint">
                            {PROVENANCE_NOTE[i.data_provenance]}
                          </span>
                        </div>
                      </td>
                      <td>
                        <div className="flex flex-col gap-1">
                          <Status tone={HEALTH[i.health][0]}>
                            {HEALTH[i.health][1]}
                          </Status>
                          {i.health_detail && (
                            <span className="text-xs text-ink-faint">
                              {i.health_detail}
                            </span>
                          )}
                          {i.last_checked_at && (
                            <When iso={i.last_checked_at} />
                          )}
                        </div>
                      </td>
                      <td>
                        <div className="flex flex-col gap-1">
                          {i.credential_set ? (
                            <span className="font-mono text-xs text-ink-soft">
                              {i.credential_fingerprint}
                            </span>
                          ) : (
                            <span className="text-xs text-ink-faint">
                              None stored
                            </span>
                          )}
                          <Trust integration={i} />
                          {i.vulnerability_index &&
                            i.vulnerability_index !==
                              WAZUH_VULNERABILITY_INDEX && (
                              <span className="text-xs text-ink-faint">
                                Reads vulnerabilities from{" "}
                                <code>{i.vulnerability_index}</code>
                              </span>
                            )}
                          {i.sync_detail && (
                            <span className="text-xs text-ink-faint">
                              Last sync: {i.sync_detail}{" "}
                              {i.last_synced_at && (
                                <When iso={i.last_synced_at} />
                              )}
                            </span>
                          )}
                        </div>
                      </td>
                      {canManage && (
                        <td>
                          <Actions
                            integration={i}
                            connector={
                              catalog.state === "ready"
                                ? catalog.data.items.find(
                                    (c) => c.key === i.connector,
                                  )
                                : undefined
                            }
                            canManage={canManage}
                            onDone={onDone}
                          />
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
      {!canManage && (
        <Notice tone="info">
          Registering, syncing and changing tools needs the{" "}
          <strong>Security Engineer</strong> role. Your role can see them but
          not change them: separation of duties keeps granting access and
          connecting tools in different hands.
          {session.can("users:manage") && (
            <>
              {" "}
              As an administrator, you can give someone that role in{" "}
              <Link to="/administration" className="text-brass underline">
                Administration
              </Link>
              .
            </>
          )}
        </Notice>
      )}
      <Section title="Catalog" aside="Free tools only">
        {catalog.state === "loading" && <Loading what="the catalog" />}
        {catalog.state === "error" && (
          <Notice tone="error">{catalog.message}</Notice>
        )}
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
                        <span className="text-xs text-ink-faint">
                          {c.open_source
                            ? "Open source"
                            : "Free, not open source"}
                        </span>
                      </div>
                    </td>
                    <td className="text-ink-muted">{c.summary}</td>
                    <td className="whitespace-nowrap text-xs text-ink-soft uppercase">
                      {c.ingestion}
                    </td>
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

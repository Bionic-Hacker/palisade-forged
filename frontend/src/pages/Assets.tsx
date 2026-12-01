import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useSession } from "../auth/session";
import {
  isAssetPage,
  isAssetRecord,
  type Asset,
  type AssetCounts,
} from "../lib/api/schemas";
import {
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
import { ProvenanceLabel } from "../ui/provenance";
import { errorText, useResource } from "./useResource";

const AGENT: Record<string, [Tone, string]> = {
  active: ["ok", "Active"],
  disconnected: ["bad", "Disconnected"],
  never_connected: ["warn", "Never connected"],
  pending: ["warn", "Pending"],
};

function agentStatus(status: string): [Tone, string] {
  return AGENT[status] ?? ["neutral", status.replace(/_/g, " ")];
}

function Counts({ counts }: { counts: AssetCounts }) {
  const tiles: [string, number, string][] = [
    ["Hosts", counts.total, "reported by a connected tool"],
    ["Active", counts.active, "agent checking in"],
    ["Disconnected", counts.disconnected, "agent has gone quiet"],
    ["Never connected", counts.never_connected, "registered, never seen"],
    ["Removed", counts.removed, "no longer reported, kept for history"],
  ];
  return (
    <dl className="grid grid-cols-2 gap-px border border-rule bg-rule sm:grid-cols-5">
      {tiles.map(([label, value, note]) => (
        <div key={label} className="bg-panel px-4 py-3">
          <dt className="font-mono text-[10px] tracking-[0.08em] text-ink-faint uppercase">
            {label}
          </dt>
          <dd className="mt-1 font-mono text-xl text-ink">{value}</dd>
          <dd className="text-xs text-ink-faint">{note}</dd>
        </div>
      ))}
    </dl>
  );
}

function VulnerabilityCell({ asset }: { asset: Asset }) {
  const v = asset.open_vulnerabilities;
  if (!v || v.total === 0)
    return <span className="text-xs text-ink-faint">None</span>;
  const worst: [string, number, string][] = [
    ["critical", v.critical, "text-sev-critical"],
    ["high", v.high, "text-sev-high"],
  ];
  return (
    <Link
      to={`/vulnerabilities?asset=${encodeURIComponent(asset.id)}`}
      className="flex flex-col gap-0.5 hover:text-brass"
      aria-label={`${v.total} open vulnerabilities on ${asset.hostname}`}
    >
      <span className="font-mono">{v.total}</span>
      <span className="font-mono text-[10px] tracking-[0.08em] uppercase">
        {worst
          .filter(([, n]) => n > 0)
          .map(([label, n, tone]) => (
            <span key={label} className={`${tone} mr-2`}>
              {n} {label}
            </span>
          ))}
      </span>
    </Link>
  );
}

const EXPOSURE_LABEL = {
  unknown: "Not set (counted as exposed)",
  exposed: "Internet-facing",
  internal: "Internal only",
} as const;

/** Is the host reachable from the internet? BOD 26-04's first question (ADR-0013). */
function ExposureCell({
  asset,
  canSet,
  onChanged,
}: {
  asset: Asset;
  canSet: boolean;
  onChanged: () => void;
}) {
  const session = useSession();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const set = async (exposure: string) => {
    setBusy(true);
    setError(null);
    try {
      await session.call(`/api/v1/assets/${asset.id}/exposure`, isAssetRecord, {
        method: "PUT",
        body: { exposure },
      });
      onChanged();
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };
  const label = EXPOSURE_LABEL[asset.exposure];
  return (
    <div className="flex flex-col gap-1">
      {canSet && !asset.removed_at ? (
        <select
          aria-label={`Internet exposure of ${asset.hostname}`}
          className="border border-rule-strong bg-canvas px-1 py-0.5 text-xs"
          value={asset.exposure}
          disabled={busy}
          onChange={(e) => void set(e.target.value)}
        >
          {asset.exposure === "unknown" && (
            <option value="unknown" disabled>
              {label}
            </option>
          )}
          <option value="exposed">{EXPOSURE_LABEL.exposed}</option>
          <option value="internal">{EXPOSURE_LABEL.internal}</option>
        </select>
      ) : (
        <span
          className={
            asset.exposure === "unknown" ? "text-xs text-ink-faint" : "text-sm"
          }
        >
          {label}
        </span>
      )}
      {asset.exposure_set_by && (
        <span className="text-xs text-ink-faint">
          by {asset.exposure_set_by}
        </span>
      )}
      {error && (
        <span role="alert" className="text-xs text-sev-critical">
          {error}
        </span>
      )}
    </div>
  );
}

function os(asset: Asset): string {
  if (!asset.os_name) return "Unknown";
  return asset.os_version
    ? `${asset.os_name} ${asset.os_version}`
    : asset.os_name;
}

export function Assets() {
  const session = useSession();
  // A link from elsewhere (a detection's host) arrives as ?q=<host>.
  const [linked] = useSearchParams();
  const [q, setQ] = useState(linked.get("q") ?? "");
  const [search, setSearch] = useState(linked.get("q")?.trim() ?? "");
  const [status, setStatus] = useState("");
  const [provenance, setProvenance] = useState("");
  const [removed, setRemoved] = useState(false);
  // Search as the person pauses typing, not on every key.
  useEffect(() => {
    const timer = setTimeout(() => setSearch(q.trim()), 300);
    return () => clearTimeout(timer);
  }, [q]);
  const params = new URLSearchParams();
  if (search) params.set("q", search);
  if (status) params.set("status", status);
  if (provenance) params.set("provenance", provenance);
  if (removed) params.set("include_removed", "true");
  const query = params.toString();
  const [page, reload] = useResource(
    `/api/v1/assets${query ? `?${query}` : ""}`,
    isAssetPage,
  );
  const canSetExposure = session.can("assets:manage");
  const filtered = Boolean(query);
  const showVulns = session.can("vulnerabilities:read");

  return (
    <>
      <PageHeader
        crumb="02 EXPOSURE / ASSETS"
        title="Assets"
        description="Every host a connected tool reports, with where the record came from. Hosts a tool stops reporting are marked removed, never deleted."
      />
      {page.state === "ready" && <Counts counts={page.data.counts} />}
      <Section
        title="Inventory"
        aside={
          page.state === "ready"
            ? `${page.data.total} shown${page.data.total > page.data.items.length ? `, first ${page.data.items.length}` : ""}`
            : undefined
        }
      >
        <div className="mb-4 grid grid-cols-1 gap-3 md:grid-cols-4">
          <TextField
            label="Search"
            placeholder="Host name, address or OS"
            maxLength={100}
            value={q}
            onChange={(e) => setQ(e.target.value)}
          />
          <SelectField
            label="Agent status"
            value={status}
            onChange={(e) => setStatus(e.target.value)}
          >
            <option value="">Any</option>
            <option value="active">Active</option>
            <option value="disconnected">Disconnected</option>
            <option value="never_connected">Never connected</option>
            <option value="pending">Pending</option>
          </SelectField>
          <SelectField
            label="Source"
            value={provenance}
            onChange={(e) => setProvenance(e.target.value)}
          >
            <option value="">Any</option>
            <option value="LIVE">Live tools</option>
            <option value="SIMULATED">Simulated</option>
          </SelectField>
          <label className="flex items-center gap-2 self-end pb-2 text-[13px] text-ink-muted">
            <input
              type="checkbox"
              checked={removed}
              onChange={(e) => setRemoved(e.target.checked)}
            />
            Include removed hosts
          </label>
        </div>
        {page.state === "loading" && <Loading what="assets" />}
        {page.state === "error" && <Notice tone="error">{page.message}</Notice>}
        {page.state === "ready" &&
          (page.data.items.length === 0 ? (
            <Empty>
              {filtered ? (
                "No hosts match these filters."
              ) : (
                <>
                  No assets yet. Connect Wazuh and press{" "}
                  <strong>Sync assets</strong>
                  {session.can("integrations:read") ? (
                    <>
                      {" "}
                      on the{" "}
                      <Link to="/integrations" className="text-brass underline">
                        Integrations
                      </Link>{" "}
                      page.
                    </>
                  ) : (
                    "."
                  )}
                </>
              )}
            </Empty>
          ) : (
            <div className="overflow-x-auto">
              <table>
                <thead>
                  <tr>
                    <th scope="col">Host</th>
                    <th scope="col">Operating system</th>
                    <th scope="col">Agent</th>
                    <th scope="col">Last seen</th>
                    <th scope="col">Groups</th>
                    <th scope="col">Internet exposure</th>
                    {showVulns && <th scope="col">Open vulnerabilities</th>}
                    <th scope="col">Source</th>
                  </tr>
                </thead>
                <tbody>
                  {page.data.items.map((a) => {
                    const [tone, label] = agentStatus(a.agent_status);
                    return (
                      <tr
                        key={a.id}
                        className={a.removed_at ? "opacity-60" : undefined}
                      >
                        <td>
                          <div className="flex flex-col gap-1">
                            <span>
                              {a.hostname}{" "}
                              {a.removed_at && (
                                <Label tone="muted">REMOVED</Label>
                              )}
                            </span>
                            <span className="font-mono text-xs text-ink-faint">
                              {a.ip_address ?? "no address"}
                            </span>
                          </div>
                        </td>
                        <td className="text-ink-muted">{os(a)}</td>
                        <td>
                          <div className="flex flex-col gap-1">
                            <Status tone={tone}>{label}</Status>
                            {a.agent_version && (
                              <span className="text-xs text-ink-faint">
                                {a.agent_version}
                              </span>
                            )}
                          </div>
                        </td>
                        <td>
                          {a.last_seen_at || a.agent_status !== "active" ? (
                            <When iso={a.last_seen_at} />
                          ) : (
                            // Wazuh's manager reports no keep-alive: it is the server itself.
                            <span className="text-xs text-ink-faint">
                              Continuously
                            </span>
                          )}
                        </td>
                        <td className="text-xs text-ink-muted">
                          {a.groups.join(", ") || "None"}
                        </td>
                        <td>
                          <ExposureCell
                            asset={a}
                            canSet={canSetExposure}
                            onChanged={reload}
                          />
                        </td>
                        {showVulns && (
                          <td>
                            <VulnerabilityCell asset={a} />
                          </td>
                        )}
                        <td>
                          <div className="flex flex-col gap-1">
                            <ProvenanceLabel provenance={a.provenance} />
                            <span className="text-xs text-ink-faint">
                              {a.integration_name} · agent {a.source_ref}
                            </span>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ))}
      </Section>
    </>
  );
}

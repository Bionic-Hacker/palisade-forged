import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { useSession } from "../auth/session";
import {
  isDetectionPage,
  type Detection,
  type Severity,
} from "../lib/api/schemas";
import {
  Empty,
  Label,
  Loading,
  Notice,
  PageHeader,
  Section,
  SelectField,
  TextField,
  When,
} from "../ui/primitives";
import { ProvenanceLabel } from "../ui/provenance";
import { useResource } from "./useResource";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
const SEVERITY_STYLE: Record<Severity, string> = {
  critical: "border-sev-critical text-sev-critical",
  high: "border-sev-high text-sev-high",
  medium: "border-sev-medium text-sev-medium",
  low: "border-rule-strong text-ink-muted",
};

function SeverityBadge({
  severity,
  level,
}: {
  severity: Severity;
  level?: number;
}) {
  return (
    <span
      className={`inline-flex items-center gap-1 border px-1.5 py-0.5 font-mono text-[10px] tracking-[0.08em] uppercase ${SEVERITY_STYLE[severity]}`}
    >
      {severity}
      {level !== undefined && <span className="text-ink-faint">L{level}</span>}
    </span>
  );
}

function technique(id: string) {
  // MITRE's own page for the technique: T1110.001 -> /techniques/T1110/001/
  const path = id.replace(".", "/");
  return (
    <a
      key={id}
      href={`https://attack.mitre.org/techniques/${path}/`}
      target="_blank"
      rel="noreferrer noopener"
      className="font-mono text-xs text-brass underline"
    >
      {id}
    </a>
  );
}

function Row({
  d,
  open,
  onToggle,
}: {
  d: Detection;
  open: boolean;
  onToggle: () => void;
}) {
  return (
    <>
      <tr>
        <td className="whitespace-nowrap">
          <When iso={d.detected_at} />
        </td>
        <td>
          <SeverityBadge severity={d.severity} level={d.rule_level} />
        </td>
        <td>
          <button
            type="button"
            className="text-left hover:text-brass"
            aria-expanded={open}
            onClick={onToggle}
          >
            {d.title}
          </button>
          <div className="font-mono text-xs text-ink-faint">
            rule {d.rule_id}
          </div>
        </td>
        <td>
          {d.host_name ?? "Unknown"}
          {d.asset_id ? (
            <div className="text-xs text-ink-faint">
              <Link
                to={`/assets?q=${encodeURIComponent(d.host_name ?? "")}`}
                className="underline"
              >
                in Assets
              </Link>
            </div>
          ) : (
            <div className="text-xs text-ink-faint">not in Assets</div>
          )}
        </td>
        <td>
          <div className="flex flex-wrap gap-1">
            {d.mitre_techniques.length ? (
              d.mitre_techniques.map(technique)
            ) : (
              <span className="text-xs text-ink-faint">None</span>
            )}
          </div>
          {d.mitre_tactics.length > 0 && (
            <div className="text-xs text-ink-faint">
              {d.mitre_tactics.join(", ")}
            </div>
          )}
        </td>
        <td>
          <div className="flex flex-col gap-1">
            <ProvenanceLabel provenance={d.provenance} />
            <span className="text-xs text-ink-faint">{d.integration_name}</span>
          </div>
        </td>
      </tr>
      {open && (
        <tr>
          <td colSpan={6} className="bg-canvas">
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-[13px]">
              <dt className="text-ink-faint">Groups</dt>
              <dd>{d.rule_groups.join(", ") || "None"}</dd>
              <dt className="text-ink-faint">Host</dt>
              <dd>
                {d.host_name ?? "Unknown"}{" "}
                {d.host_ip && (
                  <span className="font-mono text-xs">{d.host_ip}</span>
                )}{" "}
                {d.agent_id && (
                  <span className="text-xs text-ink-faint">
                    agent {d.agent_id}
                  </span>
                )}
              </dd>
              <dt className="text-ink-faint">Location</dt>
              <dd className="font-mono text-xs">{d.location ?? "Unknown"}</dd>
              <dt className="text-ink-faint">Alert ID</dt>
              <dd className="font-mono text-xs">{d.source_ref}</dd>
              <dt className="text-ink-faint">Log</dt>
              <dd>
                {/* Shown as text, never as markup: it came from the monitored host. */}
                <pre className="max-h-40 overflow-auto font-mono text-xs break-all whitespace-pre-wrap text-ink-muted">
                  {d.full_log ?? "None"}
                </pre>
              </dd>
            </dl>
          </td>
        </tr>
      )}
    </>
  );
}

export function Detections() {
  const session = useSession();
  const [q, setQ] = useState("");
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("");
  const [since, setSince] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  useEffect(() => {
    const timer = setTimeout(() => setSearch(q.trim()), 300);
    return () => clearTimeout(timer);
  }, [q]);
  const params = new URLSearchParams();
  if (search) params.set("q", search);
  if (severity === "critical_high") {
    params.append("severity", "critical");
    params.append("severity", "high");
  } else if (severity) params.set("severity", severity);
  if (since) params.set("since_hours", since);
  const query = params.toString();
  const [page] = useResource(
    `/api/v1/detections${query ? `?${query}` : ""}`,
    isDetectionPage,
  );

  return (
    <>
      <PageHeader
        crumb="01 DETECT & RESPOND / DETECTIONS"
        title="Detections"
        description="Alerts raised by connected tools, kept exactly as the tool raised them. Synced every few minutes."
      />
      {page.state === "ready" && (
        <dl
          className="grid grid-cols-2 gap-px border border-rule bg-rule sm:grid-cols-4"
          aria-label="Last 24 hours"
        >
          {SEVERITIES.map((s) => (
            <div key={s} className="bg-panel px-4 py-3">
              <dt className="font-mono text-[10px] tracking-[0.08em] text-ink-faint uppercase">
                {s} · 24 h
              </dt>
              <dd className="mt-1 font-mono text-xl text-ink">
                {page.data.last_24_hours[s]}
              </dd>
            </div>
          ))}
        </dl>
      )}
      <Section
        title="Alerts"
        aside={
          page.state === "ready"
            ? `${page.data.total} shown${page.data.total > page.data.items.length ? `, newest ${page.data.items.length}` : ""}`
            : undefined
        }
      >
        <div className="mb-4 grid grid-cols-1 gap-3 md:grid-cols-3">
          <TextField
            label="Search"
            placeholder="Rule, host, address or rule ID"
            maxLength={100}
            value={q}
            onChange={(e) => setQ(e.target.value)}
          />
          <SelectField
            label="Severity"
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
          >
            <option value="">Any</option>
            <option value="critical_high">Critical and high</option>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {s.charAt(0).toUpperCase() + s.slice(1)}
              </option>
            ))}
          </SelectField>
          <SelectField
            label="When"
            value={since}
            onChange={(e) => setSince(e.target.value)}
          >
            <option value="">Any time</option>
            <option value="1">Last hour</option>
            <option value="24">Last 24 hours</option>
            <option value="168">Last 7 days</option>
          </SelectField>
        </div>
        {page.state === "loading" && <Loading what="detections" />}
        {page.state === "error" && <Notice tone="error">{page.message}</Notice>}
        {page.state === "ready" &&
          (page.data.items.length === 0 ? (
            <Empty>
              {query ? (
                "No alerts match these filters."
              ) : (
                <>
                  No detections yet. Connect the Wazuh indexer and its alerts
                  arrive within minutes
                  {session.can("integrations:read") ? (
                    <>
                      {" "}
                      (
                      <Link to="/integrations" className="text-brass underline">
                        Integrations
                      </Link>
                      ).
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
                    <th scope="col">When</th>
                    <th scope="col">Severity</th>
                    <th scope="col">Alert</th>
                    <th scope="col">Host</th>
                    <th scope="col">MITRE ATT&amp;CK</th>
                    <th scope="col">Source</th>
                  </tr>
                </thead>
                <tbody>
                  {page.data.items.map((d) => (
                    <Row
                      key={d.id}
                      d={d}
                      open={open === d.id}
                      onToggle={() => setOpen(open === d.id ? null : d.id)}
                    />
                  ))}
                </tbody>
              </table>
            </div>
          ))}
      </Section>
      <p className="text-xs text-ink-faint">
        <Label tone="muted">NOTE</Label> Severity follows Wazuh&apos;s own
        bands: level 15+ critical, 12–14 high, 7–11 medium, below 7 low.
      </p>
    </>
  );
}

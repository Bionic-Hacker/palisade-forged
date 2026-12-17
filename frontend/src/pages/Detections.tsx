import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { useSession } from "../auth/session";
import { isDetectionPage, type Detection } from "../lib/api/schemas";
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
  Figures,
} from "../ui/primitives";
import { ProvenanceLabel } from "../ui/provenance";
import { SEVERITIES, SeverityBadge } from "../ui/severity";
import {
  ColumnMenu,
  ExportButton,
  Pager,
  TableTools,
  useColumns,
  usePaging,
  type ColumnChoice,
} from "../ui/table";
import { useResource } from "./useResource";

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
  shows,
  width,
}: {
  d: Detection;
  open: boolean;
  onToggle: () => void;
  shows: (key: string) => boolean;
  /** How many columns show, for the expanded row to span. */
  width: number;
}) {
  return (
    <>
      <tr>
        {shows("when") && (
          <td className="whitespace-nowrap">
            <When iso={d.detected_at} />
          </td>
        )}
        {shows("severity") && (
          <td>
            <SeverityBadge severity={d.severity} detail={`L${d.rule_level}`} />
          </td>
        )}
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
        {shows("host") && (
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
        )}
        {shows("mitre") && (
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
        )}
        {shows("source") && (
          <td>
            <div className="flex flex-col gap-1">
              <ProvenanceLabel provenance={d.provenance} />
              <span className="text-xs text-ink-faint">
                {d.integration_name}
              </span>
            </div>
          </td>
        )}
      </tr>
      {open && (
        <tr>
          <td colSpan={width} className="bg-canvas">
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-[15px]">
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
  const paging = usePaging(query);
  const columns = useColumns();
  const shows = columns.shows;
  const optional: ColumnChoice[] = [
    { key: "when", label: "When" },
    { key: "severity", label: "Severity" },
    { key: "host", label: "Host" },
    { key: "mitre", label: "MITRE ATT&CK" },
    { key: "source", label: "Source" },
  ];
  const width = 1 + optional.filter((c) => shows(c.key)).length;
  const [page] = useResource(
    `/api/v1/detections?${paging.params(new URLSearchParams(params)).toString()}`,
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
        <Figures
          label="Last 24 hours"
          items={SEVERITIES.map((sev) => ({
            label: `${sev} · 24 h`,
            value: page.data.last_24_hours[sev],
            tone:
              page.data.last_24_hours[sev] === 0
                ? "neutral"
                : sev === "critical" || sev === "high"
                  ? "bad"
                  : sev === "medium"
                    ? "warn"
                    : "neutral",
          }))}
        />
      )}
      <Section
        title="Alerts"
        aside={
          page.state === "ready"
            ? `${page.data.total} alert${page.data.total === 1 ? "" : "s"}, newest first`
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
            <>
              <TableTools>
                <ColumnMenu columns={columns} choices={optional} />
                <ExportButton
                  filename="detections.csv"
                  build={() => {
                    const cols: [
                      string,
                      string,
                      (d: Detection) => string | number | null,
                    ][] = [
                      ["when", "Detected at", (d) => d.detected_at],
                      ["severity", "Severity", (d) => d.severity],
                      ["severity", "Rule level", (d) => d.rule_level],
                      ["alert", "Alert", (d) => d.title],
                      ["alert", "Rule ID", (d) => d.rule_id],
                      ["host", "Host", (d) => d.host_name],
                      ["host", "Address", (d) => d.host_ip],
                      [
                        "mitre",
                        "MITRE techniques",
                        (d) => d.mitre_techniques.join("; "),
                      ],
                      [
                        "mitre",
                        "MITRE tactics",
                        (d) => d.mitre_tactics.join("; "),
                      ],
                      [
                        "source",
                        "Source",
                        (d) => `${d.provenance} · ${d.integration_name}`,
                      ],
                    ];
                    const shown = cols.filter(
                      ([key]) => key === "alert" || shows(key),
                    );
                    return {
                      header: shown.map(([, label]) => label),
                      rows: page.data.items.map((d) =>
                        shown.map(([, , value]) => value(d)),
                      ),
                    };
                  }}
                />
              </TableTools>
              <div className="overflow-x-auto">
                <table>
                  <thead>
                    <tr>
                      {shows("when") && <th scope="col">When</th>}
                      {shows("severity") && <th scope="col">Severity</th>}
                      <th scope="col">Alert</th>
                      {shows("host") && <th scope="col">Host</th>}
                      {shows("mitre") && <th scope="col">MITRE ATT&amp;CK</th>}
                      {shows("source") && <th scope="col">Source</th>}
                    </tr>
                  </thead>
                  <tbody>
                    {page.data.items.map((d) => (
                      <Row
                        key={d.id}
                        d={d}
                        open={open === d.id}
                        onToggle={() => setOpen(open === d.id ? null : d.id)}
                        shows={shows}
                        width={width}
                      />
                    ))}
                  </tbody>
                </table>
              </div>
              <Pager
                paging={paging}
                total={page.data.total}
                shown={page.data.items.length}
                label="Alerts"
              />
            </>
          ))}
      </Section>
      <p className="text-xs text-ink-faint">
        <Label tone="muted">NOTE</Label> Severity follows Wazuh&apos;s own
        bands: level 15+ critical, 12–14 high, 7–11 medium, below 7 low.
      </p>
    </>
  );
}

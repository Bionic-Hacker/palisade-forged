import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useSession } from "../auth/session";
import {
  isApprovalRecord,
  isIntelStatus,
  isPackageGroupPage,
  isVulnerabilityDetail,
  isVulnerabilityPage,
  TIERS,
  type IntelFeed,
  type OpenCounts,
  type PackageGroup,
  type Vulnerability,
} from "../lib/api/schemas";
import {
  Button,
  Empty,
  Label,
  Loading,
  Notice,
  PageHeader,
  Section,
  SelectField,
  TextAreaField,
  TextField,
  When,
  Figures,
  type Figure,
  type FigureTone,
} from "../ui/primitives";
import { ProvenanceLabel } from "../ui/provenance";
import { Deadline, Exploitation, TIER_LABELS } from "../ui/deadline";
import { SEVERITIES, SeverityBadge, severityForScore } from "../ui/severity";
import {
  ColumnMenu,
  ExportButton,
  Pager,
  TableTools,
  useColumns,
  usePaging,
  type ColumnChoice,
} from "../ui/table";
import { FedrampEvaluation } from "./FedrampEvaluation";
import { errorText, useResource } from "./useResource";

type View = "package" | "host";

function Tiles({ open }: { open: OpenCounts }) {
  // Deadlines first (BOD 26-04, ADR-0013), then the tool's severities. Red marks risk that is
  // present, yellow what comes due soon, green a count that is good at zero.
  const risk = (n: number): FigureTone => (n > 0 ? "bad" : "good");
  const items: Figure[] = [
    { label: "overdue", value: open.overdue, tone: risk(open.overdue) },
    {
      label: "forensic triage",
      value: open.forensic_triage,
      tone: risk(open.forensic_triage),
    },
    {
      label: "due · 7 days",
      value: open.due_within_7_days,
      tone: open.due_within_7_days > 0 ? "warn" : "good",
    },
    { label: "in CISA KEV", value: open.in_kev, tone: risk(open.in_kev) },
    { label: "risk accepted", value: open.excepted },
    { label: "critical", value: open.critical, tone: risk(open.critical) },
    { label: "high", value: open.high, tone: risk(open.high) },
    { label: "new · 7 days", value: open.opened_last_7_days },
  ];
  return <Figures label="Open vulnerabilities" items={items} />;
}

function nvd(cve: string) {
  return (
    <a
      key={cve}
      href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}`}
      target="_blank"
      rel="noreferrer noopener"
      className="font-mono text-xs whitespace-nowrap text-brass underline"
    >
      {cve}
    </a>
  );
}

function Remediation({
  condition,
  fixed,
}: {
  condition: string | null;
  fixed: string | null;
}) {
  if (fixed) {
    return (
      <span>
        Upgrade to <span className="font-mono text-xs text-ink">{fixed}</span>
      </span>
    );
  }
  return (
    <span className="text-ink-faint">
      {condition ?? "No fix named by the tool"}
    </span>
  );
}

function PackageRows({
  groups,
  onPick,
}: {
  groups: PackageGroup[];
  onPick: (g: PackageGroup) => void;
}) {
  return (
    <table>
      <thead>
        <tr>
          <th scope="col">Deadline</th>
          <th scope="col">Worst</th>
          <th scope="col">Package or test</th>
          <th scope="col">Remediation</th>
          <th scope="col">CVEs</th>
          <th scope="col">Hosts</th>
        </tr>
      </thead>
      <tbody>
        {groups.map((g) => (
          <tr
            key={`${g.kind ?? "package_vulnerability"}|${g.nvt_oid ?? g.package_name}|${g.condition ?? ""}`}
          >
            <td>
              <Deadline
                tier={g.most_urgent_tier}
                due={g.earliest_due_at}
                triage={g.forensic_triage > 0}
              />
            </td>
            <td>
              <SeverityBadge
                severity={g.worst_severity ?? severityForScore(g.max_score)}
                detail={
                  g.max_score !== null ? g.max_score.toFixed(1) : undefined
                }
              />
            </td>
            <td>
              <button
                type="button"
                className="text-left hover:text-brass"
                onClick={() => onPick(g)}
                aria-label={`Show each finding for ${g.package_name}`}
              >
                {g.package_name}
              </button>
              {g.kind !== "package_vulnerability" ? (
                <div className="flex flex-wrap items-center gap-1 text-xs text-ink-faint">
                  <Label tone="muted">NETWORK</Label>
                  {g.kind === "network_weakness" && (
                    <Label tone="muted">NO CVE</Label>
                  )}
                  <span className="font-mono">
                    {g.versions.join(", ") || "host-level"}
                  </span>
                </div>
              ) : (
                <div className="font-mono text-xs text-ink-faint">
                  {g.versions.join(", ") || "version unknown"}
                </div>
              )}
            </td>
            <td className="text-sm">
              <Remediation condition={g.condition} fixed={g.fixed_version} />
            </td>
            <td>
              <div className="flex flex-wrap items-center gap-1">
                {g.kev && <Exploitation kev epss={null} />}
                {g.cves.slice(0, 4).map(nvd)}
                {g.cve_count === 0 && (
                  <span className="text-xs text-ink-faint">None</span>
                )}
              </div>
              {g.cve_count > 4 && (
                <div className="text-xs text-ink-faint">
                  and {g.cve_count - 4} more
                </div>
              )}
            </td>
            <td>
              <span className="font-mono">{g.host_count}</span>
              <span className="text-xs text-ink-faint">
                {" "}
                · {g.finding_count}{" "}
                {g.finding_count === 1 ? "finding" : "findings"}
              </span>
              <div className="text-xs text-ink-faint">
                {g.hosts.slice(0, 3).join(", ")}
                {g.host_count > 3 ? ", …" : ""}
              </div>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function History({ id }: { id: string }) {
  const [detail] = useResource(
    `/api/v1/vulnerabilities/${id}`,
    isVulnerabilityDetail,
  );
  if (detail.state === "loading")
    return <span className="text-ink-faint">Loading…</span>;
  if (detail.state === "error") return <span>{detail.message}</span>;
  return (
    <ol className="flex flex-col gap-0.5">
      {detail.data.events.map((e, n) => (
        <li key={n}>
          <span className="font-mono text-xs uppercase">{e.kind}</span>{" "}
          <When iso={e.at} />
        </li>
      ))}
    </ol>
  );
}

/** A risk exception in force, or the form to ask for one (ADR-0014). */
function RiskAcceptance({ v }: { v: Vulnerability }) {
  const session = useSession();
  const limit = v.kev ? 14 : 90;
  const [reason, setReason] = useState("");
  const [days, setDays] = useState(String(Math.min(30, limit)));
  const [busy, setBusy] = useState(false);
  const [sent, setSent] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const e = v.exception;
  if (e)
    return (
      <div className="mt-3 border-t border-rule pt-3 text-[15px]">
        <p>
          <Label tone="muted">RISK ACCEPTED</Label> until{" "}
          <When iso={e.expires_at} /> ({e.days} days), asked for by{" "}
          {e.requested_by} and approved by {e.approved_by}. The deadline stands:
          when the exception ends it applies again.
        </p>
        <p className="mt-1 text-ink-faint">Reason: “{e.reason}”</p>
      </div>
    );
  if (
    v.status === "resolved" ||
    v.forensic_triage ||
    !session.can("exceptions:request")
  )
    return v.forensic_triage && v.status !== "resolved" ? (
      <p className="mt-3 border-t border-rule pt-3 text-xs text-ink-faint">
        No risk exception is possible: an exploited CVE giving total control is
        patched and the host checked.
      </p>
    ) : null;
  if (sent)
    return (
      <div className="mt-3">
        <Notice tone="success" role="status">
          {sent}
        </Notice>
      </div>
    );
  const ask = async () => {
    setBusy(true);
    setError(null);
    try {
      await session.call(
        `/api/v1/vulnerabilities/${v.id}/exceptions`,
        isApprovalRecord,
        { method: "POST", body: { reason: reason.trim(), days: Number(days) } },
      );
      setSent(
        "Sent for approval. A Vulnerability Manager decides it on Approvals; nothing changes until then.",
      );
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="mt-3 flex flex-col gap-2 border-t border-rule pt-3">
      <p className="text-xs text-ink-faint">
        Can&apos;t fix it in time? Ask to accept the risk for a fixed time, up
        to {limit} days{v.kev ? " (it is in CISA KEV)" : ""}. A Vulnerability
        Manager must approve it, and it cannot be renewed.
      </p>
      <div className="grid grid-cols-1 gap-2 md:grid-cols-[1fr_8rem]">
        <TextAreaField
          label="Why, and what protects it meanwhile"
          value={reason}
          rows={2}
          maxLength={2000}
          onChange={(ev) => setReason(ev.target.value)}
          hint="At least 20 characters."
        />
        <TextField
          label="Days"
          type="number"
          min={1}
          max={limit}
          value={days}
          onChange={(ev) => setDays(ev.target.value)}
        />
      </div>
      {error && (
        <Notice tone="error" role="alert">
          {error}
        </Notice>
      )}
      <div>
        <Button
          size="sm"
          disabled={busy || reason.trim().length < 20 || !Number(days)}
          onClick={() => void ask()}
        >
          Ask to accept the risk
        </Button>
      </div>
    </div>
  );
}

function HostRow({
  v,
  open,
  onToggle,
  shows,
  width,
}: {
  v: Vulnerability;
  open: boolean;
  onToggle: () => void;
  shows: (key: string) => boolean;
  /** How many columns show, for the expanded row to span. */
  width: number;
}) {
  return (
    <>
      <tr className={v.status === "resolved" ? "opacity-60" : undefined}>
        {shows("deadline") && (
          <td>
            <Deadline
              tier={v.remediation_tier}
              due={v.due_at}
              triage={v.forensic_triage}
              resolved={v.status === "resolved"}
              exception={v.exception}
            />
          </td>
        )}
        {shows("severity") && (
          <td>
            <SeverityBadge
              severity={v.severity ?? severityForScore(v.score)}
              detail={v.score !== null ? v.score.toFixed(1) : undefined}
            />
          </td>
        )}
        <td>
          <button
            type="button"
            className="text-left font-mono text-xs whitespace-nowrap hover:text-brass"
            aria-expanded={open}
            onClick={onToggle}
          >
            {v.cve ?? "No CVE"}
          </button>
          <Exploitation kev={v.kev} epss={v.epss} />
          {v.status === "resolved" && (
            <div>
              <Label tone="muted">RESOLVED</Label>
            </div>
          )}
        </td>
        {shows("package") && (
          <td>
            {v.network ? (
              <>
                <span className="font-mono text-xs">
                  {v.network.port_label}
                </span>{" "}
                <Label tone="muted">NETWORK</Label>
                <div className="text-xs text-ink-faint">
                  {v.network.nvt_name}
                </div>
              </>
            ) : (
              <>
                {v.package_name}
                <div className="font-mono text-xs text-ink-faint">
                  {[v.package_version, v.package_arch]
                    .filter(Boolean)
                    .join(" · ") || "version unknown"}
                </div>
              </>
            )}
          </td>
        )}
        {shows("remediation") && (
          <td className="text-sm">
            <Remediation
              condition={v.network ? v.network.solution : v.condition}
              fixed={v.fixed_version}
            />
          </td>
        )}
        {shows("host") && (
          <td>
            {v.host_name ?? "Unknown"}
            <div className="text-xs text-ink-faint">
              {v.asset_id ? (
                <Link
                  to={`/assets?q=${encodeURIComponent(v.host_name ?? "")}`}
                  className="underline"
                >
                  in Assets
                </Link>
              ) : (
                "not in Assets"
              )}
            </div>
          </td>
        )}
        {shows("opened") && (
          <td className="whitespace-nowrap">
            <When iso={v.opened_at} />
          </td>
        )}
        {shows("source") && (
          <td>
            <div className="flex flex-col gap-1">
              <ProvenanceLabel provenance={v.provenance} />
              <span className="text-xs text-ink-faint">
                {v.integration_name}
              </span>
            </div>
          </td>
        )}
      </tr>
      {open && (
        <tr>
          <td colSpan={width} className="bg-canvas">
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-[15px]">
              <dt className="text-ink-faint">Deadline</dt>
              <dd>
                {v.remediation_tier
                  ? `${TIER_LABELS[v.remediation_tier]}, from when it opened`
                  : "Not worked out yet"}
                {v.forensic_triage &&
                  ". Check the host for signs it is already compromised, not only that it is patched."}
              </dd>
              <dt className="text-ink-faint">Why</dt>
              <dd>{v.remediation_basis ?? "Not worked out yet"}</dd>
              {v.remediation_policy && (
                <>
                  <dt className="text-ink-faint">Policy</dt>
                  <dd>
                    {v.remediation_policy === "adr-0020"
                      ? "Results without a CVE (ADR-0020): the scanner's score and the host's exposure"
                      : "CISA BOD 26-04"}
                  </dd>
                </>
              )}
              {v.kev && (
                <>
                  <dt className="text-ink-faint">CISA KEV</dt>
                  <dd>
                    Listed {v.kev_date_added ?? ""}
                    {v.kev_ransomware ? " · known ransomware use" : ""}
                    {v.kev_forensic_triage
                      ? " · CISA asks for forensic triage"
                      : ""}
                  </dd>
                </>
              )}
              {v.cve !== null && (
                <>
                  <dt className="text-ink-faint">EPSS</dt>
                  <dd>
                    {v.epss !== null && v.epss_percentile !== null
                      ? `${(v.epss * 100).toFixed(1)}% chance of exploitation in 30 days (higher than ${(v.epss_percentile * 100).toFixed(0)}% of CVEs)`
                      : "Not scored yet"}
                  </dd>
                </>
              )}
              <dt className="text-ink-faint">Description</dt>
              {/* Text from the tool's feed: rendered as text, never as markup. */}
              <dd className="whitespace-pre-wrap">{v.title ?? "None"}</dd>
              {v.cve !== null && (
                <>
                  <dt className="text-ink-faint">Reference</dt>
                  <dd>{nvd(v.cve)}</dd>
                </>
              )}
              {v.network ? (
                <>
                  {/* Text from the scanner: rendered as text, never as markup. */}
                  <dt className="text-ink-faint">Found at</dt>
                  <dd className="font-mono text-xs">
                    {v.network.host_ip} · {v.network.port_label}
                  </dd>
                  <dt className="text-ink-faint">Greenbone test</dt>
                  <dd>
                    {v.network.nvt_name}{" "}
                    <span className="font-mono text-xs text-ink-faint">
                      {v.network.nvt_oid}
                    </span>
                  </dd>
                  <dt className="text-ink-faint">Confidence</dt>
                  <dd>
                    {v.network.qod !== null
                      ? `${v.network.qod}% quality of detection`
                      : "Not stated"}
                  </dd>
                  <dt className="text-ink-faint">Fix</dt>
                  <dd className="whitespace-pre-wrap">
                    {v.network.solution
                      ? `${v.network.solution_type ? `${v.network.solution_type}: ` : ""}${v.network.solution}`
                      : "No fix named by the scanner"}
                  </dd>
                </>
              ) : (
                <>
                  <dt className="text-ink-faint">Tool says</dt>
                  <dd>{v.condition ?? "No condition given"}</dd>
                </>
              )}
              <dt className="text-ink-faint">Score</dt>
              <dd>
                {v.score !== null
                  ? v.score_version
                    ? `${v.score.toFixed(1)} (CVSS ${v.score_version})`
                    : v.network
                      ? `${v.score.toFixed(1)} (Greenbone)`
                      : `${v.score.toFixed(1)} (CVSS version not stated)`
                  : v.under_evaluation
                    ? "Under evaluation"
                    : "Not scored"}
              </dd>
              {v.package_path && (
                <>
                  <dt className="text-ink-faint">Installed at</dt>
                  <dd className="font-mono text-xs break-all">
                    {v.package_path}
                  </dd>
                </>
              )}
              <dt className="text-ink-faint">First seen</dt>
              <dd>
                <When iso={v.first_seen_at} />
              </dd>
              <dt className="text-ink-faint">History</dt>
              <dd>
                <History id={v.id} />
              </dd>
              <dt className="text-ink-faint">Finding ID</dt>
              <dd className="font-mono text-xs break-all">{v.source_ref}</dd>
            </dl>
            <RiskAcceptance v={v} />
            <FedrampEvaluation v={v} />
          </td>
        </tr>
      )}
    </>
  );
}

/** The last attempt at a feed did not succeed (a later attempt than the last success). */
function failedLast(f: IntelFeed | undefined): boolean {
  if (!f?.last_attempt_at) return false;
  return (
    !f.last_success_at ||
    new Date(f.last_attempt_at) > new Date(f.last_success_at)
  );
}

/** Where each deadline's facts come from, and how fresh they are. */
function Intelligence({
  feeds,
  canSetExposure,
}: {
  feeds: IntelFeed[] | null;
  canSetExposure: boolean;
}) {
  const by = new Map((feeds ?? []).map((f) => [f.feed, f]));
  const kev = by.get("kev");
  const epss = by.get("epss");
  const ssvc = by.get("vulnrichment");
  const read =
    feeds !== null && [kev, epss, ssvc].some((f) => f?.last_success_at);
  return (
    <div className="flex flex-col gap-1 text-xs text-ink-faint">
      <p>
        <Label tone="muted">DEADLINES</Label> CISA BOD 26-04: publicly exposed,
        in CISA KEV, automatable, total or partial control. A fact nobody has
        given yet counts as the riskier answer, and says so. Hosts start as
        &ldquo;exposure not set&rdquo;
        {canSetExposure ? (
          <>
            {" "}
            (set it on{" "}
            <Link to="/assets" className="underline">
              Assets
            </Link>
            )
          </>
        ) : null}
        . Severity and score are the tool&apos;s. A scan result without a CVE (a
        weak cipher, a default login) has no KEV entry to look up, so its
        deadline follows ADR-0020 instead: the score and the host&apos;s
        exposure, with exposure not set counted as internal.
      </p>
      {read ? (
        <p>
          {kev?.last_success_at && (
            <>
              CISA KEV catalog {kev.version} ({kev.records} entries), read{" "}
              <When iso={kev.last_success_at} />.{" "}
            </>
          )}
          {epss?.last_success_at && <>FIRST EPSS scores of {epss.version}. </>}
          {ssvc?.last_success_at && <>CISA Vulnrichment: {ssvc.detail}. </>}
          {[kev, epss, ssvc]
            .filter((f): f is IntelFeed => failedLast(f))
            .map((f) => (
              <span key={f.feed} className="text-sev-critical">
                Last {f.feed.toUpperCase()} attempt failed: {f.detail}.{" "}
              </span>
            ))}
        </p>
      ) : (
        <p>
          CISA KEV, CISA Vulnrichment and FIRST EPSS have not been read yet; the
          worker reads them daily.
        </p>
      )}
    </div>
  );
}

export function Vulnerabilities() {
  const session = useSession();
  const [url, setUrl] = useSearchParams();
  const [view, setView] = useState<View>(
    url.get("package") || url.get("nvt") ? "host" : "package",
  );
  const [q, setQ] = useState(url.get("q") ?? "");
  const [search, setSearch] = useState(q);
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("open");
  const [opened, setOpened] = useState("");
  const [deadline, setDeadline] = useState(url.get("deadline") ?? "");
  const [kind, setKind] = useState(url.get("kind") ?? "");
  const [open, setOpen] = useState<string | null>(null);
  const pkg = url.get("package") ?? "";
  const nvt = url.get("nvt") ?? "";
  const nvtName = url.get("test") ?? nvt;
  const asset = url.get("asset") ?? "";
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
  if (status !== "open") params.set("status", status);
  if (opened) params.set("opened_within_hours", opened);
  if (deadline === "overdue") params.set("overdue", "true");
  else if (deadline === "kev") params.set("kev", "true");
  else if (deadline === "3days") {
    params.append("tier", "3d_triage");
    params.append("tier", "3d");
  } else if (deadline) params.set("tier", deadline);
  if (pkg) params.set("package", pkg);
  if (nvt) params.set("nvt", nvt);
  if (kind) params.set("kind", kind);
  if (asset) params.set("asset_id", asset);
  const query = params.toString();
  const suffix = query ? `?${query}` : "";
  // Each view pages on its own, and starts again at page one when the filters change.
  const hostPaging = usePaging(`host:${query}`);
  const groupPaging = usePaging(`package:${query}`);
  const columns = useColumns();
  const shows = columns.shows;
  const optional: ColumnChoice[] = [
    { key: "deadline", label: "Deadline" },
    { key: "severity", label: "Severity" },
    { key: "package", label: "Package or service" },
    { key: "remediation", label: "Remediation" },
    { key: "host", label: "Host" },
    { key: "opened", label: "Opened" },
    { key: "source", label: "Source" },
  ];
  const width = 1 + optional.filter((c) => shows(c.key)).length;
  // The counts above the table come with every list; the package view needs them, not rows.
  const [page] = useResource(
    view === "host"
      ? `/api/v1/vulnerabilities?${hostPaging.params(new URLSearchParams(params)).toString()}`
      : `/api/v1/vulnerabilities${suffix}`,
    isVulnerabilityPage,
  );
  const [groups] = useResource(
    view === "package"
      ? `/api/v1/vulnerabilities/by-package?${groupPaging.params(new URLSearchParams(params)).toString()}`
      : null,
    isPackageGroupPage,
  );
  const [intel] = useResource(
    "/api/v1/vulnerabilities/intelligence",
    isIntelStatus,
  );

  const pick = (g: PackageGroup) => {
    const next = new URLSearchParams(url);
    next.delete("package");
    next.delete("nvt");
    next.delete("test");
    if (g.kind !== "package_vulnerability" && g.nvt_oid) {
      next.set("nvt", g.nvt_oid);
      next.set("test", g.package_name);
    } else {
      next.set("package", g.package_name);
    }
    setUrl(next);
    setView("host");
  };
  const clearScope = () => {
    const next = new URLSearchParams(url);
    next.delete("package");
    next.delete("nvt");
    next.delete("test");
    next.delete("asset");
    setUrl(next);
  };
  const empty = (
    <Empty>
      {query ? (
        "No vulnerabilities match these filters."
      ) : (
        <>
          No vulnerabilities yet. Connect the Wazuh indexer, whose agents report
          the packages on each host, or Greenbone, whose scans find what each
          host exposes on the network. Findings arrive with each sync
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
  );

  return (
    <>
      <PageHeader
        crumb="02 EXPOSURE / VULNERABILITIES"
        title="Vulnerabilities"
        description="CVEs in the packages your agents report, and what your network scans find on your services, with or without a CVE, grouped into the fixes that remove them, most urgent first. A CVE's deadline follows CISA BOD 26-04, a result without one ADR-0020; a finding resolves only on proof: a complete read from the tool, or a finished scan of its host, no longer reports it."
      />
      {page.state === "ready" && <Tiles open={page.data.open} />}
      <Section
        title={view === "package" ? "Remediations" : "Findings"}
        aside={
          view === "package"
            ? groups.state === "ready"
              ? `${groups.data.total} remediations`
              : undefined
            : page.state === "ready"
              ? `${page.data.total} finding${page.data.total === 1 ? "" : "s"}, most urgent first`
              : undefined
        }
      >
        <div
          className="mb-3 flex flex-wrap items-center gap-2"
          role="group"
          aria-label="View"
        >
          <Button
            size="sm"
            variant={view === "package" ? "primary" : "default"}
            aria-pressed={view === "package"}
            onClick={() => setView("package")}
          >
            By remediation
          </Button>
          <Button
            size="sm"
            variant={view === "host" ? "primary" : "default"}
            aria-pressed={view === "host"}
            onClick={() => setView("host")}
          >
            By host
          </Button>
          {(pkg || nvt || asset) && (
            <span className="flex items-center gap-2 text-xs text-ink-muted">
              <Label tone="muted">
                {pkg ? `PACKAGE ${pkg}` : nvt ? `TEST ${nvtName}` : "ONE HOST"}
              </Label>
              <button type="button" className="underline" onClick={clearScope}>
                show all
              </button>
            </span>
          )}
        </div>
        <div className="mb-4 grid grid-cols-1 gap-3 md:grid-cols-6">
          <TextField
            label="Search"
            placeholder="CVE, package, host or test"
            maxLength={100}
            value={q}
            onChange={(e) => setQ(e.target.value)}
          />
          <SelectField
            label="Deadline"
            value={deadline}
            onChange={(e) => setDeadline(e.target.value)}
          >
            <option value="">Any</option>
            <option value="overdue">Overdue</option>
            <option value="3days">Within 3 days</option>
            <option value="kev">In CISA KEV</option>
            {TIERS.map((t) => (
              <option key={t} value={t}>
                {TIER_LABELS[t]}
              </option>
            ))}
          </SelectField>
          <SelectField
            label="Source"
            value={kind}
            onChange={(e) => setKind(e.target.value)}
          >
            <option value="">Packages and network</option>
            <option value="package_vulnerability">Packages (agents)</option>
            <option value="network_vulnerability">Network scans (CVEs)</option>
            <option value="network_weakness">Network scans, no CVE</option>
          </SelectField>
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
            label="Status"
            value={status}
            onChange={(e) => setStatus(e.target.value)}
          >
            <option value="open">Open</option>
            <option value="reopened">Reopened (came back)</option>
            <option value="resolved">Resolved</option>
            <option value="all">All</option>
          </SelectField>
          <SelectField
            label="Opened"
            value={opened}
            onChange={(e) => setOpened(e.target.value)}
          >
            <option value="">Any time</option>
            <option value="24">Last 24 hours</option>
            <option value="168">Last 7 days</option>
          </SelectField>
        </div>
        {view === "package" ? (
          groups.state === "loading" ? (
            <Loading what="vulnerabilities" />
          ) : groups.state === "error" ? (
            <Notice tone="error">{groups.message}</Notice>
          ) : groups.data.items.length === 0 ? (
            empty
          ) : (
            <>
              <TableTools>
                <ExportButton
                  filename="remediations.csv"
                  build={() => ({
                    header: [
                      "Earliest deadline",
                      "Most urgent tier",
                      "Worst severity",
                      "Highest score",
                      "Package or test",
                      "Fix",
                      "Fixed version",
                      "CVEs",
                      "Findings",
                      "Hosts",
                      "In CISA KEV",
                    ],
                    rows: groups.data.items.map((g) => [
                      g.earliest_due_at,
                      g.most_urgent_tier,
                      g.worst_severity,
                      g.max_score,
                      g.package_name,
                      g.condition,
                      g.fixed_version,
                      g.cves.join("; "),
                      g.finding_count,
                      g.host_count,
                      g.kev ? "yes" : "no",
                    ]),
                  })}
                />
              </TableTools>
              <div className="overflow-x-auto">
                <PackageRows groups={groups.data.items} onPick={pick} />
              </div>
              <Pager
                paging={groupPaging}
                total={groups.data.total}
                shown={groups.data.items.length}
                label="Remediations"
              />
            </>
          )
        ) : page.state === "loading" ? (
          <Loading what="vulnerabilities" />
        ) : page.state === "error" ? (
          <Notice tone="error">{page.message}</Notice>
        ) : page.data.items.length === 0 ? (
          empty
        ) : (
          <>
            <TableTools>
              <ColumnMenu columns={columns} choices={optional} />
              <ExportButton
                filename="vulnerabilities.csv"
                build={() => {
                  const cols: [
                    string,
                    string,
                    (v: Vulnerability) => string | number | null,
                  ][] = [
                    ["deadline", "Due", (v) => v.due_at],
                    ["deadline", "Tier", (v) => v.remediation_tier],
                    [
                      "severity",
                      "Severity",
                      (v) => v.severity ?? severityForScore(v.score),
                    ],
                    ["severity", "Score", (v) => v.score],
                    ["cve", "CVE", (v) => v.cve ?? ""],
                    ["cve", "In CISA KEV", (v) => (v.kev ? "yes" : "no")],
                    ["cve", "Status", (v) => v.status],
                    [
                      "package",
                      "Package or service",
                      (v) =>
                        v.network ? v.network.port_label : v.package_name,
                    ],
                    [
                      "package",
                      "Version or test",
                      (v) =>
                        v.network ? v.network.nvt_name : v.package_version,
                    ],
                    [
                      "remediation",
                      "Remediation",
                      (v) => (v.network ? v.network.solution : v.condition),
                    ],
                    ["remediation", "Fixed version", (v) => v.fixed_version],
                    ["host", "Host", (v) => v.host_name],
                    ["opened", "Opened", (v) => v.opened_at],
                    [
                      "source",
                      "Source",
                      (v) => `${v.provenance} · ${v.integration_name}`,
                    ],
                  ];
                  const shown = cols.filter(
                    ([key]) => key === "cve" || shows(key),
                  );
                  return {
                    header: shown.map(([, label]) => label),
                    rows: page.data.items.map((v) =>
                      shown.map(([, , value]) => value(v)),
                    ),
                  };
                }}
              />
            </TableTools>
            <div className="overflow-x-auto">
              <table>
                <thead>
                  <tr>
                    {shows("deadline") && <th scope="col">Deadline</th>}
                    {shows("severity") && <th scope="col">Severity</th>}
                    <th scope="col">CVE</th>
                    {shows("package") && (
                      <th scope="col">Package or service</th>
                    )}
                    {shows("remediation") && <th scope="col">Remediation</th>}
                    {shows("host") && <th scope="col">Host</th>}
                    {shows("opened") && <th scope="col">Opened</th>}
                    {shows("source") && <th scope="col">Source</th>}
                  </tr>
                </thead>
                <tbody>
                  {page.data.items.map((v) => (
                    <HostRow
                      key={v.id}
                      v={v}
                      open={open === v.id}
                      onToggle={() => setOpen(open === v.id ? null : v.id)}
                      shows={shows}
                      width={width}
                    />
                  ))}
                </tbody>
              </table>
            </div>
            <Pager
              paging={hostPaging}
              total={page.data.total}
              shown={page.data.items.length}
              label="Findings"
            />
          </>
        )}
      </Section>
      <Intelligence
        feeds={intel.state === "ready" ? intel.data.feeds : null}
        canSetExposure={session.can("assets:manage")}
      />
    </>
  );
}

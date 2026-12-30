import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { useSession } from "../auth/session";
import {
  isApprovalRecord,
  isIntegrationList,
  isScanOverview,
  isScanRunRecord,
  isScanScopeRecord,
  type Integration,
  type RunStatus,
  type ScanRun,
  type ScanScope,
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
  TextAreaField,
  TextField,
  When,
  type Tone,
} from "../ui/primitives";
import { errorText, useResource } from "./useResource";

// Scans under approval (ADR-0023): Palisade scans only inside a scope a second person approved,
// at the scope's hours. The worker starts, follows and stops each scan; this page asks for them.

const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

const RUN_TONE: Record<RunStatus, Tone> = {
  QUEUED: "info",
  RUNNING: "brass",
  DONE: "ok",
  STOPPED: "warn",
  FAILED: "bad",
  CANCELLED: "neutral",
};
const RUN_WORD: Record<RunStatus, string> = {
  QUEUED: "Waiting",
  RUNNING: "Running",
  DONE: "Done",
  STOPPED: "Stopped",
  FAILED: "Failed",
  CANCELLED: "Cancelled",
};

const lines = (text: string): string[] =>
  text
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);

const toMinutes = (hhmm: string): number => {
  const [h, m] = hhmm.split(":").map(Number);
  return (h ?? 0) * 60 + (m ?? 0);
};
const toTime = (minutes: number): string =>
  `${String(Math.floor(minutes / 60) % 24).padStart(2, "0")}:${String(minutes % 60).padStart(2, "0")}`;

function localZone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  } catch {
    return "UTC";
  }
}

/** Propose a scope, or a change to one. Nothing changes until a second person approves it. */
function Propose({
  scanners,
  replacing,
  onDone,
  onClose,
}: {
  scanners: Integration[];
  replacing: ScanScope | null;
  onDone: (message: string) => void;
  onClose: () => void;
}) {
  const session = useSession();
  const [integration, setIntegration] = useState(
    replacing?.integration_id ?? scanners[0]?.id ?? "",
  );
  const [name, setName] = useState(replacing?.name ?? "");
  const [networks, setNetworks] = useState(
    replacing?.networks.join("\n") ?? "",
  );
  const [excluded, setExcluded] = useState(
    replacing?.excluded.join("\n") ?? "",
  );
  const [days, setDays] = useState(replacing?.days ?? 0b0011111);
  const [start, setStart] = useState(
    toTime(replacing?.start_minute ?? 22 * 60),
  );
  const [end, setEnd] = useState(toTime(replacing?.end_minute ?? 5 * 60));
  const [timezone, setTimezone] = useState(replacing?.timezone ?? localZone());
  const [cadence, setCadence] = useState(
    replacing?.cadence_days ? String(replacing.cadence_days) : "",
  );
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const endMinute = toMinutes(end) === 0 ? 1440 : toMinutes(end);
  const ready =
    integration !== "" &&
    name.trim() !== "" &&
    lines(networks).length > 0 &&
    days > 0 &&
    toMinutes(start) !== endMinute % 1440 &&
    reason.trim().length >= 10;

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      await session.call("/api/v1/scans/scopes", isApprovalRecord, {
        method: "POST",
        body: {
          integration_id: integration,
          name: name.trim(),
          networks: lines(networks),
          excluded: lines(excluded),
          days,
          start_minute: toMinutes(start),
          end_minute: endMinute,
          timezone: timezone.trim(),
          cadence_days: cadence.trim() === "" ? null : Number(cadence),
          replaces_id: replacing?.id ?? null,
          reason: reason.trim(),
        },
      });
      onDone(
        replacing
          ? `The change to ${replacing.name} is waiting on Approvals. The scope stays as it is until a second person approves it.`
          : `${name.trim()} is waiting on Approvals. Palisade scans nothing there until a second person approves it.`,
      );
    } catch (err) {
      setError(errorText(err));
      setBusy(false);
    }
  };

  return (
    <Section
      title={
        replacing
          ? `Propose a change to ${replacing.name}`
          : "Propose a scan scope"
      }
    >
      <div className="flex flex-col gap-4">
        <p className="m-0 text-sm text-ink-muted">
          A second person with scan rights approves it on Approvals and sees
          everything below. Never loopback, link-local or reserved addresses;
          public addresses only where this deployment allows them; at most
          65,536 addresses.
        </p>
        <div className="grid gap-4 md:grid-cols-2">
          <SelectField
            label="Greenbone"
            value={integration}
            disabled={replacing !== null}
            onChange={(ev) => setIntegration(ev.target.value)}
          >
            {scanners.map((i) => (
              <option key={i.id} value={i.id}>
                {i.name}
                {i.mode === "SIMULATED" && !/simulated/i.test(i.name) ? " (SIMULATED)" : ""}
              </option>
            ))}
          </SelectField>
          <TextField
            label="Name"
            value={name}
            maxLength={100}
            disabled={replacing !== null}
            onChange={(ev) => setName(ev.target.value)}
          />
          <TextAreaField
            label="Networks to scan"
            hint="One per line, e.g. 10.20.1.0/24 or 10.20.1.15/32"
            value={networks}
            onChange={(ev) => setNetworks(ev.target.value)}
          />
          <TextAreaField
            label="Leave out (optional)"
            hint="Fragile devices, or hosts someone else owns"
            value={excluded}
            onChange={(ev) => setExcluded(ev.target.value)}
          />
        </div>
        <fieldset className="flex flex-col gap-2 border-0 p-0">
          <legend className="mb-1 text-xs text-ink-muted">
            Days scans may start or run
          </legend>
          <div className="flex flex-wrap gap-3">
            {DAYS.map((d, i) => (
              <label key={d} className="flex items-center gap-1.5 text-sm">
                <input
                  type="checkbox"
                  checked={(days & (1 << i)) !== 0}
                  onChange={(ev) =>
                    setDays(
                      ev.target.checked ? days | (1 << i) : days & ~(1 << i),
                    )
                  }
                />
                {d}
              </label>
            ))}
          </div>
        </fieldset>
        <div className="grid gap-4 md:grid-cols-4">
          <TextField
            label="From"
            type="time"
            value={start}
            onChange={(ev) => setStart(ev.target.value)}
          />
          <TextField
            label="Until"
            type="time"
            hint="Before the start: runs overnight"
            value={end}
            onChange={(ev) => setEnd(ev.target.value)}
          />
          <TextField
            label="Time zone"
            value={timezone}
            onChange={(ev) => setTimezone(ev.target.value)}
          />
          <TextField
            label="Scan it all every (days)"
            hint="Empty: only when someone asks"
            type="number"
            min={1}
            max={90}
            value={cadence}
            onChange={(ev) => setCadence(ev.target.value)}
          />
        </div>
        <TextAreaField
          label="Why (the approver reads this)"
          value={reason}
          maxLength={2000}
          onChange={(ev) => setReason(ev.target.value)}
        />
        {error && (
          <Notice tone="error" role="alert">
            {error}
          </Notice>
        )}
        <ButtonRow>
          <Button
            variant="primary"
            disabled={busy || !ready}
            onClick={() => void submit()}
          >
            Ask for approval
          </Button>
          <Button disabled={busy} onClick={onClose}>
            Cancel
          </Button>
        </ButtonRow>
      </div>
    </Section>
  );
}

/** Queue a scan of the scope, or of part of it. */
function ScanNow({
  scope,
  onDone,
}: {
  scope: ScanScope;
  onDone: (message: string) => void;
}) {
  const session = useSession();
  const [open, setOpen] = useState(false);
  const [targets, setTargets] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  if (!open)
    return (
      <Button size="sm" onClick={() => setOpen(true)}>
        Scan
      </Button>
    );
  const queue = async () => {
    setBusy(true);
    setError(null);
    try {
      const run = await session.call("/api/v1/scans/runs", isScanRunRecord, {
        method: "POST",
        body: { scope_id: scope.id, targets: lines(targets) },
      });
      onDone(
        `Scan of ${run.targets.join(", ")} queued. ${
          scope.open_now
            ? "It starts on the worker's next pass."
            : "It starts when the scope's hours open."
        }`,
      );
    } catch (err) {
      setError(errorText(err));
      setBusy(false);
    }
  };
  return (
    <div className="flex flex-col gap-2">
      <TextField
        label="Only these (optional)"
        hint="Empty: the whole scope"
        value={targets}
        onChange={(ev) => setTargets(ev.target.value)}
      />
      {error && (
        <Notice tone="error" role="alert">
          {error}
        </Notice>
      )}
      <ButtonRow>
        <Button
          size="sm"
          variant="primary"
          disabled={busy}
          onClick={() => void queue()}
        >
          Queue the scan
        </Button>
        <Button size="sm" disabled={busy} onClick={() => setOpen(false)}>
          Cancel
        </Button>
      </ButtonRow>
    </div>
  );
}

/** Retire a scope at once: reducing what Palisade may scan never waits for a second person. */
function Retire({
  scope,
  onDone,
}: {
  scope: ScanScope;
  onDone: (message: string) => void;
}) {
  const session = useSession();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  if (!open)
    return (
      <Button size="sm" variant="danger" onClick={() => setOpen(true)}>
        Retire
      </Button>
    );
  const retire = async () => {
    setBusy(true);
    setError(null);
    try {
      await session.call(
        `/api/v1/scans/scopes/${scope.id}/retire`,
        isScanScopeRecord,
        {
          method: "POST",
          body: { reason: reason.trim() },
        },
      );
      onDone(
        `${scope.name} retired. Its waiting scans are cancelled and a running one is stopped.`,
      );
    } catch (err) {
      setError(errorText(err));
      setBusy(false);
    }
  };
  return (
    <div className="flex flex-col gap-2">
      <TextField
        label="Why retire it"
        value={reason}
        maxLength={2000}
        onChange={(ev) => setReason(ev.target.value)}
      />
      {error && (
        <Notice tone="error" role="alert">
          {error}
        </Notice>
      )}
      <ButtonRow>
        <Button
          size="sm"
          variant="danger"
          disabled={busy || reason.trim().length < 5}
          onClick={() => void retire()}
        >
          Retire now
        </Button>
        <Button size="sm" disabled={busy} onClick={() => setOpen(false)}>
          Cancel
        </Button>
      </ButtonRow>
    </div>
  );
}

function ScopeRow({
  scope,
  onDone,
  onChange,
}: {
  scope: ScanScope;
  onDone: (message: string) => void;
  onChange: (scope: ScanScope) => void;
}) {
  const session = useSession();
  const active = scope.status === "ACTIVE";
  return (
    <tr className={active ? undefined : "opacity-70"}>
      <td>
        <div className="flex flex-col gap-0.5">
          <span className="text-[15px]">{scope.name}</span>
          <span className="text-xs text-ink-muted">
            {scope.integration_name}
            {scope.simulated ? " · SIMULATED" : ""}
          </span>
        </div>
      </td>
      <td>
        <div className="flex flex-col gap-0.5">
          <span className="font-mono text-sm">{scope.networks.join(", ")}</span>
          <span className="text-xs text-ink-faint">
            {scope.addresses.toLocaleString()} addresses
            {scope.excluded.length > 0 &&
              ` · left out: ${scope.excluded.join(", ")}`}
          </span>
        </div>
      </td>
      <td className="text-sm">
        <div className="flex flex-col gap-0.5">
          <span>{scope.hours}</span>
          {active && (
            <span className="text-xs text-ink-faint">
              {scope.open_now ? (
                "Open now"
              ) : scope.next_open ? (
                <>
                  Opens <When iso={scope.next_open} />
                </>
              ) : (
                "Closed"
              )}
              {scope.cadence_days !== null &&
                ` · whole scope every ${scope.cadence_days} days`}
            </span>
          )}
        </div>
      </td>
      <td className="text-xs whitespace-nowrap">
        <div className="flex flex-col gap-0.5">
          <span>Proposed: {scope.proposed_by}</span>
          <span>Approved: {scope.approved_by}</span>
          {scope.retired_by && <span>Retired: {scope.retired_by}</span>}
        </div>
      </td>
      <td>
        {active ? (
          <div className="flex flex-col gap-2">
            {session.can("scans:run") && (
              <ScanNow scope={scope} onDone={onDone} />
            )}
            {session.can("scans:configure") && (
              <div className="flex flex-col gap-1">
                <ButtonRow>
                  <Button
                    size="sm"
                    disabled={scope.busy}
                    aria-describedby={scope.busy ? `busy-${scope.id}` : undefined}
                    onClick={() => onChange(scope)}
                  >
                    Propose a change
                  </Button>
                  <Retire scope={scope} onDone={onDone} />
                </ButtonRow>
                {scope.busy && (
                  <span id={`busy-${scope.id}`} className="text-xs text-ink-faint">
                    A scan in it is queued or running: cancel it or let it finish
                    to propose a change. Retiring works at any time.
                  </span>
                )}
              </div>
            )}
          </div>
        ) : (
          <Status tone="neutral">Retired</Status>
        )}
      </td>
    </tr>
  );
}

function Cancel({
  run,
  onDone,
}: {
  run: ScanRun;
  onDone: (message: string) => void;
}) {
  const session = useSession();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const go = async () => {
    setBusy(true);
    setError(null);
    try {
      await session.call(
        `/api/v1/scans/runs/${run.id}/cancel`,
        isScanRunRecord,
        { method: "POST" },
      );
      onDone(
        run.status === "QUEUED"
          ? "Scan cancelled."
          : "Stopping: the worker stops it in Greenbone on its next pass.",
      );
    } catch (err) {
      setError(errorText(err));
      setBusy(false);
    }
  };
  return (
    <>
      <Button size="sm" disabled={busy} onClick={() => void go()}>
        {run.status === "QUEUED" ? "Cancel" : "Stop"}
      </Button>
      {error && (
        <Notice tone="error" role="alert">
          {error}
        </Notice>
      )}
    </>
  );
}

function RunRow({
  run,
  onDone,
}: {
  run: ScanRun;
  onDone: (message: string) => void;
}) {
  const session = useSession();
  const live =
    run.status === "QUEUED" ||
    (run.status === "RUNNING" && !run.stop_requested);
  return (
    <tr>
      <td className="whitespace-nowrap">
        <When iso={run.requested_at} />
      </td>
      <td>
        <div className="flex flex-col gap-0.5">
          <span>{run.scope_name}</span>
          <span className="font-mono text-xs text-ink-muted">
            {run.targets.join(", ")}
          </span>
        </div>
      </td>
      <td>
        <div className="flex flex-col gap-1">
          <Status tone={RUN_TONE[run.status]}>
            {RUN_WORD[run.status]}
            {run.status === "RUNNING" && run.progress !== null
              ? ` · ${run.progress}%`
              : ""}
          </Status>
          {run.stop_requested && run.status === "RUNNING" && (
            <span className="text-xs text-ink-faint">
              Stopping ({run.stopped_by})
            </span>
          )}
        </div>
      </td>
      <td className="max-w-[44ch] text-xs text-ink-muted">
        {run.detail ?? ""}
      </td>
      <td className="text-xs whitespace-nowrap">
        {run.requested_by}
        {run.reason && (
          <span className="block text-ink-faint">“{run.reason}”</span>
        )}
      </td>
      <td>
        {live && session.can("scans:run") && (
          <Cancel run={run} onDone={onDone} />
        )}
      </td>
    </tr>
  );
}

/** How often the page reads the scans again while one is waiting or running. */
export const FOLLOW_MS = 10_000;

export function Scans() {
  const session = useSession();
  const [retired, setRetired] = useState(false);
  const [done, setDone] = useState<string | null>(null);
  const [proposing, setProposing] = useState<ScanScope | "new" | null>(null);
  const [overview, reload] = useResource(
    `/api/v1/scans${retired ? "?include_retired=true" : ""}`,
    isScanOverview,
  );
  const [integrations] = useResource(
    session.can("scans:configure") ? "/api/v1/integrations" : null,
    isIntegrationList,
  );
  const scanners =
    integrations.state === "ready"
      ? integrations.data.items.filter(
          (i) => i.connector === "openvas" && i.status === "ACTIVE",
        )
      : [];
  const onDone = (message: string) => {
    setDone(message);
    setProposing(null);
    reload();
  };
  // While a scan waits or runs, read the page again every few seconds, but only while the tab
  // is in view, and once more when it comes back into view. It stops once nothing is open.
  const following =
    overview.state === "ready" &&
    overview.data.runs.some((r) => r.status === "QUEUED" || r.status === "RUNNING");
  useEffect(() => {
    if (!following) return;
    const tick = () => {
      if (document.visibilityState === "visible") reload();
    };
    const timer = window.setInterval(tick, FOLLOW_MS);
    document.addEventListener("visibilitychange", tick);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", tick);
    };
  }, [following, reload]);

  return (
    <>
      <PageHeader
        crumb="02 EXPOSURE / SCANS"
        title="Scans"
        description="Palisade scans only inside a scope a second person approved, at the scope's hours. The worker starts each scan in Greenbone with a scan-only account, follows it, and stops it when the hours end or someone asks; the next sync reads what it found."
        actions={
          session.can("scans:configure") &&
          proposing === null &&
          scanners.length > 0 && (
            <Button variant="primary" onClick={() => setProposing("new")}>
              Propose a scope
            </Button>
          )
        }
      />
      {done && (
        <Notice tone="success" role="status">
          {done}
        </Notice>
      )}
      {proposing !== null && (
        <Propose
          scanners={scanners}
          replacing={proposing === "new" ? null : proposing}
          onDone={onDone}
          onClose={() => setProposing(null)}
        />
      )}
      {overview.state === "loading" && <Loading what="scans" />}
      {overview.state === "error" && (
        <Notice tone="error">{overview.message}</Notice>
      )}
      {overview.state === "ready" && (
        <>
          {overview.data.scopes.some(
            (s) =>
              s.status === "ACTIVE" &&
              !s.simulated &&
              overview.data.scan_logins[s.integration_id] === false,
          ) && (
            <Notice tone="info">
              A Greenbone with an approved scope has no scan login yet, so its
              scans wait. An owner stores it for the worker only:{" "}
              <code>make scan-key</code>, then <code>make scan-login</code>. The
              web interface never sees it.
            </Notice>
          )}
          <Section
            title="Scopes"
            aside={
              <SelectField
                label="Show"
                value={retired ? "all" : "active"}
                onChange={(ev) => setRetired(ev.target.value === "all")}
              >
                <option value="active">Active</option>
                <option value="all">Active and retired</option>
              </SelectField>
            }
          >
            {overview.data.scopes.length === 0 ? (
              <Empty>
                No approved scope yet, so Palisade scans nothing. Propose one;
                it takes effect when a second person approves it on{" "}
                <Link to="/approvals">Approvals</Link>.
              </Empty>
            ) : (
              <div className="overflow-x-auto">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Scope</th>
                      <th scope="col">Networks</th>
                      <th scope="col">Hours</th>
                      <th scope="col">Who</th>
                      <th scope="col">
                        <span className="sr-only">Actions</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {overview.data.scopes.map((s) => (
                      <ScopeRow
                        key={s.id}
                        scope={s}
                        onDone={onDone}
                        onChange={(scope) => setProposing(scope)}
                      />
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Section>
          <Section
            title="Scans"
            aside={following ? "Updating every 10 seconds while a scan waits or runs" : undefined}
          >
            {overview.data.runs.length === 0 ? (
              <Empty>No scans asked for yet.</Empty>
            ) : (
              <div className="overflow-x-auto">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Asked</th>
                      <th scope="col">Scope and targets</th>
                      <th scope="col">Status</th>
                      <th scope="col">Detail</th>
                      <th scope="col">By</th>
                      <th scope="col">
                        <span className="sr-only">Actions</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {overview.data.runs.map((r) => (
                      <RunRow key={r.id} run={r} onDone={onDone} />
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Section>
          <p className="text-xs text-ink-faint">
            <Label tone="muted">HOW</Label> Engineers propose scopes and a
            second engineer approves them; engineers and Vulnerability Managers
            queue scans. Results arrive in Vulnerabilities with the next sync of
            the Greenbone integration.
          </p>
        </>
      )}
    </>
  );
}

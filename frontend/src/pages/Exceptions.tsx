import { useState } from "react";
import { Link } from "react-router-dom";
import { useSession } from "../auth/session";
import {
  isExceptionPage,
  isRiskExceptionRecord,
  type ExceptionPage,
  type RiskException,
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
  Status,
  TextField,
  When,
  type Tone,
} from "../ui/primitives";
import { daysUntil, TIER_LABELS } from "../ui/deadline";
import { errorText, useResource } from "./useResource";

const TONE: Record<RiskException["status"], Tone> = {
  active: "brass",
  expired: "neutral",
  revoked: "neutral",
};
const WORD: Record<RiskException["status"], string> = {
  active: "In force",
  expired: "Ended",
  revoked: "Revoked",
};

function Tiles({ counts }: { counts: ExceptionPage["counts"] }) {
  const tiles: [string, number][] = [
    ["in force", counts.active],
    ["ending · 7 days", counts.expiring_within_7_days],
    ["ended", counts.expired],
    ["revoked", counts.revoked],
  ];
  return (
    <dl
      className="grid grid-cols-2 gap-px border border-rule bg-rule sm:grid-cols-4"
      aria-label="Risk exceptions"
    >
      {tiles.map(([label, value]) => (
        <div key={label} className="bg-panel px-4 py-3">
          <dt className="font-mono text-[10px] tracking-[0.08em] text-ink-faint uppercase">
            {label}
          </dt>
          <dd className="mt-1 font-mono text-xl text-ink">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

/** End an exception early (tightening needs no second person). */
function Revoke({
  e,
  onDone,
}: {
  e: RiskException;
  onDone: (message: string) => void;
}) {
  const session = useSession();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  if (!open)
    return (
      <Button size="sm" onClick={() => setOpen(true)}>
        Revoke
      </Button>
    );
  const revoke = async () => {
    setBusy(true);
    setError(null);
    try {
      await session.call(
        `/api/v1/exceptions/${e.id}/revoke`,
        isRiskExceptionRecord,
        {
          method: "POST",
          body: { reason: reason.trim() },
        },
      );
      onDone(
        `Revoked. The deadline for ${e.cve} on ${e.host_name ?? "its host"} applies again.`,
      );
    } catch (err) {
      setError(errorText(err));
      setBusy(false);
    }
  };
  return (
    <div className="flex flex-col gap-2">
      <TextField
        label="Why end it now"
        value={reason}
        maxLength={500}
        onChange={(ev) => setReason(ev.target.value)}
      />
      {error && (
        <Notice tone="error" role="alert">
          {error}
        </Notice>
      )}
      <div className="flex gap-2">
        <Button
          size="sm"
          variant="primary"
          disabled={busy || reason.trim().length < 5}
          onClick={() => void revoke()}
        >
          Revoke exception
        </Button>
        <Button size="sm" disabled={busy} onClick={() => setOpen(false)}>
          Cancel
        </Button>
      </div>
    </div>
  );
}

function Row({
  e,
  canRevoke,
  onDone,
}: {
  e: RiskException;
  canRevoke: boolean;
  onDone: (message: string) => void;
}) {
  const left = daysUntil(e.expires_at);
  return (
    <tr className={e.status === "active" ? undefined : "opacity-70"}>
      <td>
        <div className="flex flex-col gap-0.5">
          <Link
            to={`/vulnerabilities?q=${encodeURIComponent(e.cve)}`}
            className="font-mono text-[13px] underline"
          >
            {e.cve}
          </Link>
          <span className="text-xs text-ink-muted">
            {e.package_name ??
              (e.port ? `port ${e.port}` : "a network service")}{" "}
            on {e.host_name ?? "an unknown host"}
          </span>
          {e.remediation_tier && (
            <span className="text-xs text-ink-faint">
              Deadline: {TIER_LABELS[e.remediation_tier].toLowerCase()}
              {e.finding_status === "resolved" ? " · since fixed" : ""}
            </span>
          )}
        </div>
      </td>
      <td className="max-w-[36ch] text-[13px]">
        “{e.reason}”
        {e.revoke_reason && (
          <span className="mt-1 block text-xs text-ink-faint">
            Revoked by {e.revoked_by}: “{e.revoke_reason}”
          </span>
        )}
      </td>
      <td className="text-xs whitespace-nowrap">
        <div className="flex flex-col gap-0.5">
          <span>Asked: {e.requested_by}</span>
          <span>Approved: {e.approved_by}</span>
          <When iso={e.granted_at} />
        </div>
      </td>
      <td className="whitespace-nowrap">
        <div className="flex flex-col gap-1">
          <Status tone={TONE[e.status]}>{WORD[e.status]}</Status>
          <span className="text-xs text-ink-faint">
            {e.status === "active"
              ? `${left} ${left === 1 ? "day" : "days"} left of ${e.days}`
              : e.status === "expired"
                ? `ended ${new Date(e.expires_at).toLocaleDateString()}`
                : `after ${e.days}-day grant`}
          </span>
          {e.status === "active" && canRevoke && (
            <Revoke e={e} onDone={onDone} />
          )}
        </div>
      </td>
    </tr>
  );
}

export function Exceptions() {
  const session = useSession();
  const [status, setStatus] = useState("active");
  const [done, setDone] = useState<string | null>(null);
  const [page, reload] = useResource(
    `/api/v1/exceptions?status=${status}`,
    isExceptionPage,
  );
  const onDone = (message: string) => {
    setDone(message);
    reload();
  };
  return (
    <>
      <PageHeader
        crumb="02 EXPOSURE / EXCEPTIONS"
        title="Exceptions"
        description="Accepted risk, for a fixed time. Each was asked for with a reason and approved by a second person; none changes a deadline, none renews, and an exploited CVE giving total control is never excepted. When one ends, its finding's deadline applies again."
      />
      {done && (
        <Notice tone="success" role="status">
          {done}
        </Notice>
      )}
      {page.state === "loading" && <Loading what="risk exceptions" />}
      {page.state === "error" && <Notice tone="error">{page.message}</Notice>}
      {page.state === "ready" && (
        <>
          <Tiles counts={page.data.counts} />
          <Section
            title="Exceptions"
            aside={
              <SelectField
                label="Show"
                value={status}
                onChange={(ev) => setStatus(ev.target.value)}
              >
                <option value="active">In force</option>
                <option value="expired">Ended</option>
                <option value="revoked">Revoked</option>
                <option value="all">All</option>
              </SelectField>
            }
          >
            {page.data.items.length === 0 ? (
              <Empty>
                {status === "active"
                  ? "No risk is being carried: every open finding is on its deadline."
                  : "None."}
              </Empty>
            ) : (
              <div className="overflow-x-auto">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Finding</th>
                      <th scope="col">Why</th>
                      <th scope="col">Who</th>
                      <th scope="col">Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {page.data.items.map((e) => (
                      <Row
                        key={e.id}
                        e={e}
                        canRevoke={session.can("exceptions:approve")}
                        onDone={onDone}
                      />
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Section>
          <p className="text-xs text-ink-faint">
            <Label tone="muted">HOW</Label> Ask on a finding (Vulnerabilities,
            open it). A Vulnerability Manager decides on Approvals. Up to 90
            days, or 14 for a CVE in CISA KEV.
          </p>
        </>
      )}
    </>
  );
}

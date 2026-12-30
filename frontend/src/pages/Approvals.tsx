import { useState } from "react";
import { useSession } from "../auth/session";
import { isApprovalList, isApprovalRecord, type Approval, type ApprovalStatus } from "../lib/api/schemas";
import { Button, ButtonRow, Empty, Label, Loading, Notice, PageHeader, Section, Status, TextAreaField, When, type Tone } from "../ui/primitives";
import { errorText, useResource } from "./useResource";

const STATUS_TONE: Record<ApprovalStatus, Tone> = {
  PENDING: "brass",
  APPROVED: "ok",
  REJECTED: "bad",
  CANCELLED: "neutral",
  EXPIRED: "neutral",
  FAILED: "warn",
};
const STATUS_WORD: Record<ApprovalStatus, string> = {
  PENDING: "Waiting",
  APPROVED: "Approved",
  REJECTED: "Rejected",
  CANCELLED: "Withdrawn",
  EXPIRED: "Expired",
  FAILED: "Failed on execution",
};

function Decide({ approval, onDone }: { approval: Approval; onDone: (message: string) => void }) {
  const session = useSession();
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const act = async (verb: "approve" | "reject" | "cancel") => {
    setBusy(true);
    setError(null);
    try {
      const body = verb === "cancel" ? undefined : verb === "reject" ? { note } : note ? { note } : {};
      await session.call(`/api/v1/approvals/${approval.id}/${verb}`, isApprovalRecord, {
        method: "POST",
        ...(body !== undefined ? { body } : {}),
      });
      onDone(
        verb === "approve" ? "Approved. The action ran and was recorded in the audit log." : verb === "reject" ? "Rejected. Nothing changed." : "Request withdrawn.",
      );
    } catch (failure) {
      setError(errorText(failure));
      setBusy(false);
    }
  };

  return (
    <div className="flex flex-col gap-3 pt-1">
      {error && <Notice tone="error">{error}</Notice>}
      {approval.can_decide && (
        <TextAreaField
          label="Note for the record"
          hint="Required to reject. Kept in the audit log."
          maxLength={500}
          value={note}
          onChange={(e) => setNote(e.target.value)}
        />
      )}
      <ButtonRow>
        {approval.can_decide && (
          <>
            <Button variant="primary" size="sm" disabled={busy} onClick={() => void act("approve")}>
              Approve and run
            </Button>
            <Button size="sm" disabled={busy || note.trim().length === 0} onClick={() => void act("reject")}>
              Reject
            </Button>
          </>
        )}
        {approval.can_cancel && (
          <Button size="sm" disabled={busy} onClick={() => void act("cancel")}>
            Withdraw my request
          </Button>
        )}
      </ButtonRow>
    </div>
  );
}

const TARGET_WORD: Record<string, string> = {
  user: "Account",
  finding: "Finding",
  integration: "Integration",
  scan_scope: "Scan scope",
};

const listed = (v: unknown): string => (Array.isArray(v) && v.length > 0 ? v.map(String).join(", ") : "none");

/** Everything a scan scope would allow, so the approver sees exactly what they agree to (ADR-0023). */
function ScopeAsked({ payload }: { payload: Record<string, unknown> }) {
  const addresses = typeof payload["addresses"] === "number" ? payload["addresses"] : null;
  const cadence = typeof payload["cadence_days"] === "number" ? payload["cadence_days"] : null;
  return (
    <dl className="grid grid-cols-[max-content_1fr] gap-x-3 gap-y-0.5 text-xs text-ink-muted">
      <dt>Networks</dt>
      <dd className="font-mono text-ink-soft">
        {listed(payload["networks"])}
        {addresses !== null && <span className="font-sans text-ink-faint"> ({addresses.toLocaleString()} addresses)</span>}
      </dd>
      <dt>Left out</dt>
      <dd className="font-mono">{listed(payload["excluded"])}</dd>
      <dt>Hours</dt>
      <dd>{typeof payload["hours"] === "string" ? payload["hours"] : "as proposed"}</dd>
      <dt>Regular scan</dt>
      <dd>{cadence === null ? "none: only when someone asks" : `every ${cadence} ${cadence === 1 ? "day" : "days"}`}</dd>
      {typeof payload["replaces_id"] === "string" && (
        <>
          <dt>Replaces</dt>
          <dd>the scope of the same name, which retires when this is approved</dd>
        </>
      )}
    </dl>
  );
}

function Row({ approval, onDone }: { approval: Approval; onDone: (message: string) => void }) {
  const open = approval.status === "PENDING" && (approval.can_decide || approval.can_cancel);
  return (
    <tr>
      <td>
        <div className="flex flex-col gap-1">
          <span>{approval.description}</span>
          <span className="text-xs text-ink-muted">
            {TARGET_WORD[approval.target_type] ?? "Integration"}: <span className="text-ink-soft">{approval.target_label}</span>
          </span>
          {approval.target_type === "finding" && typeof approval.payload?.["days"] === "number" && (
            <span className="text-xs text-ink-muted">
              For {String(approval.payload["days"])} days from approval
              {approval.payload?.["kev"] === true ? " · the CVE is in CISA KEV" : ""}
            </span>
          )}
          {approval.target_type === "scan_scope" && approval.payload && <ScopeAsked payload={approval.payload} />}
          {approval.reason && <span className="text-xs text-ink-faint">Reason: “{approval.reason}”</span>}
          {approval.decision_note && approval.status !== "PENDING" && (
            <span className="text-xs text-ink-faint">Decision note: {approval.decision_note}</span>
          )}
          {open && <Decide approval={approval} onDone={onDone} />}
          {approval.status === "PENDING" && !approval.can_decide && !approval.can_cancel && (
            <span className="text-xs text-ink-faint">This request is about your account, so someone else decides it.</span>
          )}
        </div>
      </td>
      <td className="whitespace-nowrap">
        <div className="flex flex-col gap-1">
          <span>{approval.requested_by.label}</span>
          <When iso={approval.requested_at} />
        </div>
      </td>
      <td className="whitespace-nowrap">
        <div className="flex flex-col gap-1">
          <Status tone={STATUS_TONE[approval.status]}>{STATUS_WORD[approval.status]}</Status>
          {approval.status === "PENDING" ? (
            <span className="text-xs text-ink-faint">
              Expires <When iso={approval.expires_at} />
            </span>
          ) : (
            approval.decided_by && <span className="text-xs text-ink-faint">by {approval.decided_by.label}</span>
          )}
        </div>
      </td>
    </tr>
  );
}

export function Approvals() {
  const [list, reload] = useResource("/api/v1/approvals", isApprovalList);
  const [done, setDone] = useState<string | null>(null);
  const onDone = (message: string) => {
    setDone(message);
    reload();
  };
  const items = list.state === "ready" ? list.data.items : [];
  const pending = items.filter((a) => a.status === "PENDING");
  const closed = items.filter((a) => a.status !== "PENDING");
  const forMe = pending.filter((a) => a.can_decide).length;

  return (
    <>
      <PageHeader
        crumb="04 RESPONSE / APPROVALS"
        title="Approvals"
        description="High-risk actions never run on one person's word. Granting administrator access, removing an administrator's MFA, pausing or disconnecting a live security tool, and accepting a finding's risk each wait here for a second person."
      />
      {done && <Notice tone="success">{done}</Notice>}
      {list.state === "loading" && <Loading what="approval requests" />}
      {list.state === "error" && <Notice tone="error">{list.message}</Notice>}
      {list.state === "ready" && (
        <>
          <Section title="Waiting" aside={forMe > 0 ? <Label>{`${forMe} FOR YOU`}</Label> : undefined}>
            {pending.length === 0 ? (
              <Empty>Nothing is waiting for approval.</Empty>
            ) : (
              <div className="overflow-x-auto">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Request</th>
                      <th scope="col">Asked by</th>
                      <th scope="col">Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {pending.map((a) => (
                      <Row key={a.id} approval={a} onDone={onDone} />
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Section>
          <Section title="Decided">
            {closed.length === 0 ? (
              <Empty>No decisions yet.</Empty>
            ) : (
              <div className="overflow-x-auto">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Request</th>
                      <th scope="col">Asked by</th>
                      <th scope="col">Outcome</th>
                    </tr>
                  </thead>
                  <tbody>
                    {closed.map((a) => (
                      <Row key={a.id} approval={a} onDone={onDone} />
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Section>
        </>
      )}
    </>
  );
}

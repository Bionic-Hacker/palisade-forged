import { useState } from "react";
import { useSession } from "../auth/session";
import { isAuditPage, isChainStatus, type AuditEntry, type ChainStatus } from "../lib/api/schemas";
import { Button, Empty, Label, Loading, Notice, PageHeader, Section, Status, When } from "../ui/primitives";
import { errorText, useResource } from "./useResource";

const RESULT_TONE = { success: "ok", failure: "warn", denied: "bad" } as const;

function Verify() {
  const session = useSession();
  const [chain, setChain] = useState<ChainStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  if (!session.can("audit:verify")) return null;
  const verify = async () => {
    setBusy(true);
    setError(null);
    try {
      setChain(await session.call("/api/v1/audit-logs/verify", isChainStatus));
    } catch (failure) {
      setError(errorText(failure));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="flex flex-col items-end gap-2">
      <Button onClick={() => void verify()} disabled={busy}>
        {busy ? "Verifying…" : "Verify the chain"}
      </Button>
      {error && <Notice tone="error">{error}</Notice>}
      {chain &&
        (chain.intact ? (
          <Notice tone="success">
            Intact: {chain.records_checked} records re-hashed, head <span className="font-mono">{chain.head_hash.slice(0, 12)}…</span>
          </Notice>
        ) : (
          <Notice tone="error">
            Broken at record {chain.first_break_seq}: {chain.problem}
          </Notice>
        ))}
    </div>
  );
}

function Entries({ items }: { items: AuditEntry[] }) {
  return (
    <div className="overflow-x-auto">
      <table>
        <thead>
          <tr>
            <th scope="col">#</th>
            <th scope="col">When</th>
            <th scope="col">Who</th>
            <th scope="col">Action</th>
            <th scope="col">Result</th>
            <th scope="col">Hash</th>
          </tr>
        </thead>
        <tbody>
          {items.map((e) => (
            <tr key={e.id}>
              <td className="font-mono text-xs text-ink-faint">{e.seq}</td>
              <td className="whitespace-nowrap">
                <When iso={e.occurred_at} />
              </td>
              <td>
                <div className="flex flex-col">
                  <span>{e.actor_label}</span>
                  {e.source_ip && <span className="font-mono text-xs text-ink-faint">{e.source_ip}</span>}
                </div>
              </td>
              <td>
                <div className="flex flex-col">
                  <span className="font-mono text-xs">{e.action}</span>
                  {e.resource_type && (
                    <span className="text-xs text-ink-faint">
                      {e.resource_type}
                      {e.resource_id ? ` ${e.resource_id}` : ""}
                    </span>
                  )}
                </div>
              </td>
              <td className="whitespace-nowrap">
                <Status tone={RESULT_TONE[e.result] ?? "neutral"}>{e.result}</Status>
              </td>
              <td className="font-mono text-xs text-ink-faint">{e.record_hash.slice(0, 10)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function AuditLog() {
  const [before, setBefore] = useState<number | null>(null);
  const [page] = useResource(`/api/v1/audit-logs?limit=50${before ? `&before_seq=${before}` : ""}`, isAuditPage);
  return (
    <>
      <PageHeader
        crumb="06 PLATFORM / AUDIT LOG"
        title="Audit log"
        description="Every security-relevant action, append-only, each record hashed over the one before it. Editing or deleting any record breaks the chain, and verification shows where."
        actions={<Verify />}
      />
      <Section title="Records" aside={<Label tone="muted">APPEND-ONLY</Label>}>
        {page.state === "loading" && <Loading what="the audit log" />}
        {page.state === "error" && <Notice tone="error">{page.message}</Notice>}
        {page.state === "ready" &&
          (page.data.items.length === 0 ? (
            <Empty>No records yet.</Empty>
          ) : (
            <>
              <Entries items={page.data.items} />
              <div className="flex gap-3">
                {before !== null && (
                  <Button size="sm" onClick={() => setBefore(null)}>
                    Newest
                  </Button>
                )}
                {page.data.next_before_seq !== null && (
                  <Button size="sm" onClick={() => setBefore(page.data.next_before_seq)}>
                    Older
                  </Button>
                )}
              </div>
            </>
          ))}
      </Section>
    </>
  );
}

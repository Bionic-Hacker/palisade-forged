import { useState } from "react";

import { useSession } from "../auth/session";
import { type CertificationClass, isFedrampSettings } from "../lib/api/schemas";
import {
  Button,
  Label,
  Notice,
  Section,
  SelectField,
  TextField,
  When,
} from "../ui/primitives";
import { errorText, useResource } from "./useResource";

const REPORTS = [
  {
    kind: "vdt",
    title: "Vulnerability Detail Report",
    rule: "VER-RPT-VDT",
    what: "every vulnerability not accepted: open, mitigated or fixed in the period",
    last: "vdt_reported_to",
  },
  {
    kind: "avi",
    title: "Accepted Vulnerability Info",
    rule: "VER-RPT-AVI",
    what: "every accepted one, with why: a risk exception in force, or not fixed within 192 days of evaluation",
    last: "avi_reported_to",
  },
] as const;

/** FedRAMP's vulnerability reports (ADR-0022): settings, and the two downloads. */
export function FedrampReports() {
  const session = useSession();
  const [settings, reload] = useResource(
    session.can("reports:read") ? "/api/v1/fedramp/settings" : null,
    isFedrampSettings,
  );
  const [editing, setEditing] = useState(false);
  const [cls, setCls] = useState<CertificationClass>("C");
  const [uri, setUri] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const [simulated, setSimulated] = useState(false);

  if (!session.can("reports:read") || settings.state === "loading") return null;
  if (settings.state === "error")
    return (
      <Section title="FedRAMP vulnerability reports">
        <Notice tone="error">{settings.message}</Notice>
      </Section>
    );
  const s = settings.data;
  const canConfigure = session.can("reports:configure");
  const canExport = session.can("reports:export");

  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      await session.call("/api/v1/fedramp/settings", isFedrampSettings, {
        method: "PUT",
        body: { certification_class: cls, package_uri: uri },
      });
      setEditing(false);
      reload();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const download = async (kind: string) => {
    setBusy(true);
    setError(null);
    setDone(null);
    try {
      const query = simulated ? "?include_simulated=true" : "";
      const blob = await session.download(
        `/api/v1/fedramp/reports/${kind}${query}`,
      );
      const name = `fedramp-${kind}-${new Date().toISOString().slice(0, 10)}.json`;
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = name;
      a.click();
      URL.revokeObjectURL(url);
      setDone(
        simulated
          ? `Downloaded ${name}, with simulated data marked SIMULATED. It does not move where the next real report starts.`
          : `Downloaded ${name}. The next one starts where this one ended.`,
      );
      reload();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Section
      title="FedRAMP vulnerability reports"
      aside={<Label tone="muted">FedRAMP JSON Schemas · 2026-06-24</Label>}
    >
      <p className="max-w-3xl text-[15px] text-ink-muted">
        FedRAMP&apos;s Consolidated Rules for 2026 report vulnerabilities by the
        provider&apos;s own evaluation: likely exploitable, internet-reachable,
        and a Potential Agency Impact N-rating, recorded on each finding. Each
        report covers everything since the previous one. Live tools only.
        Palisade produces the reports in FedRAMP&apos;s format; it is not
        FedRAMP certified and claims compliance with no framework.
      </p>
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-[15px]">
        <dt className="text-ink-faint">Certification class</dt>
        <dd>Class {s.certification_class} timeframes decide what is overdue</dd>
        <dt className="text-ink-faint">Package link</dt>
        <dd className="break-all">{s.package_uri ?? "Not set"}</dd>
        <dt className="text-ink-faint">Awaiting evaluation</dt>
        <dd>
          {s.unevaluated === 0
            ? "Every open finding is evaluated"
            : `${s.unevaluated} open finding${s.unevaluated === 1 ? "" : "s"} (Vulnerabilities, open one, FedRAMP evaluation)`}
        </dd>
        {s.updated_by && (
          <>
            <dt className="text-ink-faint">Settings changed</dt>
            <dd>
              by {s.updated_by}, <When iso={s.updated_at} />
            </dd>
          </>
        )}
      </dl>
      {canConfigure && !editing && (
        <div>
          <Button
            size="sm"
            onClick={() => {
              setCls(s.certification_class);
              setUri(s.package_uri ?? "");
              setEditing(true);
            }}
          >
            Change FedRAMP settings
          </Button>
        </div>
      )}
      {editing && (
        <div className="flex flex-wrap items-end gap-4">
          <SelectField
            label="Certification class"
            value={cls}
            onChange={(e) => setCls(e.target.value as CertificationClass)}
          >
            <option value="B">Class B</option>
            <option value="C">Class C</option>
            <option value="D">Class D</option>
          </SelectField>
          <div className="min-w-[24rem] flex-1">
            <TextField
              label="Certification Package Overview link (https)"
              value={uri}
              maxLength={2048}
              onChange={(e) => setUri(e.target.value)}
            />
          </div>
          <Button
            size="sm"
            variant="primary"
            disabled={busy}
            onClick={() => void save()}
          >
            Save
          </Button>
          <Button size="sm" onClick={() => setEditing(false)}>
            Cancel
          </Button>
        </div>
      )}
      {canExport && (
        <ul className="flex flex-col gap-2">
          {REPORTS.map((r) => (
            <li key={r.kind} className="flex flex-wrap items-center gap-3">
              <Button
                size="sm"
                disabled={busy || !s.configured}
                onClick={() => void download(r.kind)}
              >
                Download the {r.title} (JSON)
              </Button>
              <span className="text-xs text-ink-faint">
                {r.rule}: {r.what}.{" "}
                {s[r.last] ? (
                  <>
                    Continues from <When iso={s[r.last]} />.
                  </>
                ) : (
                  "The first covers the last month."
                )}
              </span>
            </li>
          ))}
        </ul>
      )}
      {canExport && (
        <label className="flex items-center gap-2 text-[15px] text-ink-muted">
          <input
            type="checkbox"
            checked={simulated}
            onChange={(e) => setSimulated(e.target.checked)}
          />
          Include simulated data, for a demo (each entry marked SIMULATED)
        </label>
      )}
      {canExport && !s.configured && (
        <p className="text-xs text-ink-faint">
          Set the Certification Package Overview link first: every FedRAMP
          report names it.
        </p>
      )}
      {error && (
        <Notice tone="error" role="alert">
          {error}
        </Notice>
      )}
      {done && <Notice tone="success">{done}</Notice>}
    </Section>
  );
}

import { useState } from "react";

import { errorText } from "./useResource";
import { useSession } from "../auth/session";
import { Button, Label, Notice, Section, SelectField } from "../ui/primitives";

/** The POA&M in NIST OSCAL 1.2.3 JSON (ADR-0021): for tools that read OSCAL, not a FedRAMP
 * submission. Only for a role that may export reports. */
export function PoamExport() {
  const session = useSession();
  const [closedDays, setClosedDays] = useState("90");
  const [simulated, setSimulated] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);

  if (!session.can("reports:export")) return null;

  const download = async () => {
    setBusy(true);
    setError(null);
    setDone(null);
    try {
      const query = new URLSearchParams({
        closed_days: closedDays,
        include_simulated: String(simulated),
      });
      const blob = await session.download(
        `/api/v1/reports/poam?${query.toString()}`,
      );
      const name = `poam-${new Date().toISOString().slice(0, 10)}.json`;
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = name;
      a.click();
      URL.revokeObjectURL(url);
      setDone(`Downloaded ${name}.`);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Section
      title="Plan of Action and Milestones (OSCAL)"
      aside={<Label tone="muted">NIST OSCAL 1.2.3 · JSON</Label>}
    >
      <p className="max-w-3xl text-[15px] text-ink-muted">
        Every open finding as a POA&amp;M item, with its deadline as the
        milestone, the fix the tool names, and an approved exception as a
        deviation. Closed findings stay in for the window you choose. It is
        valid OSCAL that compliance tools can read; it is not a FedRAMP
        submission, and claims compliance with no framework.
      </p>
      <div className="flex flex-wrap items-end gap-4">
        <SelectField
          label="Closed findings"
          value={closedDays}
          onChange={(e) => setClosedDays(e.target.value)}
        >
          <option value="0">Leave them out</option>
          <option value="30">Closed in the last 30 days</option>
          <option value="90">Closed in the last 90 days</option>
          <option value="366">Closed in the last year</option>
        </SelectField>
        <label className="flex items-center gap-2 self-end pb-2 text-[15px] text-ink-muted">
          <input
            type="checkbox"
            checked={simulated}
            onChange={(e) => setSimulated(e.target.checked)}
          />
          Include simulated data (labelled SIMULATED)
        </label>
        <Button size="sm" disabled={busy} onClick={() => void download()}>
          Download the POA&amp;M (OSCAL JSON)
        </Button>
      </div>
      {error && (
        <Notice tone="error" role="alert">
          {error}
        </Notice>
      )}
      {done && <Notice tone="success">{done}</Notice>}
    </Section>
  );
}

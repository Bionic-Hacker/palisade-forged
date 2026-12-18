import { useState } from "react";

import { useSession } from "../auth/session";
import {
  type Evaluation,
  type Mitigation,
  PAIN_LABELS,
  type Vulnerability,
  isEvaluation,
  isEvaluationHistory,
} from "../lib/api/schemas";
import {
  Button,
  Label,
  Notice,
  SelectField,
  TextAreaField,
  TextField,
  When,
} from "../ui/primitives";
import { errorText, useResource } from "./useResource";

const MITIGATION_LABELS: Record<Mitigation, string> = {
  none: "Not mitigated",
  partial: "Partially mitigated",
  full: "Fully mitigated (negligible risk, still detected)",
};

function summary(e: Evaluation): string {
  if (e.false_positive) return "False positive";
  return [
    `PAIN-${e.pain ?? "?"}`,
    e.likely_exploitable ? "likely exploitable" : "not likely exploitable",
    e.internet_reachable ? "internet-reachable" : "not internet-reachable",
    e.mitigation === "none"
      ? null
      : MITIGATION_LABELS[e.mitigation].split(" (")[0],
  ]
    .filter(Boolean)
    .join(" · ");
}

/** FedRAMP's evaluation of one finding (VER-EVA, ADR-0022): the three judgments FedRAMP's rules
 * make the provider's, recorded by an engineer, every one kept. */
export function FedrampEvaluation({ v }: { v: Vulnerability }) {
  const session = useSession();
  const [history, reload] = useResource(
    `/api/v1/vulnerabilities/${v.id}/evaluations`,
    isEvaluationHistory,
  );
  const [open, setOpen] = useState(false);
  const [irv, setIrv] = useState<boolean | null>(null);
  const [lev, setLev] = useState<boolean | null>(null);
  const [pain, setPain] = useState("");
  const [falsePositive, setFalsePositive] = useState(false);
  const [mitigation, setMitigation] = useState<Mitigation>("none");
  const [impact, setImpact] = useState("");
  const [notes, setNotes] = useState("");
  const [nextAt, setNextAt] = useState("");
  const [nextTarget, setNextTarget] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (history.state === "loading")
    return (
      <p className="mt-3 text-ink-faint">Loading the FedRAMP evaluation…</p>
    );
  if (history.state === "error")
    return (
      <div className="mt-3">
        <Notice tone="error">{history.message}</Notice>
      </div>
    );
  const items = history.data.items;
  const current = items.at(-1);
  const suggestion = history.data.suggestion;
  const canEvaluate =
    session.can("vulnerabilities:triage") && v.status === "open";

  const start = () => {
    setIrv(
      current ? current.internet_reachable : suggestion.internet_reachable,
    );
    setLev(
      current ? current.likely_exploitable : suggestion.likely_exploitable,
    );
    setPain(current?.pain != null ? String(current.pain) : "");
    setFalsePositive(false);
    setMitigation(current?.mitigation ?? "none");
    setImpact(current?.potential_agency_impact ?? "");
    setNotes("");
    setNextAt("");
    setNextTarget("");
    setError(null);
    setOpen(true);
  };

  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      await session.call(
        `/api/v1/vulnerabilities/${v.id}/evaluations`,
        isEvaluation,
        {
          method: "POST",
          body: {
            internet_reachable: irv,
            likely_exploitable: lev,
            pain: falsePositive || pain === "" ? null : Number(pain),
            false_positive: falsePositive,
            mitigation,
            potential_agency_impact: impact,
            notes,
            next_reduction_at:
              nextAt && !falsePositive
                ? new Date(`${nextAt}T12:00:00Z`).toISOString()
                : null,
            next_reduction_target:
              nextAt && nextTarget !== "" && !falsePositive
                ? Number(nextTarget)
                : null,
          },
        },
      );
      setOpen(false);
      reload();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const yesNo = (
    label: string,
    value: boolean | null,
    set: (b: boolean) => void,
    why: string,
  ) => (
    <fieldset className="flex flex-col gap-1">
      <legend className="text-[15px] font-medium">{label}</legend>
      <div className="flex gap-4 text-[15px]">
        <label className="flex items-center gap-1">
          <input
            type="radio"
            checked={value === true}
            onChange={() => set(true)}
          />
          Yes
        </label>
        <label className="flex items-center gap-1">
          <input
            type="radio"
            checked={value === false}
            onChange={() => set(false)}
          />
          No
        </label>
      </div>
      <p className="text-xs text-ink-faint">Suggested: {why}</p>
    </fieldset>
  );

  return (
    <section
      aria-label="FedRAMP evaluation"
      className="mt-3 flex flex-col gap-2 border-t border-rule pt-3 text-[15px]"
    >
      <div className="flex flex-wrap items-center gap-2">
        <Label tone="muted">FEDRAMP EVALUATION</Label>
        {current ? (
          <span>
            {summary(current)}, by {current.evaluated_by},{" "}
            <When iso={current.evaluated_at} />
          </span>
        ) : (
          <span className="text-ink-faint">
            Not evaluated yet. FedRAMP&apos;s reports show it as not evaluated
            until someone does.
          </span>
        )}
      </div>
      {current?.potential_agency_impact && (
        <p className="text-ink-faint">
          Agency impact: {current.potential_agency_impact}
        </p>
      )}
      {current?.next_reduction_at && (
        <p className="text-ink-faint">
          Next: down to PAIN-{current.next_reduction_target} by{" "}
          <When iso={current.next_reduction_at} />
        </p>
      )}
      {items.length > 1 && (
        <ol
          aria-label="Earlier evaluations"
          className="flex flex-col gap-0.5 text-xs text-ink-faint"
        >
          {items
            .slice(0, -1)
            .reverse()
            .map((e) => (
              <li key={e.id}>
                {summary(e)}, by {e.evaluated_by}, <When iso={e.evaluated_at} />
              </li>
            ))}
        </ol>
      )}
      {canEvaluate && !open && (
        <div>
          <Button size="sm" onClick={start}>
            {current ? "Evaluate again" : "Evaluate"}
          </Button>
        </div>
      )}
      {open && (
        <div className="flex flex-col gap-3 rounded border border-rule p-3">
          <p className="text-xs text-ink-faint">
            FedRAMP&apos;s rules make these the provider&apos;s judgments, in
            the context of your service. A severity score can inform the rating
            but does not decide it. Every evaluation is kept; a new one is how
            you correct or lower it.
          </p>
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={falsePositive}
              onChange={(e) => setFalsePositive(e.target.checked)}
            />
            False positive: not actually present in an exploitable state
          </label>
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {yesNo(
              "Likely exploitable (LEV)?",
              lev,
              setLev,
              `${suggestion.likely_exploitable ? "yes" : "no"}. ${suggestion.likely_exploitable_why}`,
            )}
            {yesNo(
              "Internet-reachable (IRV)?",
              irv,
              setIrv,
              `${suggestion.internet_reachable ? "yes" : "no"}. ${suggestion.internet_reachable_why}`,
            )}
          </div>
          {!falsePositive && (
            <>
              <SelectField
                label="Potential Agency Impact N-rating (PAIN)"
                value={pain}
                onChange={(e) => setPain(e.target.value)}
              >
                <option value="">Choose a rating</option>
                {[5, 4, 3, 2, 1, 0].map((n) => (
                  <option key={n} value={String(n)}>
                    {PAIN_LABELS[n]}
                  </option>
                ))}
              </SelectField>
              <SelectField
                label="Mitigation"
                value={mitigation}
                onChange={(e) => setMitigation(e.target.value as Mitigation)}
              >
                {(Object.keys(MITIGATION_LABELS) as Mitigation[]).map((m) => (
                  <option key={m} value={m}>
                    {MITIGATION_LABELS[m]}
                  </option>
                ))}
              </SelectField>
              <TextAreaField
                label="Potential agency impact, in words (optional)"
                value={impact}
                rows={2}
                maxLength={2000}
                onChange={(e) => setImpact(e.target.value)}
              />
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                <TextField
                  label="Next reduction planned by (optional)"
                  type="date"
                  value={nextAt}
                  onChange={(e) => setNextAt(e.target.value)}
                />
                <SelectField
                  label="Down to"
                  value={nextTarget}
                  onChange={(e) => setNextTarget(e.target.value)}
                  disabled={!nextAt}
                >
                  <option value="">Choose</option>
                  {[4, 3, 2, 1, 0]
                    .filter((n) => pain === "" || n < Number(pain))
                    .map((n) => (
                      <option key={n} value={String(n)}>
                        PAIN-{n}
                      </option>
                    ))}
                </SelectField>
              </div>
            </>
          )}
          <TextAreaField
            label={
              falsePositive
                ? "Why it is a false positive"
                : "Notes for the report (optional)"
            }
            value={notes}
            rows={2}
            maxLength={4000}
            onChange={(e) => setNotes(e.target.value)}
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
              disabled={
                busy ||
                irv === null ||
                lev === null ||
                (!falsePositive && pain === "") ||
                (falsePositive && notes.trim() === "")
              }
              onClick={() => void save()}
            >
              Save the evaluation
            </Button>
            <Button size="sm" onClick={() => setOpen(false)}>
              Cancel
            </Button>
          </div>
        </div>
      )}
    </section>
  );
}

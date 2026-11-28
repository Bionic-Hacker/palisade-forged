// Where a piece of data came from, shown the same way everywhere (ADR-0006).
import type { Provenance } from "../lib/api/schemas";
import { Label } from "./primitives";

export const PROVENANCE_NOTE: Record<Provenance, string> = {
  LIVE: "Live data: counts towards posture",
  IMPORTED: "Imported files: counts towards posture",
  MANUAL: "Entered by people",
  SIMULATED: "Simulated: shown, never counted",
  DEMO: "Demo data: shown, never counted",
};

export function ProvenanceLabel({ provenance }: { provenance: Provenance }) {
  return (
    <span title={PROVENANCE_NOTE[provenance]}>
      <Label tone={provenance === "LIVE" || provenance === "IMPORTED" ? "brass" : "muted"}>{provenance}</Label>
    </span>
  );
}

import type { NavItem } from "../shell/navigation";
import { PageHeader, Section } from "../ui/primitives";

/** A module that is designed but not built. It says so: no sample data posing as real. */
export function Planned({ item, group }: { item: NavItem; group: string }) {
  return (
    <>
      <PageHeader crumb={`${group} / ${item.label.toUpperCase()}`} title={item.label} description={item.summary} />
      <Section title="Not built yet">
        <p className="m-0 max-w-[72ch] text-[13px] text-ink-muted">
          This module is part of the design and arrives with its data source in a later phase. Until then Palisade Forged
          shows nothing here rather than sample data, so nothing on screen can be mistaken for real security data.
        </p>
      </Section>
    </>
  );
}

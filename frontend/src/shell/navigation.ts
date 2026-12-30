// The sidebar, compartment by compartment (the approved prototype's information architecture).
//
// Each entry names the permission that makes it visible. Hiding is courtesy, not control: the
// API refuses every request the role cannot make, whatever the interface shows. Entries whose
// module has not been built say so plainly rather than showing sample data.

export interface NavItem {
  path: string;
  label: string;
  /** Visible to roles holding this permission; null means every signed-in account. */
  permission: string | null;
  /** Built, or planned for a later slice. */
  ready: boolean;
  summary: string;
}

export interface NavGroup {
  number: string;
  label: string;
  items: NavItem[];
}

export const NAVIGATION: NavGroup[] = [
  {
    number: "01",
    label: "Overview",
    items: [
      { path: "/", label: "Command Overview", permission: null, ready: true, summary: "Platform health and your access." },
      {
        path: "/report",
        label: "Manager Report",
        permission: "reports:read",
        ready: true,
        summary: "Remediation deadlines met, missed and accepted, time to fix and what is open now, from live and imported data only.",
      },
    ],
  },
  {
    number: "02",
    label: "Exposure",
    items: [
      {
        path: "/vulnerabilities",
        label: "Vulnerabilities",
        permission: "vulnerabilities:read",
        ready: true,
        summary: "CVEs in the packages your tools report (Wazuh first), grouped into the upgrades that fix them, each with its history.",
      },
      {
        path: "/assets",
        label: "Assets",
        permission: "assets:read",
        ready: true,
        summary: "Hosts reported by connected tools (Wazuh agents first), each with where the record came from.",
      },
      {
        path: "/scans",
        label: "Scans",
        permission: "scans:read",
        ready: true,
        summary: "Greenbone scans inside scopes a second person approved, at the scope's hours, started and stopped by the worker.",
      },
      {
        path: "/exceptions",
        label: "Exceptions",
        permission: "exceptions:read",
        ready: true,
        summary: "Accepted risk for a fixed time, approved by a second person; never renewed, never for an exploited CVE giving total control.",
      },
    ],
  },
  {
    number: "03",
    label: "Monitoring",
    items: [
      {
        path: "/detections",
        label: "Detections",
        permission: "alerts:read",
        ready: true,
        summary: "Alerts from connected tools (Wazuh first), each with its severity, MITRE ATT&CK technique and host.",
      },
      {
        path: "/incidents",
        label: "Incidents",
        permission: "cases:read",
        ready: false,
        summary: "Investigation cases with evidence and a timeline.",
      },
    ],
  },
  {
    number: "04",
    label: "Response",
    items: [
      {
        path: "/approvals",
        label: "Approvals",
        permission: null,
        ready: true,
        summary: "High-risk actions waiting for a second person.",
      },
      {
        path: "/endpoints",
        label: "Endpoints",
        permission: "response:execute",
        ready: false,
        summary: "Velociraptor collection and containment, each action approved and audited.",
      },
    ],
  },
  {
    number: "05",
    label: "Assurance",
    items: [
      {
        path: "/controls",
        label: "Controls and Evidence",
        permission: "audit:read",
        ready: false,
        summary: "Controls mapped to evidence the platform produces, ready for an auditor.",
      },
    ],
  },
  {
    number: "06",
    label: "Platform",
    items: [
      {
        path: "/integrations",
        label: "Integrations",
        permission: "integrations:read",
        ready: true,
        summary: "Connected tools, their health and their credentials.",
      },
      { path: "/audit", label: "Audit Log", permission: "audit:read", ready: true, summary: "Every action, hash-chained." },
      {
        path: "/administration",
        label: "Administration",
        permission: "users:read",
        ready: true,
        summary: "Accounts, roles and MFA.",
      },
    ],
  },
];

export function visibleNavigation(can: (permission: string) => boolean): NavGroup[] {
  return NAVIGATION.map((group) => ({
    ...group,
    items: group.items.filter((item) => item.permission === null || can(item.permission)),
  })).filter((group) => group.items.length > 0);
}

export function findItem(path: string): NavItem | undefined {
  return NAVIGATION.flatMap((g) => g.items).find((item) => item.path === path);
}

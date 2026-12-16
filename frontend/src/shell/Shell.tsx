import { useEffect, useRef, useState, type ReactNode } from "react";
import { NavLink, useLocation } from "react-router-dom";
import { useSession } from "../auth/session";
import {
  isApprovalList,
  isAuditPage,
  ROLE_LABELS,
  type AuditEntry,
  type Profile,
} from "../lib/api/schemas";
import { Button, Wordmark } from "../ui/primitives";
import { ThemeSwitch } from "../ui/ThemeSwitch";
import { findItem, visibleNavigation } from "./navigation";

function initials(name: string): string {
  const parts = name.trim().split(/\s+/);
  return (
    (
      (parts[0]?.[0] ?? "") +
      (parts.length > 1 ? (parts[parts.length - 1]?.[0] ?? "") : "")
    ).toUpperCase() || "?"
  );
}

function usePendingApprovals(): number | null {
  const session = useSession();
  const [count, setCount] = useState<number | null>(null);
  const { pathname } = useLocation();
  useEffect(() => {
    let live = true;
    session
      .call("/api/v1/approvals?status=PENDING", isApprovalList)
      .then(
        (list) =>
          live && setCount(list.items.filter((a) => a.can_decide).length),
      )
      .catch(() => live && setCount(null));
    return () => {
      live = false;
    };
    // Refreshed on navigation: deciding a request elsewhere updates the count.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pathname]);
  return count;
}

/** The newest audit record: a read, so loading the shell never writes to the audit log. Full
 * verification re-hashes the whole chain and is itself audited, so it runs only when asked for. */
function useLatestRecord(enabled: boolean): AuditEntry | null {
  const session = useSession();
  const [latest, setLatest] = useState<AuditEntry | null>(null);
  useEffect(() => {
    if (!enabled) return;
    let live = true;
    session
      .call("/api/v1/audit-logs?limit=1", isAuditPage)
      .then((page) => live && setLatest(page.items[0] ?? null))
      .catch(() => live && setLatest(null));
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [enabled]);
  return latest;
}

function TopBar({
  profile,
  pending,
  menuOpen,
  onMenu,
}: {
  profile: Profile;
  pending: number | null;
  menuOpen: boolean;
  onMenu: () => void;
}) {
  const session = useSession();
  return (
    <header className="sticky top-0 z-10 flex min-h-[60px] flex-wrap items-center gap-x-5 gap-y-2.5 border-b border-rule-strong bg-bar px-5 py-2.5 [grid-area:top] sm:px-8">
      <button
        type="button"
        className="h-9 cursor-pointer rounded-flat border border-rule-strong px-3 text-[13px] font-medium hover:border-nickel hover:bg-hover md:hidden"
        aria-expanded={menuOpen}
        aria-controls="main-navigation"
        onClick={onMenu}
      >
        {menuOpen ? "Close" : "Menu"}
      </button>
      <NavLink to="/" aria-label="Palisade Forged home" className="md:hidden">
        <Wordmark />
      </NavLink>
      {profile.tenant && (
        <div className="flex items-center gap-2 rounded-flat border border-rule-strong bg-canvas px-3 py-1.5">
          <small className="text-[10px] tracking-[0.16em] text-ink-faint uppercase">
            Tenant
          </small>
          <span className="text-[13px] font-medium">{profile.tenant.name}</span>
        </div>
      )}
      <span className="flex-1" />
      <NavLink
        to="/approvals"
        className="flex h-9 items-center gap-2 rounded-flat border border-rule-strong px-3.5 text-[13px] font-medium text-ink hover:border-nickel hover:bg-hover hover:text-ink"
      >
        Approvals
        {pending !== null && pending > 0 && (
          <span
            className="grid h-5 min-w-5 place-items-center rounded-full bg-gold px-1.5 font-mono text-[11px] font-semibold text-on-gold"
            aria-label={`${pending} waiting for you`}
          >
            {pending}
          </span>
        )}
      </NavLink>
      <div className="flex items-center gap-2.5">
        <span
          className="grid h-8 w-8 place-items-center rounded-full border border-bronze bg-avatar text-[11px] font-semibold tracking-[0.06em]"
          aria-hidden="true"
        >
          {initials(profile.display_name)}
        </span>
        <div className="hidden flex-col leading-tight sm:flex">
          <span className="text-[13px]">{profile.display_name}</span>
          <small className="text-[11px] text-ink-faint">
            {ROLE_LABELS[profile.role]}
            {profile.mfa_enabled ? " · MFA" : ""}
          </small>
        </div>
      </div>
      <ThemeSwitch />
      <Button size="sm" onClick={() => void session.signOut()}>
        Sign out
      </Button>
    </header>
  );
}

/** A small outline icon for each sidebar section, drawn in the sidebar's text colour. */
function GroupIcon({ label }: { label: string }) {
  const paths: Record<string, string> = {
    Overview: "M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z",
    Exposure: "M12 2.5 20 6v6c0 4.6-3.4 8-8 9.5C7.4 20 4 16.6 4 12V6z",
    Monitoring: "M3 12h4l3-8 4 16 3-8h4",
    Response: "M13 2 4 14h7l-1 8 9-12h-7z",
    Assurance:
      "M9 12l2 2 4-4M12 2.5 20 6v6c0 4.6-3.4 8-8 9.5C7.4 20 4 16.6 4 12V6z",
    Platform:
      "M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM12 2v3M12 19v3M2 12h3M19 12h3M4.9 4.9l2.1 2.1M17 17l2.1 2.1M4.9 19.1 7 17M17 7l2.1-2.1",
  };
  return (
    <svg
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d={paths[label] ?? paths.Overview} />
    </svg>
  );
}

function Sidebar({
  latest,
  open,
}: {
  latest: AuditEntry | null;
  open: boolean;
}) {
  const session = useSession();
  const groups = visibleNavigation(session.can);
  // Sections fold away on request; the choice lasts for this page load only (nothing is stored).
  const [folded, setFolded] = useState<ReadonlySet<string>>(new Set());
  const toggle = (label: string) =>
    setFolded((prev) => {
      const next = new Set(prev);
      if (next.has(label)) next.delete(label);
      else next.add(label);
      return next;
    });
  // Midnight verdigris in both themes. On wide screens it runs the page's full height with the
  // wordmark at its top; on small screens it folds away behind "Menu".
  return (
    <div
      className={`${open ? "block" : "hidden"} bg-sidebar text-sidebar-ink [grid-area:side] md:block`}
    >
      {/* The column carries the verdigris for the page's full height; the menu inside it stays
          in view while the page scrolls. */}
      <nav
        id="main-navigation"
        aria-label="Main"
        className="flex flex-col md:sticky md:top-0 md:h-screen md:overflow-y-auto"
      >
        <NavLink
          to="/"
          aria-label="Palisade Forged home"
          className="hidden h-[60px] flex-none items-center border-b border-sidebar-rule px-5 md:flex"
        >
          <Wordmark onDark />
        </NavLink>
        <div className="flex flex-col py-2">
          {groups.map((group) => {
            const isFolded = folded.has(group.label);
            const listId = `nav-${group.number}`;
            return (
              <div key={group.number} className="py-1">
                <button
                  type="button"
                  className="flex h-9 w-full cursor-pointer items-center gap-2.5 px-5 text-left text-[11.5px] font-semibold tracking-[0.12em] text-sidebar-ink uppercase hover:bg-sidebar-hover"
                  aria-expanded={!isFolded}
                  aria-controls={listId}
                  onClick={() => toggle(group.label)}
                >
                  <GroupIcon label={group.label} />
                  <span className="flex-1">{group.label}</span>
                  <svg
                    width="14"
                    height="14"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="2"
                    className={`text-sidebar-faint transition-transform ${isFolded ? "-rotate-90" : ""}`}
                    aria-hidden="true"
                  >
                    <path d="m6 9 6 6 6-6" />
                  </svg>
                </button>
                <ul
                  id={listId}
                  hidden={isFolded}
                  className="m-0 list-none p-0"
                  aria-label={group.label}
                >
                  {group.items.map((item) => (
                    <li key={item.path}>
                      <NavLink
                        to={item.path}
                        end
                        className={({ isActive }) =>
                          [
                            "flex h-9 items-center gap-3 border-l-[3px] pr-5 pl-[43px] text-[13px]",
                            isActive
                              ? "border-gold bg-sidebar-selected font-medium text-sidebar-gold hover:text-sidebar-gold"
                              : "border-transparent text-sidebar-ink hover:bg-sidebar-hover hover:text-sidebar-ink",
                          ].join(" ")
                        }
                      >
                        <span className="flex-1">{item.label}</span>
                        {!item.ready && (
                          <em className="font-mono text-[10px] text-sidebar-faint not-italic">
                            PLANNED
                          </em>
                        )}
                      </NavLink>
                    </li>
                  ))}
                </ul>
              </div>
            );
          })}
        </div>
        <div className="mt-auto flex flex-col gap-1 border-t border-sidebar-rule px-5 py-[18px] text-[11px] text-sidebar-faint">
          {latest ? (
            <>
              <span className="tracking-[0.16em] uppercase">Integrity</span>
              <span className="font-mono text-sidebar-ink">
                Record {latest.seq} · head {latest.record_hash.slice(0, 4)}…
                {latest.record_hash.slice(-4)}
              </span>
              <NavLink
                to="/audit"
                className="font-mono text-sidebar-gold hover:text-sidebar-gold"
              >
                Verify the chain
              </NavLink>
            </>
          ) : (
            <span className="font-mono">Phase 3 · local</span>
          )}
        </div>
      </nav>
    </div>
  );
}

export function Shell({
  profile,
  children,
}: {
  profile: Profile;
  children: ReactNode;
}) {
  const session = useSession();
  const pending = usePendingApprovals();
  const latest = useLatestRecord(session.can("audit:read"));
  const { pathname } = useLocation();
  const main = useRef<HTMLElement>(null);
  // The phone menu remembers the page it was opened on, so navigating folds it away.
  const [menuOpenOn, setMenuOpenOn] = useState<string | null>(null);
  const menuOpen = menuOpenOn === pathname;

  // On navigation: name the page in the tab, and move focus to the content for screen readers.
  useEffect(() => {
    const item = findItem(pathname);
    document.title = `${item?.label ?? "Palisade Forged"} · Palisade Forged`;
    main.current?.focus({ preventScroll: true });
    window.scrollTo?.(0, 0);
  }, [pathname]);

  return (
    <div className="min-h-screen">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:absolute focus:top-2 focus:left-2 focus:z-20 focus:bg-panel focus:px-3 focus:py-2"
      >
        Skip to content
      </a>
      {/* Small screens stack bar, menu, page; wide screens put the sidebar beside bar and page. */}
      <div className="grid min-h-screen grid-cols-1 [grid-template-areas:'top'_'side'_'main'] md:grid-cols-[260px_minmax(0,1fr)] md:grid-rows-[auto_1fr] md:[grid-template-areas:'side_top'_'side_main']">
        <Sidebar latest={latest} open={menuOpen} />
        <TopBar
          profile={profile}
          pending={pending}
          menuOpen={menuOpen}
          onMenu={() => setMenuOpenOn(menuOpen ? null : pathname)}
        />
        <main
          id="main"
          ref={main}
          tabIndex={-1}
          className="flex flex-col gap-6 px-5 pt-7 pb-12 outline-none [grid-area:main] sm:px-8 sm:pt-8 sm:pb-14"
        >
          {children}
        </main>
      </div>
    </div>
  );
}

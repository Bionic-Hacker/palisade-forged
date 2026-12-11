import { useEffect, useRef, useState, type ReactNode } from "react";
import { NavLink, useLocation } from "react-router-dom";
import { useSession } from "../auth/session";
import { isApprovalList, isAuditPage, ROLE_LABELS, type AuditEntry, type Profile } from "../lib/api/schemas";
import { Button, Wordmark } from "../ui/primitives";
import { ThemeSwitch } from "../ui/ThemeSwitch";
import { findItem, visibleNavigation } from "./navigation";

function initials(name: string): string {
  const parts = name.trim().split(/\s+/);
  return ((parts[0]?.[0] ?? "") + (parts.length > 1 ? (parts[parts.length - 1]?.[0] ?? "") : "")).toUpperCase() || "?";
}

function usePendingApprovals(): number | null {
  const session = useSession();
  const [count, setCount] = useState<number | null>(null);
  const { pathname } = useLocation();
  useEffect(() => {
    let live = true;
    session
      .call("/api/v1/approvals?status=PENDING", isApprovalList)
      .then((list) => live && setCount(list.items.filter((a) => a.can_decide).length))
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
    <header className="sticky top-0 z-10 flex min-h-[60px] flex-wrap items-center gap-x-6 gap-y-2.5 border-b border-rule bg-bar px-5 py-2.5 sm:px-6">
      <button
        type="button"
        className="h-9 cursor-pointer border border-rule-strong px-3 text-[13px] font-medium hover:bg-hover md:hidden"
        aria-expanded={menuOpen}
        aria-controls="main-navigation"
        onClick={onMenu}
      >
        {menuOpen ? "Close" : "Menu"}
      </button>
      <NavLink to="/" aria-label="Palisade Forged home">
        <Wordmark />
      </NavLink>
      {profile.tenant && (
        <>
          <span className="hidden h-6 w-px bg-rule-strong sm:block" aria-hidden="true" />
          <div className="flex flex-col leading-tight">
            <small className="text-[10px] tracking-[0.16em] text-ink-faint uppercase">Tenant</small>
            <span className="text-[13px]">{profile.tenant.name}</span>
          </div>
        </>
      )}
      <span className="flex-1" />
      <NavLink
        to="/approvals"
        className="flex h-9 items-center gap-2 rounded-flat border border-rule-strong px-3.5 text-[13px] font-medium text-ink hover:bg-hover hover:text-ink"
      >
        Approvals
        {pending !== null && pending > 0 && (
          <span className="font-mono text-brass" aria-label={`${pending} waiting for you`}>
            {pending}
          </span>
        )}
      </NavLink>
      <div className="flex items-center gap-2.5">
        <span
          className="grid h-8 w-8 place-items-center border border-rule-strong bg-avatar text-[11px] font-semibold tracking-[0.06em]"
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

function Sidebar({ latest, open }: { latest: AuditEntry | null; open: boolean }) {
  const session = useSession();
  const groups = visibleNavigation(session.can);
  // The column carries the background and rule for the page's full height; the menu inside it
  // stays in view while the page scrolls. On small screens it folds away behind "Menu".
  return (
    <div className={`${open ? "block" : "hidden"} border-b border-rule bg-bar md:block md:border-r md:border-b-0`}>
      <nav
        id="main-navigation"
        aria-label="Main"
        className="flex flex-col md:sticky md:top-[60px] md:h-[calc(100vh-60px)] md:overflow-y-auto"
      >
        {groups.map((group) => (
          <div key={group.number} className="border-b border-rule pt-[18px] pb-2.5">
            <div className="flex items-baseline gap-3 px-6 pb-2" aria-hidden="true">
              <b className="font-mono text-[11px] font-medium text-brass">{group.number}</b>
              <span className="text-[11px] font-medium tracking-[0.16em] text-ink-faint uppercase">{group.label}</span>
            </div>
            <ul className="m-0 list-none p-0" aria-label={group.label}>
              {group.items.map((item) => (
                <li key={item.path}>
                  <NavLink
                    to={item.path}
                    end
                    className={({ isActive }) =>
                      [
                        "group flex h-9 items-center gap-3 px-6 text-[13px]",
                        isActive
                          ? "bg-selected font-medium text-ink-strong hover:text-ink-strong"
                          : "text-nav-ink hover:bg-hover hover:text-ink",
                      ].join(" ")
                    }
                  >
                    {({ isActive }) => (
                      <>
                        <i
                          className={`h-1.5 w-1.5 flex-none border ${isActive ? "border-brass bg-brass" : "border-rule-strong"}`}
                          aria-hidden="true"
                        />
                        <span className="flex-1">{item.label}</span>
                        {!item.ready && <em className="font-mono text-[10px] text-ink-faint not-italic">PLANNED</em>}
                      </>
                    )}
                  </NavLink>
                </li>
              ))}
            </ul>
          </div>
        ))}
        <div className="mt-auto flex flex-col gap-1 border-t border-rule px-6 py-[18px] text-[11px] text-ink-faint">
          {latest ? (
            <>
              <span className="tracking-[0.16em] uppercase">Integrity</span>
              <span className="font-mono text-ink-soft">
                Record {latest.seq} · head {latest.record_hash.slice(0, 4)}…{latest.record_hash.slice(-4)}
              </span>
              <NavLink to="/audit" className="font-mono">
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

export function Shell({ profile, children }: { profile: Profile; children: ReactNode }) {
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
      <TopBar profile={profile} pending={pending} menuOpen={menuOpen} onMenu={() => setMenuOpenOn(menuOpen ? null : pathname)} />
      <div className="grid min-h-[calc(100vh-60px)] grid-cols-1 md:grid-cols-[264px_minmax(0,1fr)]">
        <Sidebar latest={latest} open={menuOpen} />
        <main id="main" ref={main} tabIndex={-1} className="flex flex-col gap-8 px-5 pt-7 pb-12 outline-none sm:px-10 sm:pt-9 sm:pb-14">
          {children}
        </main>
      </div>
    </div>
  );
}

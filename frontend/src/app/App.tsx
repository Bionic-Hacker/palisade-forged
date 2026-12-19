import type { ReactElement } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { MfaChallenge, Setup, SignIn } from "../auth/AuthScreens";
import { SessionProvider, useSession } from "../auth/session";
import { Administration } from "../pages/Administration";
import { Approvals } from "../pages/Approvals";
import { Assets } from "../pages/Assets";
import { Detections } from "../pages/Detections";
import { AuditLog } from "../pages/AuditLog";
import { Integrations } from "../pages/Integrations";
import { Overview } from "../pages/Overview";
import { Planned } from "../pages/Planned";
import { Exceptions } from "../pages/Exceptions";
import { Report } from "../pages/Report";
import { Scans } from "../pages/Scans";
import { Vulnerabilities } from "../pages/Vulnerabilities";
import { NAVIGATION } from "../shell/navigation";
import { Shell } from "../shell/Shell";
import { Wordmark } from "../ui/primitives";
import type { Profile } from "../lib/api/schemas";

const BUILT: Record<string, (profile: Profile) => ReactElement> = {
  "/": (profile) => <Overview profile={profile} />,
  "/approvals": () => <Approvals />,
  "/assets": () => <Assets />,
  "/detections": () => <Detections />,
  "/vulnerabilities": () => <Vulnerabilities />,
  "/exceptions": () => <Exceptions />,
  "/scans": () => <Scans />,
  "/report": () => <Report />,
  "/integrations": () => <Integrations />,
  "/audit": () => <AuditLog />,
  "/administration": () => <Administration />,
};

function Restoring() {
  return (
    <div className="grid min-h-screen place-items-center">
      <div role="status" className="flex flex-col items-center gap-4 text-xs text-ink-faint">
        <Wordmark />
        <span>Restoring your session…</span>
      </div>
    </div>
  );
}

function Routed({ profile }: { profile: Profile }) {
  const session = useSession();
  return (
    <Shell profile={profile}>
      <Routes>
        {NAVIGATION.flatMap((group) =>
          group.items.map((item) => {
            const allowed = item.permission === null || session.can(item.permission);
            const render = BUILT[item.path];
            const element = !allowed ? (
              <Navigate to="/" replace />
            ) : item.ready && render ? (
              render(profile)
            ) : (
              <Planned item={item} group={`${group.number} ${group.label.toUpperCase()}`} />
            );
            return <Route key={item.path} path={item.path} element={element} />;
          }),
        )}
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Shell>
  );
}

function Gate() {
  const { state } = useSession();
  switch (state.status) {
    case "restoring":
      return <Restoring />;
    case "signed_out":
      return <SignIn notice={state.notice} />;
    case "mfa":
      return <MfaChallenge email={state.email} />;
    case "signed_in":
      // Until setup is complete the API refuses everything else, so the interface offers nothing else.
      return state.profile.pending_steps.length > 0 ? <Setup pending={state.profile.pending_steps} /> : <Routed profile={state.profile} />;
  }
}

export function App() {
  return (
    <SessionProvider>
      <Gate />
    </SessionProvider>
  );
}

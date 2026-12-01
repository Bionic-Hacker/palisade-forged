// The signed-in session (ADR-0002 identity model, seen from the browser).
//
// - The access token lives in memory only, in this module's state. Reloading the page restores
//   the session through the HttpOnly refresh cookie (POST /auth/refresh), which script cannot
//   read, so there is nothing for an injected script to steal from storage.
// - A fresh access token is fetched quietly a minute before the current one expires.
// - An authenticated call that answers 401 tries one refresh, then retries once. A second 401
//   means the session is over (revoked, expired, or the role changed) and the user signs in again.
// - Every decision about what the user may do is the server's. The permissions here only decide
//   what the interface offers.

import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { ApiError, apiDownload, apiRequest, isNothing, type Method, type Validator } from "../lib/api/client";
import {
  isAuthenticated,
  isEnrollment,
  isLoginOutcome,
  isProfile,
  isRecoveryCodes,
  type Authenticated,
  type Enrollment,
  type Profile,
} from "../lib/api/schemas";

export type SessionState =
  | { status: "restoring" }
  | { status: "signed_out"; notice?: string }
  | { status: "mfa"; challenge: string; email: string; expiresAt: number }
  | { status: "signed_in"; profile: Profile };

export interface Session {
  state: SessionState;
  signIn(email: string, password: string): Promise<void>;
  verifyMfa(code: string): Promise<void>;
  cancelMfa(): void;
  changePassword(current: string, next: string): Promise<void>;
  startEnrollment(): Promise<Enrollment>;
  confirmEnrollment(code: string): Promise<string[]>;
  finishSetup(): Promise<void>;
  signOut(): Promise<void>;
  /** An authenticated API call, with one quiet refresh-and-retry on 401. */
  call<T>(path: string, validate: Validator<T>, init?: { method?: Method; body?: unknown }): Promise<T>;
  /** An authenticated file download (a CSV export), with the same refresh-and-retry. */
  download(path: string): Promise<Blob>;
  can(permission: string): boolean;
}

const SessionContext = createContext<Session | null>(null);

export function useSession(): Session {
  const session = useContext(SessionContext);
  if (!session) throw new Error("useSession must be used inside <SessionProvider>");
  return session;
}

const REFRESH_LEAD_SECONDS = 60;

export function SessionProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<SessionState>({ status: "restoring" });
  const token = useRef<string | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const refreshing = useRef<Promise<boolean> | null>(null);

  const clearTimer = () => {
    if (timer.current) clearTimeout(timer.current);
    timer.current = null;
  };

  const signedOut = useCallback((notice?: string) => {
    token.current = null;
    clearTimer();
    setState(notice ? { status: "signed_out", notice } : { status: "signed_out" });
  }, []);

  // `refresh` and `adopt` refer to each other through the timer; a ref breaks the cycle.
  const refreshRef = useRef<() => Promise<boolean>>(async () => false);

  const adopt = useCallback((auth: Authenticated) => {
    token.current = auth.access_token;
    clearTimer();
    const delay = Math.max(5, auth.expires_in - REFRESH_LEAD_SECONDS) * 1000;
    timer.current = setTimeout(() => void refreshRef.current(), delay);
    setState({ status: "signed_in", profile: auth.user });
  }, []);

  const refresh = useCallback((): Promise<boolean> => {
    // One refresh at a time: refresh tokens rotate, and reusing a spent one revokes the session.
    if (!refreshing.current) {
      refreshing.current = apiRequest("/api/v1/auth/refresh", { method: "POST", validate: isAuthenticated })
        .then((auth) => {
          adopt(auth);
          return true;
        })
        .catch(() => false)
        .finally(() => {
          refreshing.current = null;
        });
    }
    return refreshing.current;
  }, [adopt]);
  useEffect(() => {
    refreshRef.current = refresh;
  }, [refresh]);

  useEffect(() => {
    let cancelled = false;
    void refresh().then((ok) => {
      if (!ok && !cancelled) signedOut();
    });
    return () => {
      cancelled = true;
      clearTimer();
    };
  }, [refresh, signedOut]);

  const call = useCallback(
    async <T,>(path: string, validate: Validator<T>, init?: { method?: Method; body?: unknown }): Promise<T> => {
      const attempt = () =>
        apiRequest(path, {
          validate,
          token: token.current,
          ...(init?.method ? { method: init.method } : {}),
          ...(init?.body !== undefined ? { body: init.body } : {}),
        });
      try {
        return await attempt();
      } catch (error) {
        if (!(error instanceof ApiError) || error.status !== 401) throw error;
        if (await refresh()) return attempt();
        signedOut("Your session ended. Sign in again to continue.");
        throw error;
      }
    },
    [refresh, signedOut],
  );

  const download = useCallback(
    async (path: string): Promise<Blob> => {
      try {
        return await apiDownload(path, token.current);
      } catch (error) {
        if (!(error instanceof ApiError) || error.status !== 401) throw error;
        if (await refresh()) return apiDownload(path, token.current);
        signedOut("Your session ended. Sign in again to continue.");
        throw error;
      }
    },
    [refresh, signedOut],
  );

  const reloadProfile = useCallback(async () => {
    const profile = await call("/api/v1/auth/me", isProfile);
    setState({ status: "signed_in", profile });
  }, [call]);

  const session = useMemo<Session>(
    () => ({
      state,
      async signIn(email, password) {
        const outcome = await apiRequest("/api/v1/auth/login", {
          method: "POST",
          body: { email, password },
          validate: isLoginOutcome,
        });
        if (outcome.status === "mfa_required") {
          setState({
            status: "mfa",
            challenge: outcome.challenge_token,
            email,
            expiresAt: Date.now() + outcome.expires_in * 1000,
          });
        } else {
          adopt(outcome);
        }
      },
      async verifyMfa(code) {
        if (state.status !== "mfa") throw new Error("No sign-in is waiting for a code");
        // The server answers an expired challenge exactly like a wrong code (it reveals
        // nothing), so the interface tracks the challenge's lifetime itself.
        if (Date.now() >= state.expiresAt) {
          signedOut("That sign-in took too long. Enter your password again.");
          throw new ApiError(401, "That sign-in took too long. Enter your password again.", "challenge_expired");
        }
        const auth = await apiRequest("/api/v1/auth/mfa/verify", {
          method: "POST",
          body: { challenge_token: state.challenge, code: code.replace(/\s+/g, "") },
          validate: isAuthenticated,
        });
        adopt(auth);
      },
      cancelMfa() {
        signedOut();
      },
      async changePassword(current, next) {
        await call("/api/v1/auth/password/change", isNothing, {
          method: "POST",
          body: { current_password: current, new_password: next },
        });
        await reloadProfile();
      },
      startEnrollment() {
        return call("/api/v1/auth/mfa/enroll", isEnrollment, { method: "POST" });
      },
      async confirmEnrollment(code) {
        const { recovery_codes } = await call("/api/v1/auth/mfa/enroll/confirm", isRecoveryCodes, {
          method: "POST",
          body: { code },
        });
        return recovery_codes;
      },
      finishSetup: reloadProfile,
      async signOut() {
        try {
          await call("/api/v1/auth/logout", isNothing, { method: "POST" });
        } catch {
          // Signed out locally regardless: the server-side session is revoked or already gone.
        }
        signedOut("You have signed out.");
      },
      call,
      download,
      can(permission) {
        return state.status === "signed_in" && state.profile.permissions.includes(permission);
      },
    }),
    [state, adopt, call, download, reloadProfile, signedOut],
  );

  return <SessionContext.Provider value={session}>{children}</SessionContext.Provider>;
}

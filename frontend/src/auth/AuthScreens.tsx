// Sign-in, the MFA challenge, and first-time setup (replace the one-time password, enroll MFA,
// keep the recovery codes). Every screen shows the server's own message on failure: the API's
// wording is written to be safe to show (it never says which of email or password was wrong).

import { useEffect, useId, useState, type FormEvent, type ReactNode } from "react";
import { ApiError } from "../lib/api/client";
import type { Enrollment } from "../lib/api/schemas";
import { Button, Notice, TextField, Wordmark } from "../ui/primitives";
import { Qr } from "../ui/Qr";
import { useSession } from "./session";

const PASSWORD_MIN = 12;
const PASSWORD_MAX = 128;

function message(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 429) return error.message;
    return error.message;
  }
  return "Palisade Forged could not be reached. Check your connection and try again.";
}

export function AuthFrame({ title, intro, children }: { title: string; intro?: ReactNode; children: ReactNode }) {
  return (
    <div className="grid min-h-screen grid-rows-[60px_1fr]">
      <header className="flex items-center border-b border-rule bg-bar px-6">
        <Wordmark />
      </header>
      <main className="flex items-start justify-center px-6 py-16 sm:py-24">
        <div className="flex w-full max-w-[420px] flex-col gap-6 border-t border-rule-strong pt-6">
          <div className="flex flex-col gap-1.5">
            <span className="font-mono text-[11px] tracking-[0.08em] text-ink-faint">SECURE ACCESS</span>
            <h1>{title}</h1>
            {intro && <p className="m-0 text-[13px] text-ink-muted">{intro}</p>}
          </div>
          {children}
        </div>
      </main>
    </div>
  );
}

function useSubmit(action: () => Promise<void>) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await action();
    } catch (failure) {
      setError(message(failure));
    } finally {
      setBusy(false);
    }
  };
  return { busy, error, submit, setError };
}

// --- Sign in ---------------------------------------------------------------------------------

export function SignIn({ notice }: { notice?: string | undefined }) {
  const session = useSession();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const { busy, error, submit } = useSubmit(() => session.signIn(email.trim(), password));
  return (
    <AuthFrame title="Sign in" intro="Every account signs in with a password and a code from an authenticator app.">
      {notice && <Notice>{notice}</Notice>}
      {error && <Notice tone="error">{error}</Notice>}
      <form className="flex flex-col gap-4" onSubmit={submit} noValidate>
        <TextField label="Email" type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} />
        <TextField
          label="Password"
          type="password"
          autoComplete="current-password"
          required
          maxLength={PASSWORD_MAX}
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
        <Button variant="primary" type="submit" disabled={busy || !email || !password}>
          {busy ? "Signing in…" : "Continue"}
        </Button>
      </form>
      <p className="m-0 text-xs text-ink-faint">
        Lost your authenticator? Use one of your recovery codes at the next step, or ask an administrator to reset it.
      </p>
    </AuthFrame>
  );
}

// --- MFA challenge ---------------------------------------------------------------------------

export function MfaChallenge({ email }: { email: string }) {
  const session = useSession();
  const [code, setCode] = useState("");
  const [recovery, setRecovery] = useState(false);
  const { busy, error, submit } = useSubmit(() => session.verifyMfa(code));
  return (
    <AuthFrame title="Verify it's you" intro={<>Signing in as <span className="text-ink-soft">{email}</span>.</>}>
      {error && <Notice tone="error">{error}</Notice>}
      <form className="flex flex-col gap-4" onSubmit={submit} noValidate>
        {recovery ? (
          <TextField
            label="Recovery code"
            autoComplete="off"
            spellCheck={false}
            required
            hint="Each recovery code works once."
            value={code}
            onChange={(e) => setCode(e.target.value)}
          />
        ) : (
          <TextField
            label="Six-digit code from your authenticator"
            inputMode="numeric"
            autoComplete="one-time-code"
            pattern="[0-9]{6}"
            maxLength={6}
            required
            value={code}
            onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))}
          />
        )}
        <Button variant="primary" type="submit" disabled={busy || (recovery ? code.trim().length < 6 : code.length !== 6)}>
          {busy ? "Verifying…" : "Verify"}
        </Button>
      </form>
      <div className="flex flex-wrap justify-between gap-3 text-xs">
        <button
          type="button"
          className="cursor-pointer text-brass hover:text-brass-bright"
          onClick={() => {
            setRecovery(!recovery);
            setCode("");
          }}
        >
          {recovery ? "Use an authenticator code" : "Use a recovery code instead"}
        </button>
        <button type="button" className="cursor-pointer text-ink-muted hover:text-ink" onClick={() => session.cancelMfa()}>
          Start again
        </button>
      </div>
    </AuthFrame>
  );
}

// --- First-time setup ------------------------------------------------------------------------

function ChangePassword() {
  const session = useSession();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [again, setAgain] = useState("");
  const mismatch = again.length > 0 && again !== next;
  const tooShort = next.length > 0 && next.length < PASSWORD_MIN;
  const { busy, error, submit } = useSubmit(() => session.changePassword(current, next));
  return (
    <AuthFrame
      title="Choose your password"
      intro="Step 1 of 2. Your one-time password works for this step only. Replace it with a password only you know."
    >
      {error && <Notice tone="error">{error}</Notice>}
      <form className="flex flex-col gap-4" onSubmit={submit} noValidate>
        <TextField label="One-time password" type="password" autoComplete="current-password" required value={current} onChange={(e) => setCurrent(e.target.value)} />
        <TextField
          label="New password"
          type="password"
          autoComplete="new-password"
          required
          minLength={PASSWORD_MIN}
          maxLength={PASSWORD_MAX}
          hint={`At least ${PASSWORD_MIN} characters. A long phrase is easier to remember and harder to guess.`}
          error={tooShort ? `Use at least ${PASSWORD_MIN} characters.` : null}
          value={next}
          onChange={(e) => setNext(e.target.value)}
        />
        <TextField
          label="New password, again"
          type="password"
          autoComplete="new-password"
          required
          error={mismatch ? "The two passwords don't match." : null}
          value={again}
          onChange={(e) => setAgain(e.target.value)}
        />
        <Button variant="primary" type="submit" disabled={busy || !current || next.length < PASSWORD_MIN || next !== again}>
          {busy ? "Saving…" : "Save password"}
        </Button>
      </form>
    </AuthFrame>
  );
}

function EnrollMfa({ onEnrolled }: { onEnrolled: (codes: string[]) => void }) {
  const session = useSession();
  const [enrollment, setEnrollment] = useState<Enrollment | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const secretId = useId();
  const { busy, error, submit } = useSubmit(async () => {
    onEnrolled(await session.confirmEnrollment(code));
  });

  useEffect(() => {
    let live = true;
    session
      .startEnrollment()
      .then((started) => live && setEnrollment(started))
      .catch((failure: unknown) => live && setLoadError(message(failure)));
    return () => {
      live = false;
    };
    // Start once per visit to this step; a new secret on every render would break the scan.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <AuthFrame
      title="Set up two-factor authentication"
      intro="Step 2 of 2. Scan the code with an authenticator app (any TOTP app works), then enter the six digits it shows."
    >
      {loadError && <Notice tone="error">{loadError}</Notice>}
      {error && <Notice tone="error">{error}</Notice>}
      {enrollment && (
        <div className="flex flex-col gap-4 sm:flex-row sm:items-start">
          <div className="flex-none border border-rule-strong p-2">
            <Qr value={enrollment.otpauth_uri} label="QR code to add Palisade Forged to your authenticator app" size={168} />
          </div>
          <div className="flex flex-col gap-1.5 text-xs text-ink-muted">
            <span id={secretId}>Can't scan? Enter this key in the app instead:</span>
            <code aria-labelledby={secretId} className="font-mono text-[13px] leading-relaxed tracking-[0.08em] break-all text-ink">
              {enrollment.secret.match(/.{1,4}/g)?.join(" ")}
            </code>
          </div>
        </div>
      )}
      <form className="flex flex-col gap-4" onSubmit={submit} noValidate>
        <TextField
          label="Six-digit code"
          inputMode="numeric"
          autoComplete="one-time-code"
          pattern="[0-9]{6}"
          maxLength={6}
          required
          value={code}
          onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))}
        />
        <Button variant="primary" type="submit" disabled={busy || !enrollment || code.length !== 6}>
          {busy ? "Checking…" : "Turn on two-factor authentication"}
        </Button>
      </form>
    </AuthFrame>
  );
}

function RecoveryCodes({ codes }: { codes: string[] }) {
  const session = useSession();
  const [kept, setKept] = useState(false);
  const { busy, error, submit } = useSubmit(() => session.finishSetup());
  return (
    <AuthFrame
      title="Keep your recovery codes"
      intro="Each code signs you in once if you lose your authenticator. They are shown only now: store them somewhere safe, away from this device."
    >
      {error && <Notice tone="error">{error}</Notice>}
      <ol aria-label="Recovery codes" className="m-0 grid list-none grid-cols-2 gap-x-6 gap-y-2 border-y border-rule py-4 pl-0 font-mono text-[13px] tracking-[0.06em]">
        {codes.map((c) => (
          <li key={c}>{c}</li>
        ))}
      </ol>
      <form className="flex flex-col gap-4" onSubmit={submit}>
        <label className="flex items-center gap-3 text-[13px] text-ink-soft">
          <input type="checkbox" className="h-4 w-4 accent-brass" checked={kept} onChange={(e) => setKept(e.target.checked)} />
          I have stored these codes somewhere safe
        </label>
        <Button variant="primary" type="submit" disabled={busy || !kept}>
          Continue to Palisade Forged
        </Button>
      </form>
    </AuthFrame>
  );
}

export function Setup({ pending }: { pending: string[] }) {
  const [codes, setCodes] = useState<string[] | null>(null);
  if (codes) return <RecoveryCodes codes={codes} />;
  if (pending.includes("password_change")) return <ChangePassword />;
  return <EnrollMfa onEnrolled={setCodes} />;
}

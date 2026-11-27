import { useState, type FormEvent } from "react";
import { useSession } from "../auth/session";
import { isTemporaryPassword, isUserList, ROLE_LABELS, type Role, type TemporaryPassword } from "../lib/api/schemas";
import { Button, Empty, Label, Loading, Notice, PageHeader, Section, SelectField, Status, TextField, When } from "../ui/primitives";
import { errorText, useResource } from "./useResource";

// Account management roles cannot be granted at creation: that needs a second approver.
const CREATABLE: Role[] = ["SECURITY_ENGINEER", "SECURITY_ANALYST", "VULNERABILITY_MANAGER", "AUDITOR", "EXECUTIVE"];

function Issued({ issued }: { issued: TemporaryPassword }) {
  return (
    <Notice tone="success">
      <div className="flex flex-col gap-2">
        <span>
          {issued.user.email} can sign in with this one-time password until <When iso={issued.expires_at} />. It is shown only
          now: hand it over in person or by a separate channel.
        </span>
        <code className="font-mono text-[15px] tracking-[0.08em] text-ink">{issued.temporary_password}</code>
      </div>
    </Notice>
  );
}

function CreateUser({ onCreated }: { onCreated: (issued: TemporaryPassword) => void }) {
  const session = useSession();
  const [email, setEmail] = useState("");
  const [name, setName] = useState("");
  const [role, setRole] = useState<Role>("SECURITY_ANALYST");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const issued = await session.call("/api/v1/users", isTemporaryPassword, {
        method: "POST",
        body: { email: email.trim(), display_name: name.trim(), role },
      });
      setEmail("");
      setName("");
      onCreated(issued);
    } catch (failure) {
      setError(errorText(failure));
    } finally {
      setBusy(false);
    }
  };
  return (
    <form className="grid grid-cols-1 gap-4 md:grid-cols-3" onSubmit={submit}>
      {error && (
        <div className="md:col-span-3">
          <Notice tone="error">{error}</Notice>
        </div>
      )}
      <TextField label="Email" type="email" required value={email} onChange={(e) => setEmail(e.target.value)} />
      <TextField label="Name" required maxLength={100} value={name} onChange={(e) => setName(e.target.value)} />
      <SelectField
        label="Role"
        value={role}
        onChange={(e) => setRole(e.target.value as Role)}
        hint="Administrator access is granted afterwards, with a second administrator's approval."
      >
        {CREATABLE.map((r) => (
          <option key={r} value={r}>
            {ROLE_LABELS[r]}
          </option>
        ))}
      </SelectField>
      <div className="md:col-span-3">
        <Button variant="primary" type="submit" disabled={busy || !email || !name}>
          {busy ? "Creating…" : "Create account"}
        </Button>
      </div>
    </form>
  );
}

export function Administration() {
  const session = useSession();
  const [users, reload] = useResource("/api/v1/users", isUserList);
  const [issued, setIssued] = useState<TemporaryPassword | null>(null);
  return (
    <>
      <PageHeader
        crumb="06 PLATFORM / ADMINISTRATION"
        title="Administration"
        description="Accounts in this tenant. Every account uses two-factor authentication; new accounts start with a one-time password and must replace it."
      />
      {issued && <Issued issued={issued} />}
      <Section title="Accounts" aside={users.state === "ready" ? `${users.data.items.length} accounts` : undefined}>
        {users.state === "loading" && <Loading what="accounts" />}
        {users.state === "error" && <Notice tone="error">{users.message}</Notice>}
        {users.state === "ready" &&
          (users.data.items.length === 0 ? (
            <Empty>No accounts.</Empty>
          ) : (
            <div className="overflow-x-auto">
              <table>
                <thead>
                  <tr>
                    <th scope="col">Account</th>
                    <th scope="col">Role</th>
                    <th scope="col">Sign-in</th>
                    <th scope="col">Last sign-in</th>
                  </tr>
                </thead>
                <tbody>
                  {users.data.items.map((u) => (
                    <tr key={u.id}>
                      <td>
                        <div className="flex flex-col">
                          <span>{u.display_name}</span>
                          <span className="text-xs text-ink-muted">{u.email}</span>
                        </div>
                      </td>
                      <td className="whitespace-nowrap">{ROLE_LABELS[u.role]}</td>
                      <td className="whitespace-nowrap">
                        {!u.is_active ? (
                          <Status tone="neutral">Deactivated</Status>
                        ) : u.locked ? (
                          <Status tone="bad">Locked</Status>
                        ) : u.must_change_password ? (
                          <Status tone="brass">Setup pending</Status>
                        ) : u.mfa_enabled ? (
                          <Status tone="ok">Active · MFA</Status>
                        ) : (
                          <Status tone="warn">MFA not enrolled</Status>
                        )}
                      </td>
                      <td className="whitespace-nowrap">
                        <When iso={u.last_login_at} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ))}
      </Section>
      {session.can("users:manage") && (
        <Section title="Create an account" aside={<Label tone="muted">ONE-TIME PASSWORD</Label>}>
          <CreateUser
            onCreated={(i) => {
              setIssued(i);
              reload();
            }}
          />
        </Section>
      )}
    </>
  );
}

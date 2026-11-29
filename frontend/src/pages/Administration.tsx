import { useState, type FormEvent } from "react";
import { useSession } from "../auth/session";
import { isNothing } from "../lib/api/client";
import {
  isTemporaryPassword,
  isUserList,
  isUserOrApproval,
  ROLE_LABELS,
  type Role,
  type TemporaryPassword,
  type UserRecord,
} from "../lib/api/schemas";
import {
  Button,
  ButtonRow,
  Empty,
  Label,
  Loading,
  Notice,
  PageHeader,
  Section,
  SelectField,
  Status,
  TextField,
  When,
} from "../ui/primitives";
import { errorText, useResource } from "./useResource";

// Account management roles cannot be granted at creation: that needs a second approver.
const CREATABLE: Role[] = [
  "SECURITY_ENGINEER",
  "SECURITY_ANALYST",
  "VULNERABILITY_MANAGER",
  "AUDITOR",
  "EXECUTIVE",
];

function Issued({ issued }: { issued: TemporaryPassword }) {
  return (
    <Notice tone="success">
      <div className="flex flex-col gap-2">
        <span>
          {issued.user.email} can sign in with this one-time password until{" "}
          <When iso={issued.expires_at} />. It is shown only now: hand it over
          in person or by a separate channel.
        </span>
        <code className="font-mono text-[15px] tracking-[0.08em] text-ink">
          {issued.temporary_password}
        </code>
      </div>
    </Notice>
  );
}

function CreateUser({
  onCreated,
}: {
  onCreated: (issued: TemporaryPassword) => void;
}) {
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
      <TextField
        label="Email"
        type="email"
        required
        value={email}
        onChange={(e) => setEmail(e.target.value)}
      />
      <TextField
        label="Name"
        required
        maxLength={100}
        value={name}
        onChange={(e) => setName(e.target.value)}
      />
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
        <Button
          variant="primary"
          type="submit"
          disabled={busy || !email || !name}
        >
          {busy ? "Creating…" : "Create account"}
        </Button>
      </div>
    </form>
  );
}

function AccountActions({
  user,
  onDone,
}: {
  user: UserRecord;
  onDone: (message: string) => void;
}) {
  const session = useSession();
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const run = async (what: () => Promise<string>) => {
    setBusy(true);
    setError(null);
    try {
      onDone(await what());
    } catch (failure) {
      setError(errorText(failure));
    } finally {
      setBusy(false);
      setConfirming(false);
    }
  };
  const base = `/api/v1/users/${user.id}`;
  const setActive = (active: boolean) =>
    run(async () => {
      const result = await session.call(base, isUserOrApproval, {
        method: "PATCH",
        body: { is_active: active },
      });
      if ("requested_by" in result)
        return `A second administrator must approve this change to ${user.display_name}.`;
      return active
        ? `${user.display_name} can sign in again.`
        : `${user.display_name} is deactivated: signed out everywhere and unable to sign in. Reversible.`;
    });
  return (
    <div className="flex flex-col gap-2">
      {error && <Notice tone="error">{error}</Notice>}
      {confirming ? (
        <div className="flex flex-col gap-2 text-[13px]">
          <span>
            Delete <strong>{user.email}</strong> for good? Their sign-in,
            sessions and MFA are destroyed; the audit trail keeps their name.
          </span>
          <ButtonRow>
            <Button
              size="sm"
              variant="danger"
              disabled={busy}
              onClick={() =>
                void run(async () => {
                  await session.call(base, isNothing, { method: "DELETE" });
                  return `${user.email} deleted.`;
                })
              }
            >
              Delete permanently
            </Button>
            <Button
              size="sm"
              disabled={busy}
              onClick={() => setConfirming(false)}
            >
              Cancel
            </Button>
          </ButtonRow>
        </div>
      ) : (
        <ButtonRow>
          {user.is_active ? (
            <Button
              size="sm"
              disabled={busy}
              onClick={() => void setActive(false)}
            >
              Deactivate
            </Button>
          ) : (
            <Button
              size="sm"
              disabled={busy}
              onClick={() => void setActive(true)}
            >
              Reactivate
            </Button>
          )}
          <Button
            size="sm"
            variant="danger"
            disabled={busy}
            onClick={() => setConfirming(true)}
          >
            Delete
          </Button>
        </ButtonRow>
      )}
    </div>
  );
}

export function Administration() {
  const session = useSession();
  const [users, reload] = useResource("/api/v1/users", isUserList);
  const [issued, setIssued] = useState<TemporaryPassword | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const canManage = session.can("users:manage");
  const me =
    session.state.status === "signed_in" ? session.state.profile.id : null;
  const done = (message: string) => {
    setNotice(message);
    reload();
  };
  return (
    <>
      <PageHeader
        crumb="06 PLATFORM / ADMINISTRATION"
        title="Administration"
        description="Accounts in this tenant. Every account uses two-factor authentication; new accounts start with a one-time password and must replace it."
      />
      {issued && <Issued issued={issued} />}
      {notice && <Notice tone="success">{notice}</Notice>}
      <Section
        title="Accounts"
        aside={
          users.state === "ready"
            ? `${users.data.items.length} accounts`
            : undefined
        }
      >
        {users.state === "loading" && <Loading what="accounts" />}
        {users.state === "error" && (
          <Notice tone="error">{users.message}</Notice>
        )}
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
                    {canManage && <th scope="col">Actions</th>}
                  </tr>
                </thead>
                <tbody>
                  {users.data.items.map((u) => (
                    <tr key={u.id}>
                      <td>
                        <div className="flex flex-col">
                          <span>{u.display_name}</span>
                          <span className="text-xs text-ink-muted">
                            {u.email}
                          </span>
                        </div>
                      </td>
                      <td className="whitespace-nowrap">
                        {ROLE_LABELS[u.role]}
                      </td>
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
                      {canManage && (
                        <td>
                          {u.id === me ? (
                            <span className="text-xs text-ink-faint">You</span>
                          ) : (
                            <AccountActions user={u} onDone={done} />
                          )}
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ))}
      </Section>
      {session.can("users:manage") && (
        <Section
          title="Create an account"
          aside={<Label tone="muted">ONE-TIME PASSWORD</Label>}
        >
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

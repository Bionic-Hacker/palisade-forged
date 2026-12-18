import { vi } from "vitest";

export interface Sent {
  method: string;
  path: string;
  headers: Record<string, string>;
  body: unknown;
}

type Answer = { status: number; body?: unknown; headers?: Record<string, string> };
type Handler = Answer | ((sent: Sent) => Answer);

/** A scripted API: "METHOD /path" -> answer. Records every request for assertions. */
export function fakeApi(routes: Record<string, Handler | Handler[]>) {
  const sent: Sent[] = [];
  const queues = new Map<string, Handler[]>();
  for (const [key, handler] of Object.entries(routes)) queues.set(key, Array.isArray(handler) ? [...handler] : [handler]);

  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const path = typeof input === "string" ? input : input instanceof URL ? input.pathname + input.search : input.url;
    const method = init?.method ?? "GET";
    const headers = Object.fromEntries(Object.entries((init?.headers as Record<string, string>) ?? {}));
    const body = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
    const request = { method, path, headers, body };
    sent.push(request);
    const key = `${method} ${path}`;
    const queue = queues.get(key);
    const handler = queue && (queue.length > 1 ? queue.shift() : queue[0]);
    const answer: Answer = handler === undefined ? { status: 404 } : typeof handler === "function" ? handler(request) : handler;
    return new Response(answer.body === undefined ? null : JSON.stringify(answer.body), {
      status: answer.status,
      headers: answer.headers ?? {},
    });
  });
  return sent;
}

export const PERMISSIONS = {
  ADMINISTRATOR: [
    "alerts:read",
    "assets:read",
    "audit:read",
    "audit:verify",
    "cases:read",
    "exceptions:read",
    "integrations:read",
    "reports:read",
    "scans:read",
    "users:manage",
    "users:read",
    "vulnerabilities:read",
  ],
  EXECUTIVE: ["reports:read"],
  AUDITOR: [
    "alerts:read",
    "assets:read",
    "audit:read",
    "audit:verify",
    "cases:read",
    "exceptions:read",
    "integrations:read",
    "reports:export",
    "reports:read",
    "scans:read",
    "users:read",
    "vulnerabilities:read",
  ],
  VULNERABILITY_MANAGER: [
    "assets:read",
    "exceptions:approve",
    "exceptions:read",
    "reports:configure",
    "reports:export",
    "reports:read",
    "scans:read",
    "scans:run",
    "vulnerabilities:read",
    "vulnerabilities:triage",
  ],
  // As app/security/permissions.py grants them.
  SECURITY_ENGINEER: [
    "alerts:read",
    "alerts:triage",
    "assets:manage",
    "assets:read",
    "cases:manage",
    "cases:read",
    "exceptions:read",
    "exceptions:request",
    "integrations:manage",
    "integrations:read",
    "reports:read",
    "response:execute",
    "scans:configure",
    "scans:read",
    "scans:run",
    "vulnerabilities:read",
    "vulnerabilities:triage",
  ],
} as const;

export function profile(role: keyof typeof PERMISSIONS = "ADMINISTRATOR", pending: string[] = []) {
  return {
    id: "u-1",
    email: "derrick@example.com",
    display_name: "Derrick Mack",
    role,
    mfa_enabled: pending.length === 0,
    pending_steps: pending,
    permissions: [...PERMISSIONS[role]],
    tenant: { id: "t-1", slug: "lab", name: "Lab" },
  };
}

export function authenticated(role: keyof typeof PERMISSIONS = "ADMINISTRATOR", pending: string[] = []) {
  return { status: "authenticated", access_token: "access-1", token_type: "bearer", expires_in: 900, user: profile(role, pending) };
}

/** The common background calls a signed-in shell makes. */
export const SHELL = {
  "GET /api/v1/approvals?status=PENDING": { status: 200, body: { items: [] } },
  "GET /api/v1/audit-logs?limit=1": {
    status: 200,
    body: {
      items: [
        {
          seq: 42,
          id: "a-42",
          occurred_at: "2026-11-27T10:00:00Z",
          actor_label: "derrick@example.com",
          action: "auth.login",
          resource_type: null,
          resource_id: null,
          result: "success",
          source_ip: "127.0.0.1",
          record_hash: "abcd0123456789ef",
        },
      ],
      next_before_seq: null,
    },
  },
  "GET /api/v1/health": { status: 200, body: { status: "ok", version: "0.1.0" } },
  "GET /api/v1/ready": { status: 200, body: { status: "ready" } },
};

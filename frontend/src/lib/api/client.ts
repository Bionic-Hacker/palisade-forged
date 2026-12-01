// The only place the SPA talks to the network (enforced by the palisade-fetch-outside-api-client
// Semgrep rule). It:
//   - allows same-origin /api/* paths only: locally Vite or the web container proxies them to the
//     API, and in AWS the edge routes them;
//   - refuses redirects, so a response can never come from somewhere else;
//   - sends the CSRF header on every state-changing request (the refresh cookie is SameSite=Strict
//     and __Host- scoped; the header is the second lock);
//   - validates every response body at runtime before the app sees it;
//   - turns the API's error envelope into an ApiError the interface can show.
// No credentials or tokens are stored in the browser: the access token lives in memory only (lint
// and Semgrep ban web storage), and the refresh token is an HttpOnly cookie script cannot read.

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
    readonly code: string = "error",
    readonly retryAfter: number | null = null,
  ) {
    super(message);
  }
}

export type Validator<T> = (body: unknown) => body is T;
export type Method = "GET" | "POST" | "PATCH" | "PUT" | "DELETE";

const PATH = /^\/api\/[A-Za-z0-9/_-]*(\?[A-Za-z0-9_=&.%-]*)?$/;

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

function errorFrom(status: number, body: unknown, path: string, retryAfter: string | null): ApiError {
  const retry = retryAfter !== null && /^\d+$/.test(retryAfter) ? Number(retryAfter) : null;
  const envelope = isObject(body) ? body["error"] : undefined;
  if (isObject(envelope) && typeof envelope["message"] === "string") {
    const code = typeof envelope["code"] === "string" ? envelope["code"] : "error";
    return new ApiError(status, envelope["message"], code, retry);
  }
  return new ApiError(status, `${path} answered ${status}`, "error", retry);
}

export interface RequestOptions<T> {
  method?: Method;
  body?: unknown;
  token?: string | null;
  validate: Validator<T>;
  signal?: AbortSignal;
}

export async function apiRequest<T>(path: string, options: RequestOptions<T>): Promise<T> {
  if (!PATH.test(path)) throw new Error("API paths must be same-origin /api/* paths");
  const method = options.method ?? "GET";
  const headers: Record<string, string> = { Accept: "application/json" };
  if (method !== "GET") headers["X-Palisade-CSRF"] = "1";
  if (options.body !== undefined) headers["Content-Type"] = "application/json";
  if (options.token) headers["Authorization"] = `Bearer ${options.token}`;

  const response = await fetch(path, {
    method,
    headers,
    body: options.body === undefined ? null : JSON.stringify(options.body),
    credentials: "same-origin",
    redirect: "error",
    cache: "no-store",
    signal: options.signal ?? null,
  });
  const text = await response.text();
  let body: unknown = undefined;
  if (text) {
    try {
      body = JSON.parse(text);
    } catch {
      throw new ApiError(response.status, `${path} answered with something other than JSON`);
    }
  }
  if (!response.ok) throw errorFrom(response.status, body, path, response.headers.get("Retry-After"));
  if (!options.validate(body)) {
    throw new ApiError(response.status, `${path} answered with an unexpected shape`);
  }
  return body;
}

/** A file from the API (a CSV export), as a Blob, with the same rules as apiRequest: same-origin
 * /api/* only, no redirects, never cached. Errors still answer in JSON. */
export async function apiDownload(path: string, token: string | null): Promise<Blob> {
  if (!PATH.test(path)) throw new Error("API paths must be same-origin /api/* paths");
  const headers: Record<string, string> = { Accept: "text/csv, application/json" };
  if (token) headers["Authorization"] = `Bearer ${token}`;
  const response = await fetch(path, { headers, credentials: "same-origin", redirect: "error", cache: "no-store" });
  if (!response.ok) {
    let body: unknown = undefined;
    try {
      body = JSON.parse(await response.text());
    } catch {
      /* not JSON: the status says enough */
    }
    throw errorFrom(response.status, body, path, response.headers.get("Retry-After"));
  }
  // Read as text: exports are CSV, and this behaves the same in every browser and test runner.
  return new Blob([await response.text()], { type: response.headers.get("Content-Type") ?? "text/csv" });
}

export function apiGet<T>(path: string, validate: Validator<T>, signal?: AbortSignal): Promise<T> {
  return apiRequest(path, { validate, ...(signal ? { signal } : {}) });
}

export type Health = { status: "ok"; version: string };
export const isHealth: Validator<Health> = (body): body is Health =>
  isObject(body) && body["status"] === "ok" && typeof body["version"] === "string";

export type Readiness = { status: "ready" };
export const isReadiness: Validator<Readiness> = (body): body is Readiness =>
  isObject(body) && body["status"] === "ready";

/** For 204 No Content and other empty answers. */
export const isNothing: Validator<undefined> = (body): body is undefined => body === undefined;

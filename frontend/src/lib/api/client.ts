// The only place the SPA talks to the network (enforced by the palisade-fetch-outside-api-client
// Semgrep rule). It:
//   - allows same-origin /api/* paths only: locally Vite or the web container proxies them to the
//     API, and in AWS the edge routes them;
//   - refuses redirects, so a response can never come from somewhere else;
//   - validates every response body at runtime before the app sees it.
// No credentials or tokens are stored in the browser (lint and Semgrep ban web storage).

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

export type Validator<T> = (body: unknown) => body is T;

export async function apiGet<T>(path: string, validate: Validator<T>, signal?: AbortSignal): Promise<T> {
  if (!/^\/api\/[A-Za-z0-9/_-]*$/.test(path)) {
    throw new Error("API paths must be same-origin /api/* paths");
  }
  const response = await fetch(path, {
    headers: { Accept: "application/json" },
    credentials: "same-origin",
    redirect: "error",
    signal: signal ?? null,
  });
  if (!response.ok) throw new ApiError(response.status, `${path} answered ${response.status}`);
  const body: unknown = await response.json();
  if (!validate(body)) throw new ApiError(response.status, `${path} answered with an unexpected shape`);
  return body;
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null;

export type Health = { status: "ok"; version: string };
export const isHealth: Validator<Health> = (body): body is Health =>
  isObject(body) && body["status"] === "ok" && typeof body["version"] === "string";

export type Readiness = { status: "ready" };
export const isReadiness: Validator<Readiness> = (body): body is Readiness =>
  isObject(body) && body["status"] === "ready";

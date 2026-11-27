import { describe, expect, it, vi } from "vitest";
import { ApiError, apiGet, apiRequest, isHealth, isNothing, isReadiness } from "./client";

function answer(status: number, body: unknown) {
  return vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(JSON.stringify(body), { status }));
}

describe("apiGet", () => {
  it("returns a validated body", async () => {
    answer(200, { status: "ok", version: "0.1.0" });
    await expect(apiGet("/api/v1/health", isHealth)).resolves.toEqual({ status: "ok", version: "0.1.0" });
  });

  it("refuses redirects and sends same-origin credentials only", async () => {
    const spy = answer(200, { status: "ready" });
    await apiGet("/api/v1/ready", isReadiness);
    const init = spy.mock.calls[0]?.[1];
    expect(init?.redirect).toBe("error");
    expect(init?.credentials).toBe("same-origin");
  });

  it.each(["https://evil.example/api/v1/health", "//evil.example/api", "/admin", "/api/../x"])(
    "rejects the non same-origin API path %s without calling the network",
    async (path) => {
      const spy = vi.spyOn(globalThis, "fetch");
      await expect(apiGet(path, isHealth)).rejects.toThrow("same-origin");
      expect(spy).not.toHaveBeenCalled();
    },
  );

  it("rejects a body with an unexpected shape", async () => {
    answer(200, { status: "ok" });
    await expect(apiGet("/api/v1/health", isHealth)).rejects.toThrow("unexpected shape");
  });

  it("raises ApiError with the status on failure", async () => {
    answer(503, { code: "not_ready" });
    const error = await apiGet("/api/v1/ready", isReadiness).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).status).toBe(503);
  });
});

describe("apiRequest", () => {
  const ok = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
    vi
      .spyOn(globalThis, "fetch")
      .mockImplementation(async () => new Response(body === undefined ? null : JSON.stringify(body), { status, headers }));
  const any = (body: unknown): body is unknown => body !== null || body === null;

  it("sends the CSRF header and JSON on state-changing requests, never on reads", async () => {
    const spy = ok({});
    await apiRequest("/api/v1/thing", { method: "POST", body: { a: 1 }, validate: any });
    await apiRequest("/api/v1/thing", { validate: any });
    const [post, get] = spy.mock.calls.map(([, init]) => init as RequestInit & { headers: Record<string, string> });
    expect(post?.headers["X-Palisade-CSRF"]).toBe("1");
    expect(post?.headers["Content-Type"]).toBe("application/json");
    expect(post?.body).toBe('{"a":1}');
    expect(get?.headers["X-Palisade-CSRF"]).toBeUndefined();
    expect(post?.redirect).toBe("error");
    expect(post?.cache).toBe("no-store");
  });

  it("turns the error envelope into a message, a code and a wait", async () => {
    ok({ error: { code: "rate_limited", message: "Too many attempts. Try again in 30 seconds." } }, 429, { "Retry-After": "30" });
    const error = await apiRequest("/api/v1/auth/login", { method: "POST", validate: any }).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ApiError);
    expect(error).toMatchObject({ status: 429, code: "rate_limited", retryAfter: 30, message: "Too many attempts. Try again in 30 seconds." });
  });

  it("accepts query strings but nothing that could leave the origin", async () => {
    ok({});
    await expect(apiRequest("/api/v1/approvals?status=PENDING", { validate: any })).resolves.toEqual({});
    for (const path of ["//evil.example/api", "/api/v1/x?next=https://evil.example", "/api/v1/../admin", "https://evil.example/api/"]) {
      await expect(apiRequest(path, { validate: any })).rejects.toThrow("same-origin");
    }
  });

  it("accepts an empty 204 only where nothing is expected", async () => {
    ok(undefined, 204);
    await expect(apiRequest("/api/v1/auth/logout", { method: "POST", validate: isNothing })).resolves.toBeUndefined();
  });

  it("refuses an answer that is not JSON", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("<html>proxy error</html>", { status: 502 }));
    await expect(apiRequest("/api/v1/health", { validate: any })).rejects.toThrow("other than JSON");
  });
});

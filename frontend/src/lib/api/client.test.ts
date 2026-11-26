import { describe, expect, it, vi } from "vitest";
import { ApiError, apiGet, isHealth, isReadiness } from "./client";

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

import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import { authenticated, fakeApi, profile, SHELL } from "../test/fakeApi";
import { App } from "./App";

function renderAt(path = "/") {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );
}

describe("signing in", () => {
  it("offers sign-in when there is no session to restore", async () => {
    fakeApi({ "POST /api/v1/auth/refresh": { status: 401, body: { error: { code: "session_expired", message: "x" } } } });
    renderAt();
    expect(await screen.findByRole("heading", { name: "Sign in" })).toBeInTheDocument();
  });

  it("restores a session from the refresh cookie on reload, without asking again", async () => {
    fakeApi({ "POST /api/v1/auth/refresh": { status: 200, body: authenticated() }, ...SHELL });
    renderAt();
    expect(await screen.findByRole("heading", { name: /Good to see you, Derrick/ })).toBeInTheDocument();
    expect(screen.getByText("Lab")).toBeInTheDocument();
    expect(screen.getByText("Administrator · MFA")).toBeInTheDocument();
  });

  it("goes password, then code, then the shell", async () => {
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": { status: 401 },
      "POST /api/v1/auth/login": { status: 200, body: { status: "mfa_required", challenge_token: "chal-1", expires_in: 300 } },
      "POST /api/v1/auth/mfa/verify": { status: 200, body: authenticated() },
      ...SHELL,
    });
    const user = userEvent.setup();
    renderAt();
    await user.type(await screen.findByLabelText("Email"), "derrick@example.com");
    await user.type(screen.getByLabelText("Password"), "correct horse battery");
    await user.click(screen.getByRole("button", { name: "Continue" }));

    expect(await screen.findByRole("heading", { name: "Verify it's you" })).toBeInTheDocument();
    await user.type(screen.getByLabelText(/Six-digit code/), "123456");
    await user.click(screen.getByRole("button", { name: "Verify" }));
    expect(await screen.findByRole("heading", { name: /Good to see you/ })).toBeInTheDocument();

    const verify = sent.find((r) => r.path === "/api/v1/auth/mfa/verify");
    expect(verify?.body).toEqual({ challenge_token: "chal-1", code: "123456" });
    expect(verify?.headers["X-Palisade-CSRF"]).toBe("1");
    // The token lives in memory and goes out as a bearer header, never as stored state.
    const later = sent.find((r) => r.path === "/api/v1/approvals?status=PENDING");
    expect(later?.headers["Authorization"]).toBe("Bearer access-1");
  });

  it("shows the server's message when sign-in fails, and never says which part was wrong", async () => {
    fakeApi({
      "POST /api/v1/auth/refresh": { status: 401 },
      "POST /api/v1/auth/login": { status: 401, body: { error: { code: "invalid_credentials", message: "Invalid email or password" } } },
    });
    const user = userEvent.setup();
    renderAt();
    await user.type(await screen.findByLabelText("Email"), "derrick@example.com");
    await user.type(screen.getByLabelText("Password"), "wrong wrong wrong");
    await user.click(screen.getByRole("button", { name: "Continue" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Invalid email or password");
  });

  it("shows the throttle message and its wait", async () => {
    fakeApi({
      "POST /api/v1/auth/refresh": { status: 401 },
      "POST /api/v1/auth/login": {
        status: 429,
        headers: { "Retry-After": "120" },
        body: { error: { code: "rate_limited", message: "Too many attempts. Try again in 120 seconds." } },
      },
    });
    const user = userEvent.setup();
    renderAt();
    await user.type(await screen.findByLabelText("Email"), "derrick@example.com");
    await user.type(screen.getByLabelText("Password"), "anything at all");
    await user.click(screen.getByRole("button", { name: "Continue" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Try again in 120 seconds");
  });
});

describe("first sign-in setup", () => {
  it("replaces the one-time password, enrolls MFA with a QR code, and shows recovery codes once", async () => {
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": { status: 401 },
      "POST /api/v1/auth/login": { status: 200, body: authenticated("ADMINISTRATOR", ["mfa_enrollment", "password_change"]) },
      "POST /api/v1/auth/password/change": { status: 204 },
      "GET /api/v1/auth/me": [
        { status: 200, body: profile("ADMINISTRATOR", ["mfa_enrollment"]) },
        { status: 200, body: profile("ADMINISTRATOR") },
      ],
      "POST /api/v1/auth/mfa/enroll": {
        status: 200,
        body: { secret: "JBSWY3DPEHPK3PXP", otpauth_uri: "otpauth://totp/Palisade%20Forged:derrick?secret=JBSWY3DPEHPK3PXP" },
      },
      "POST /api/v1/auth/mfa/enroll/confirm": { status: 200, body: { recovery_codes: ["aaaa-bbbb", "cccc-dddd"] } },
      ...SHELL,
    });
    const user = userEvent.setup();
    renderAt();
    await user.type(await screen.findByLabelText("Email"), "derrick@example.com");
    await user.type(screen.getByLabelText("Password"), "one-time-pass");
    await user.click(screen.getByRole("button", { name: "Continue" }));

    expect(await screen.findByRole("heading", { name: "Choose your password" })).toBeInTheDocument();
    await user.type(screen.getByLabelText("One-time password"), "one-time-pass");
    await user.type(screen.getByLabelText("New password"), "short");
    expect(screen.getByText("Use at least 12 characters.")).toBeInTheDocument();
    await user.clear(screen.getByLabelText("New password"));
    await user.type(screen.getByLabelText("New password"), "a long and private phrase");
    await user.type(screen.getByLabelText("New password, again"), "a long and private phrase");
    await user.click(screen.getByRole("button", { name: "Save password" }));

    expect(await screen.findByRole("heading", { name: "Set up two-factor authentication" })).toBeInTheDocument();
    expect(await screen.findByRole("img", { name: /QR code/ })).toBeInTheDocument();
    expect(screen.getByText("JBSW Y3DP EHPK 3PXP")).toBeInTheDocument();
    await user.type(screen.getByLabelText("Six-digit code"), "654321");
    await user.click(screen.getByRole("button", { name: "Turn on two-factor authentication" }));

    const codes = await screen.findByRole("list", { name: "Recovery codes" });
    expect(within(codes).getAllByRole("listitem").map((li) => li.textContent)).toEqual(["aaaa-bbbb", "cccc-dddd"]);
    const go = screen.getByRole("button", { name: "Continue to Palisade Forged" });
    expect(go).toBeDisabled();
    await user.click(screen.getByLabelText("I have stored these codes somewhere safe"));
    await user.click(go);
    expect(await screen.findByRole("heading", { name: /Good to see you/ })).toBeInTheDocument();

    expect(sent.find((r) => r.path === "/api/v1/auth/password/change")?.body).toEqual({
      current_password: "one-time-pass",
      new_password: "a long and private phrase",
    });
  });
});

describe("the shell", () => {
  it("shows only the compartments the role may use", async () => {
    fakeApi({ "POST /api/v1/auth/refresh": { status: 200, body: authenticated("EXECUTIVE") }, ...SHELL });
    renderAt();
    const nav = await screen.findByRole("navigation", { name: "Main" });
    expect(within(nav).getByRole("link", { name: /Manager Report/ })).toBeInTheDocument();
    expect(within(nav).queryByRole("link", { name: /Integrations/ })).not.toBeInTheDocument();
    expect(within(nav).queryByRole("link", { name: /Audit Log/ })).not.toBeInTheDocument();
    expect(within(nav).queryByRole("list", { name: "Platform" })).not.toBeInTheDocument();
  });

  it("sends a role away from a page it cannot use", async () => {
    fakeApi({ "POST /api/v1/auth/refresh": { status: 200, body: authenticated("EXECUTIVE") }, ...SHELL });
    renderAt("/audit");
    expect(await screen.findByRole("heading", { name: /Good to see you/ })).toBeInTheDocument();
  });

  it("says plainly when a module is not built yet, instead of showing sample data", async () => {
    fakeApi({ "POST /api/v1/auth/refresh": { status: 200, body: authenticated() }, ...SHELL });
    renderAt("/incidents");
    expect(await screen.findByRole("heading", { name: "Incidents" })).toBeInTheDocument();
    expect(screen.getByText(/rather than sample data/)).toBeInTheDocument();
  });

  it("shows the newest audit record without writing to the audit log", async () => {
    const sent = fakeApi({ "POST /api/v1/auth/refresh": { status: 200, body: authenticated() }, ...SHELL });
    renderAt();
    expect(await screen.findByText(/Record 42 · head abcd…89ef/)).toBeInTheDocument();
    // Verification is audited, so loading the shell never triggers it.
    expect(sent.some((r) => r.path === "/api/v1/audit-logs/verify")).toBe(false);
  });

  it("renews an expired access token quietly and retries once", async () => {
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": [
        { status: 200, body: authenticated() },
        { status: 200, body: { ...authenticated(), access_token: "access-2" } },
      ],
      ...SHELL,
      "GET /api/v1/approvals?status=PENDING": [
        { status: 401, body: { error: { code: "session_expired", message: "x" } } },
        { status: 200, body: { items: [] } },
      ],
    });
    renderAt();
    await screen.findByRole("heading", { name: /Good to see you/ });
    await screen.findByText(/Record 42/);
    const approvals = sent.filter((r) => r.path === "/api/v1/approvals?status=PENDING");
    expect(approvals.map((r) => r.headers["Authorization"])).toEqual(["Bearer access-1", "Bearer access-2"]);
  });

  it("folds the phone menu away after choosing a page", async () => {
    fakeApi({ "POST /api/v1/auth/refresh": { status: 200, body: authenticated() }, ...SHELL, "GET /api/v1/approvals": { status: 200, body: { items: [] } } });
    const user = userEvent.setup();
    renderAt();
    const toggle = await screen.findByRole("button", { name: "Menu" });
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    await user.click(toggle);
    expect(screen.getByRole("button", { name: "Close" })).toHaveAttribute("aria-expanded", "true");
    await user.click(within(screen.getByRole("navigation", { name: "Main" })).getByRole("link", { name: /Approvals/ }));
    expect(await screen.findByRole("button", { name: "Menu" })).toHaveAttribute("aria-expanded", "false");
  });

  it("folds a sidebar section away and back, saying so to screen readers", async () => {
    fakeApi({ "POST /api/v1/auth/refresh": { status: 200, body: authenticated() }, ...SHELL });
    const user = userEvent.setup();
    renderAt();
    const nav = await screen.findByRole("navigation", { name: "Main" });
    const section = within(nav).getByRole("button", { name: "Platform" });
    expect(section).toHaveAttribute("aria-expanded", "true");
    expect(within(nav).getByRole("link", { name: "Integrations" })).toBeVisible();
    await user.click(section);
    expect(section).toHaveAttribute("aria-expanded", "false");
    expect(within(nav).queryByRole("link", { name: "Integrations" })).toBeNull();
    await user.click(section);
    expect(within(nav).getByRole("link", { name: "Integrations" })).toBeVisible();
  });

  it("signs out", async () => {
    const sent = fakeApi({
      "POST /api/v1/auth/refresh": { status: 200, body: authenticated() },
      "POST /api/v1/auth/logout": { status: 204 },
      ...SHELL,
    });
    const user = userEvent.setup();
    renderAt();
    await user.click(await screen.findByRole("button", { name: "Sign out" }));
    expect(await screen.findByText("You have signed out.")).toBeInTheDocument();
    expect(sent.some((r) => r.method === "POST" && r.path === "/api/v1/auth/logout")).toBe(true);
  });
});

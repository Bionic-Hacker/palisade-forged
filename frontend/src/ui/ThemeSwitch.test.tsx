/// <reference types="node" />
import { act, render, screen } from "@testing-library/react";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { runInThisContext } from "node:vm";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { THEME_KEY } from "../lib/theme";
import { ThemeSwitch } from "./ThemeSwitch";

let systemLight = false;
const listeners = new Set<() => void>();

function mockSystem() {
  vi.stubGlobal("matchMedia", (query: string) => ({
    get matches() {
      return query === "(prefers-color-scheme: light)" && systemLight;
    },
    media: query,
    addEventListener: (_: string, fn: () => void) => listeners.add(fn),
    removeEventListener: (_: string, fn: () => void) => listeners.delete(fn),
  }));
}

function systemSwitchesTo(light: boolean) {
  systemLight = light;
  act(() => listeners.forEach((fn) => fn()));
}

const theme = () => document.documentElement.getAttribute("data-theme");

beforeEach(() => {
  systemLight = false;
  listeners.clear();
  window.localStorage.clear();
  document.documentElement.setAttribute("data-theme", "dark");
  mockSystem();
});

afterEach(() => vi.unstubAllGlobals());

describe("ThemeSwitch", () => {
  it("follows the system by default", () => {
    systemLight = true;
    render(<ThemeSwitch />);
    expect(screen.getByRole("button", { name: "System" })).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    expect(theme()).toBe("light");
  });

  it("applies and saves an explicit choice", async () => {
    render(<ThemeSwitch />);
    await userEvent.click(screen.getByRole("button", { name: "Light" }));
    expect(theme()).toBe("light");
    expect(window.localStorage.getItem(THEME_KEY)).toBe("light");
    expect(screen.getByRole("button", { name: "Light" })).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    await userEvent.click(screen.getByRole("button", { name: "Dark" }));
    expect(theme()).toBe("dark");
    expect(window.localStorage.getItem(THEME_KEY)).toBe("dark");
  });

  it("remembers the choice next time", () => {
    window.localStorage.setItem(THEME_KEY, "light");
    render(<ThemeSwitch />);
    expect(screen.getByRole("button", { name: "Light" })).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    expect(theme()).toBe("light");
  });

  it("on System, follows the system when it changes", async () => {
    render(<ThemeSwitch />);
    await userEvent.click(screen.getByRole("button", { name: "System" }));
    expect(theme()).toBe("dark");
    systemSwitchesTo(true);
    expect(theme()).toBe("light");
    systemSwitchesTo(false);
    expect(theme()).toBe("dark");
  });

  it("an explicit choice ignores the system", async () => {
    render(<ThemeSwitch />);
    await userEvent.click(screen.getByRole("button", { name: "Dark" }));
    systemSwitchesTo(true);
    expect(theme()).toBe("dark");
  });

  it("still works when storage is blocked", async () => {
    vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
      throw new DOMException("blocked", "SecurityError");
    });
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new DOMException("blocked", "SecurityError");
    });
    render(<ThemeSwitch />);
    await userEvent.click(screen.getByRole("button", { name: "Light" }));
    expect(theme()).toBe("light");
  });
});

describe("public/theme.js, which runs before the page draws", () => {
  // The real file, run as the browser runs a classic <script>: once, in the page's context.
  const script = readFileSync(join(__dirname, "../../public/theme.js"), "utf8");
  const run = async () => {
    runInThisContext(script);
  };

  it("applies a saved choice", async () => {
    window.localStorage.setItem(THEME_KEY, "light");
    await run();
    expect(theme()).toBe("light");
  });

  it("follows the system without one, and ignores a value it does not know", async () => {
    systemLight = true;
    await run();
    expect(theme()).toBe("light");
    window.localStorage.setItem(THEME_KEY, "purple");
    systemLight = false;
    await run();
    expect(theme()).toBe("dark");
  });
});

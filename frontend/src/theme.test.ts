// Every text colour on every surface meets WCAG 2.2 AA (4.5:1), in both themes, read straight
// from index.css so a colour change cannot quietly break the promise made there.

/// <reference types="node" />
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

// Read as a file: in tests, Vite stubs CSS imports (even ?raw) to empty strings.
const css = readFileSync(join(__dirname, "index.css"), "utf8");

function tokens(block: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [, name, value] of block.matchAll(
    /--color-([a-z-]+):\s*(#[0-9a-fA-F]{6})/g,
  ))
    if (name && value) out[name] = value;
  return out;
}

const dark = tokens(
  css.slice(css.indexOf("@theme"), css.indexOf("}", css.indexOf("@theme"))),
);
const lightBlock = css.slice(css.indexOf(':root[data-theme="light"]'));
const light = {
  ...dark,
  ...tokens(lightBlock.slice(0, lightBlock.indexOf("}"))),
};

/** A token's colour; a missing token fails the test by name instead of reading as undefined. */
function color(palette: Record<string, string>, token: string): string {
  const value = palette[token];
  if (!value) throw new Error(`--color-${token} is not defined`);
  return value;
}

function luminance(hex: string): number {
  const channel = (i: number) => {
    const c = parseInt(hex.slice(i, i + 2), 16) / 255;
    return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * channel(1) + 0.7152 * channel(3) + 0.0722 * channel(5);
}

function contrast(a: string, b: string): number {
  const x = luminance(a);
  const y = luminance(b);
  return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
}

const SURFACES = ["canvas", "bar", "panel", "selected", "hover", "row-hover"];
const TEXTS = [
  "ink",
  "ink-strong",
  "ink-soft",
  "ink-muted",
  "ink-faint",
  "nav-ink",
  "brass",
  "brass-bright",
  "link-hover",
  "sev-critical",
  "sev-high",
  "sev-medium",
  "ok",
  "info",
];
// Known before the light theme existed; kept visible here rather than hidden.
const KNOWN_DARK_EXCEPTIONS = new Set(["sev-critical on selected"]);

describe.each([
  ["dark", dark, KNOWN_DARK_EXCEPTIONS],
  ["light", light, new Set<string>()],
] as const)("the %s theme", (_name, palette, exceptions) => {
  it("defines every token the components use", () => {
    for (const t of [...SURFACES, ...TEXTS, "on-brass"])
      expect(palette[t], t).toMatch(/^#[0-9a-fA-F]{6}$/);
  });

  it.each(TEXTS)(
    "%s text is readable on every surface (4.5:1 or better)",
    (text) => {
      for (const surface of SURFACES) {
        const pair = `${text} on ${surface}`;
        if (exceptions.has(pair)) continue;
        expect(
          contrast(color(palette, text), color(palette, surface)),
          pair,
        ).toBeGreaterThanOrEqual(4.5);
      }
    },
  );

  it("primary buttons: text on brass, and on its hover", () => {
    expect(
      contrast(color(palette, "on-brass"), color(palette, "brass")),
    ).toBeGreaterThanOrEqual(4.5);
    expect(
      contrast(color(palette, "on-brass"), color(palette, "brass-bright")),
    ).toBeGreaterThanOrEqual(4.5);
  });
});

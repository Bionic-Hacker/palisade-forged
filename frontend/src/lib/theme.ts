// The colour theme: light, dark, or follow the system. The choice is kept in this browser only
// (localStorage); public/theme.js applies it before the page draws, and this module keeps it in
// step afterwards, including when the system switches while "system" is chosen.
//
// The one exception to the web-storage ban (ADR-0007): this file alone may use localStorage, for
// one key holding "light", "dark" or "system". Never tokens, session data or anything about the
// user; ESLint and Semgrep still refuse web storage everywhere else.

import { useEffect, useState } from "react";

export type ThemePreference = "light" | "dark" | "system";
export type Theme = "light" | "dark";

export const THEME_KEY = "palisade-theme";
const QUERY = "(prefers-color-scheme: light)";

export function readPreference(): ThemePreference {
  try {
    // nosemgrep: palisade-web-storage -- the theme preference only (ADR-0007 exception)
    const saved = window.localStorage.getItem(THEME_KEY);
    if (saved === "light" || saved === "dark" || saved === "system")
      return saved;
  } catch {
    // storage blocked: follow the system
  }
  return "system";
}

function systemTheme(): Theme {
  return typeof window.matchMedia === "function" &&
    window.matchMedia(QUERY).matches
    ? "light"
    : "dark";
}

export function resolveTheme(preference: ThemePreference): Theme {
  return preference === "system" ? systemTheme() : preference;
}

export function applyTheme(theme: Theme): void {
  document.documentElement.setAttribute("data-theme", theme);
}

export function savePreference(preference: ThemePreference): void {
  try {
    // nosemgrep: palisade-web-storage -- the theme preference only (ADR-0007 exception)
    window.localStorage.setItem(THEME_KEY, preference);
  } catch {
    // storage blocked: the choice lasts for this page only
  }
}

/** The current preference, the theme it resolves to, and a setter that saves and applies it. */
export function useTheme(): {
  preference: ThemePreference;
  theme: Theme;
  setPreference: (p: ThemePreference) => void;
} {
  const [preference, setPreferenceState] =
    useState<ThemePreference>(readPreference);
  const [system, setSystem] = useState<Theme>(systemTheme);
  const theme: Theme = preference === "system" ? system : preference;

  // Track the system's theme (only consulted while "system" is chosen).
  useEffect(() => {
    if (typeof window.matchMedia !== "function") return;
    const media = window.matchMedia(QUERY);
    const follow = () => setSystem(media.matches ? "light" : "dark");
    media.addEventListener("change", follow);
    return () => media.removeEventListener("change", follow);
  }, []);

  useEffect(() => applyTheme(theme), [theme]);

  const setPreference = (next: ThemePreference) => {
    savePreference(next);
    setPreferenceState(next);
  };
  return { preference, theme, setPreference };
}

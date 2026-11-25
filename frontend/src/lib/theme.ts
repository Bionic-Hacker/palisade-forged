import type { Theme } from "./types";

/**
 * Apply a colour theme to the page. The themes are two sets of design tokens (index.css). The
 * page starts dark (index.html sets `data-theme="dark"`); removing it shows the light theme. The
 * choice itself is saved with the user's account, not in browser storage (ADR-0003).
 */
export function applyTheme(theme: Theme): void {
  const root = document.documentElement;
  if (theme === "dark") root.dataset.theme = "dark";
  else delete root.dataset.theme;
}

export function currentTheme(): Theme {
  return document.documentElement.dataset.theme === "dark" ? "dark" : "light";
}

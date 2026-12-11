// Light, dark, or follow the system: three buttons that touch, the chosen one pressed. Flat, like
// every control here; the brass marks the selection.

import { useTheme, type ThemePreference } from "../lib/theme";

const OPTIONS: { value: ThemePreference; label: string }[] = [
  { value: "light", label: "Light" },
  { value: "dark", label: "Dark" },
  { value: "system", label: "System" },
];

export function ThemeSwitch() {
  const { preference, theme, setPreference } = useTheme();
  return (
    <div role="group" aria-label="Colour theme" className="flex">
      {OPTIONS.map(({ value, label }, i) => {
        const pressed = preference === value;
        return (
          <button
            key={value}
            type="button"
            aria-pressed={pressed}
            title={
              value === "system"
                ? `Follow the system (now ${theme})`
                : `${label} theme`
            }
            onClick={() => setPreference(value)}
            className={[
              "h-8 cursor-pointer border px-2.5 text-[11px] font-medium tracking-[0.06em] uppercase",
              i > 0 ? "-ml-px" : "",
              pressed
                ? "relative z-[1] border-brass bg-selected text-ink-strong"
                : "border-rule-strong bg-transparent text-ink-faint hover:bg-hover hover:text-ink",
            ].join(" ")}
          >
            {label}
          </button>
        );
      })}
    </div>
  );
}

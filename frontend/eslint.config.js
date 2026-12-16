import js from "@eslint/js";
import jsxA11y from "eslint-plugin-jsx-a11y";
import reactHooks from "eslint-plugin-react-hooks";
import globals from "globals";
import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["dist", "node_modules", "coverage"] },
  {
    extends: [js.configs.recommended, ...tseslint.configs.strict],
    files: ["**/*.{ts,tsx}"],
    languageOptions: { ecmaVersion: 2022, globals: globals.browser },
    plugins: { "react-hooks": reactHooks, "jsx-a11y": jsxA11y },
    rules: {
      ...reactHooks.configs.recommended.rules,
      ...jsxA11y.configs.strict.rules,
      // Security: these patterns are banned outright, not reviewed case by case.
      "no-eval": "error",
      "no-implied-eval": "error",
      "no-new-func": "error",
      "no-restricted-syntax": [
        "error",
        {
          selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']",
          message: "dangerouslySetInnerHTML is banned (XSS). Render text, not HTML.",
        },
        {
          selector: "MemberExpression[property.name=/^(innerHTML|outerHTML)$/]",
          message: "Direct HTML injection is banned (XSS).",
        },
      ],
      "no-restricted-globals": [
        "error",
        { name: "localStorage", message: "Never store tokens or security data in localStorage." },
        { name: "sessionStorage", message: "Never store tokens or security data in sessionStorage." },
      ],
      // The same ban through window.* or globalThis.*, so it cannot be stepped around.
      "no-restricted-properties": [
        "error",
        { object: "window", property: "localStorage", message: "Never store tokens or security data in localStorage." },
        { object: "window", property: "sessionStorage", message: "Never store tokens or security data in sessionStorage." },
        { object: "globalThis", property: "localStorage", message: "Never store tokens or security data in localStorage." },
        { object: "globalThis", property: "sessionStorage", message: "Never store tokens or security data in sessionStorage." },
      ],
    },
  },
  {
    // The one exception (ADR-0007): the colour theme's preference, one non-sensitive key.
    files: ["src/lib/theme.ts"],
    rules: { "no-restricted-properties": "off" },
  },
  {
    // Tests set up and inspect storage to prove the code above behaves.
    files: ["**/*.test.{ts,tsx}"],
    rules: { "no-restricted-properties": "off", "no-restricted-globals": "off" },
  },
);

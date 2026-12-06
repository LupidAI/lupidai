import { defineConfig, globalIgnores } from "eslint/config";
import nextVitals from "eslint-config-next/core-web-vitals";
import nextTs from "eslint-config-next/typescript";

const eslintConfig = defineConfig([
  ...nextVitals,
  ...nextTs,
  // Override default ignores of eslint-config-next.
  globalIgnores([
    // Default ignores of eslint-config-next:
    ".next/**",
    "out/**",
    "build/**",
    "next-env.d.ts",
    // Build-artifact backups. ESLint flat config does NOT read .gitignore,
    // and the ".next/**" pattern above does not cover sibling backup dirs
    // like ".next.pre-merge-bak/" (a gitignored build snapshot). Without this
    // the minified webpack chunks inside get linted, producing ~1k spurious
    // errors + ~28k warnings. Glob both the dir and any future ".next*.bak".
    ".next.*/**",
    ".next-*.bak/**",
    // Standalone Node.js scripts (CommonJS, not part of the Next.js app bundle)
    "qa-test.js",
    "tests/**",
  ]),
  {
    rules: {
      // These are intentional patterns (form reset on open, timer label sync, query data sync).
      // Downgrade to warning so CI doesn't fail on legitimate setState-in-effect usage.
      "react-hooks/set-state-in-effect": "warn",
    },
  },
  // W4-LINT — Vendored third-party library: components/animate-ui/** is copied
  // verbatim from animate-ui.com (motion/react + Radix composeEventHandlers /
  // asChild / Slot). It was NOT authored for the React Compiler, so the
  // eslint-plugin-react-hooks@7 compiler rules produce false positives on it
  // (ref access during render, incompatible-library, memoization shape). This
  // is the node_modules-equivalent treatment: turn those rules OFF for this
  // vendored dir ONLY. First-party code keeps full coverage.
  {
    files: ["components/animate-ui/**/*.{ts,tsx}"],
    rules: {
      "react-hooks/refs": "off",
      "react-hooks/incompatible-library": "off",
      "react-hooks/preserve-manual-memoization": "off",
      "react-hooks/immutability": "off",
      "react-hooks/set-state-in-render": "off",
    },
  },
  // Sprint 2.9.1.1 / 2.9.1.3 — Audit-specific design-token + i18n enforcement.
  // Scoped to audit component paths only; users / fleet / ops surfaces are
  // not subject to the i18n rule.
  {
    files: [
      "components/audit/**/*.tsx",
      "components/audit-*.tsx",
      // WS-24: audit page moved into the project route tree. Keep the
      // legacy flat path in the glob in case a redirect ships later.
      // Bracket dirs ([ws], [p]) are escaped because ESLint's `files`
      // patterns are micromatch globs and unescaped brackets parse as
      // character classes (matching e.g. one of "w"/"s" instead of the
      // literal directory name "[ws]"). See EV-FE-VISUAL-TOKENS review.
      "app/(dashboard)/audit/**/*.tsx",
      "app/(dashboard)/workspaces/\\[ws\\]/projects/\\[p\\]/audit/**/*.tsx",
    ],
    rules: {
      "no-restricted-syntax": [
        "error",
        {
          selector: "Literal[value=/#[0-9a-fA-F]{3,8}/]",
          message: "Inline hex colors forbidden in audit components (Sprint 2.9.1.1). Use var(--audit-*) tokens from globals.css instead.",
        },
        {
          selector: "JSXText[value=/\\S/]",
          message: "Inline JSX text forbidden in audit components (Sprint 2.9.1.3). Import { t } from '@/lib/i18n/audit.en' and use t('audit.*.key') instead. Whitespace-only text is allowed.",
        },
      ],
    },
  },
  // EV-FE-VISUAL-TOKENS (#62 follow-up) — extend the hex-color ban to the
  // alert / device / observability surfaces and their workspace+project
  // route trees. The i18n rule above stays audit-only; this block enforces
  // ONLY the design-token rule on the broader sprint surface area.
  //
  // EV-FE-CHART-PALETTE (2026-06-01): components/alert-rules/** is NOW in
  // this list. The design system grew a chart-palette token tier
  // (--ac-chart-{critical,warning,info,healthy,cursor}, defined on :root
  // and .dark in app/globals.css) consumed via hooks/use-chart-palette.ts.
  // detection-pressure-field.tsx and rule-backtest-panel.tsx were
  // migrated off the old COPPER / AMBER / PATINA / VERDIGRIS constants
  // and inline #94a3b8 / #3A7045 literals to read those tokens at runtime.
  // It is now safe to enforce the hex ban on this folder.
  {
    files: [
      "components/alerts/**/*.tsx",
      "components/alert-rules/**/*.tsx",
      "components/devices/**/*.tsx",
      "components/device-*.tsx",
      "components/observability/**/*.tsx",
      // Bracket dirs ([ws], [p]) are escaped — see note on the audit
      // rule above. Unescaped brackets are micromatch character classes
      // and do not match literal directory names.
      "app/(dashboard)/workspaces/\\[ws\\]/audit/**/*.tsx",
      "app/(dashboard)/workspaces/\\[ws\\]/projects/\\[p\\]/alert-rules/**/*.tsx",
      "app/(dashboard)/workspaces/\\[ws\\]/projects/\\[p\\]/alerts/**/*.tsx",
      "app/(dashboard)/workspaces/\\[ws\\]/projects/\\[p\\]/devices/**/*.tsx",
    ],
    rules: {
      "no-restricted-syntax": [
        "error",
        {
          selector: "Literal[value=/#[0-9a-fA-F]{3,8}/]",
          message: "Inline hex colors forbidden in alert/device/observability components (EV-FE-VISUAL-TOKENS). Use var(--ac-*) tokens from globals.css instead, or useChartPalette() for chart colors (EV-FE-CHART-PALETTE).",
        },
      ],
    },
  },
]);

export default eslintConfig;

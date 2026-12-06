#!/usr/bin/env node
/**
 * ENT-7 (Wave 2.5) — i18n scaffold drift ratchet, WARN mode.
 *
 * The console ships EN-only but now has a real next-intl runtime (provider +
 * `messages/en.json` + cookie/Accept-Language locale resolution). This script
 * is the RATCHET that keeps the scaffold wired and stops NEW hardcoded strings
 * creeping back into the ONE surface we already migrated (the login form):
 *
 *   1. WIRING CHECK (hard-ish invariants, but still WARN/exit-0): the plugin,
 *      the request config, the message catalogue, and the provider must all be
 *      present. If any is missing the scaffold is broken and localization
 *      stops being a content task.
 *   2. DRIFT RATCHET: counts raw JSXText literals in the migrated surface(s)
 *      and WARNs (exit 0) if the count GOES UP vs the snapshot in
 *      `scripts/i18n-baseline.json`. As more surfaces migrate in Wave 3, add
 *      them to MIGRATED_SURFACES and re-snapshot with --write.
 *
 * NON-BLOCKING by design (mirrors DS-6 / ENT-4 ratchets): it never fails
 * `npm run lint`. Flip `ENFORCE = true` once the migrated surfaces hit 0
 * hardcoded strings and the team wants a hard gate.
 *
 * Run: `node scripts/check-i18n.mjs`         (report + ratchet)
 *      `node scripts/check-i18n.mjs --write` (re-snapshot baseline)
 */
import { readFileSync, existsSync } from "node:fs";
import { writeFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..");
const BASELINE = join(HERE, "i18n-baseline.json");
const WRITE = process.argv.includes("--write");
const ENFORCE = false; // flip to true once migrated surfaces reach 0

// Files that MUST exist for the scaffold to be wired end-to-end.
const WIRING = [
  { path: "i18n/request.ts", must: /getRequestConfig/ },
  { path: "messages/en.json", must: /"app"/ },
  { path: "next.config.ts", must: /createNextIntlPlugin/ },
  { path: "app/layout.tsx", must: /NextIntlClientProvider/ },
];

// Surfaces already migrated to the catalogue. New migrations get added here as
// they land, then re-snapshot with --write.
//
// ENT-7 P0 wave: login-form (finished), the global + dashboard error
// boundaries, the shared empty/error states, and the destructive-confirm
// dialogs (confirm-remove, break-glass, tenant freeze + its confirm dialog).
// The nav shell (lupi-shell) migrates only its top-level rail labels via a
// catalogue lookup keyed on module id; its deep flyout sub-items stay on their
// literal labels this wave, so it is intentionally NOT ratcheted here.
const MIGRATED_SURFACES = [
  "app/login/login-form.tsx",
  "app/error.tsx",
  "app/(dashboard)/error.tsx",
  "components/empty-state.tsx",
  "components/error-state.tsx",
  "components/confirm-remove-dialog.tsx",
  "components/break-glass-modal.tsx",
  "components/tenant/freeze-confirm-dialog.tsx",
  "components/tenant/tenant-freeze-control.tsx",
];

// A rough count of raw JSXText: text sitting directly between JSX tags that is
// not an expression `{…}`, not whitespace, and not punctuation-only. This is a
// heuristic ratchet, not a parser — good enough to catch a NEW `<h2>Sign
// in.</h2>` sneaking back in.
const JSX_TEXT_RE = />(\s*[A-Za-z][^<>{}]*?)</g;

function countHardcodedJsxText(src) {
  let n = 0;
  for (const m of src.matchAll(JSX_TEXT_RE)) {
    const text = m[1].trim();
    if (text.length < 2) continue;
    // Ignore text that is clearly not user-facing copy.
    if (/^[\d\s.,:;/|·—–-]+$/.test(text)) continue;
    n += 1;
  }
  return n;
}

let broken = 0;
console.log("[i18n] scaffold wiring check:");
for (const w of WIRING) {
  const full = join(ROOT, w.path);
  const ok = existsSync(full) && w.must.test(readFileSync(full, "utf8"));
  console.log(`  ${ok ? "✓" : "✗"} ${w.path}`);
  if (!ok) broken += 1;
}
if (broken) {
  console.warn(`[i18n] WARN: ${broken} scaffold wiring check(s) failed — localization is no longer a pure content task. (non-blocking)`);
}

const counts = {};
for (const surface of MIGRATED_SURFACES) {
  const full = join(ROOT, surface);
  counts[surface] = existsSync(full) ? countHardcodedJsxText(readFileSync(full, "utf8")) : 0;
}

if (WRITE) {
  writeFileSync(BASELINE, JSON.stringify({ counts, note: "ENT-7 i18n hardcoded-JSXText ratchet on migrated surfaces" }, null, 2) + "\n");
  console.log(`[i18n] baseline written:`, counts);
  process.exit(0);
}

const baseline = existsSync(BASELINE) ? JSON.parse(readFileSync(BASELINE, "utf8")).counts ?? {} : {};
let regressions = 0;
console.log("[i18n] hardcoded-JSXText ratchet on migrated surfaces (WARN mode):");
for (const surface of MIGRATED_SURFACES) {
  const now = counts[surface];
  const base = baseline[surface] ?? 0;
  const arrow = now > base ? "▲ WORSE" : now < base ? "▼ better" : "= same";
  if (now > base) regressions += 1;
  console.log(`  ${surface.padEnd(34)} ${String(now).padStart(3)} / ${String(base).padStart(3)}  ${arrow}`);
}

if (regressions) {
  console.warn(`[i18n] WARN: ${regressions} migrated surface(s) gained hardcoded strings — route them through useTranslations() + messages/en.json. (non-blocking)`);
}
if (!regressions && !broken) console.log("[i18n] no new drift. ✓");

const hardFail = ENFORCE && (regressions > 0 || broken > 0);
process.exit(hardFail ? 1 : 0);

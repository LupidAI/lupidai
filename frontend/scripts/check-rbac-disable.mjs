#!/usr/bin/env node
/**
 * ENT-4 (Wave 2.5) — RBAC-disable ratchet, WARN mode.
 *
 * The RBAC-aware control primitive already exists and is the right tool:
 * `<ActionGate action=… scope=…>` (components/action-gate.tsx) renders a
 * disabled control WITH a tooltip reason by default, hides, or shows-readonly,
 * driven by a live effective-actions resolver — adopted ~150×. The anti-pattern
 * it replaces is a RAW `disabled={!isAdmin}` / `disabled={!isOwner}` on an
 * action control, which greys the button out with NO reason (the operator
 * can't tell "you lack permission" from "not applicable right now").
 *
 * This script RATCHETS that anti-pattern: it counts raw `disabled={…}`
 * expressions whose predicate references a role/permission signal
 * (isAdmin/isOwner/isSuperAdmin/isOperator/can…/has…Permission/effectiveActions)
 * outside components/ui + action-gate.tsx, snapshots the count into
 * `scripts/rbac-disable-baseline.json`, and WARNs (exit 0) if it GOES UP — i.e.
 * a NEW reasonless RBAC disable slipped in instead of using <ActionGate>. Flip
 * to ERROR once the count is driven to 0.
 *
 * Run: `node scripts/check-rbac-disable.mjs`         (report + ratchet)
 *      `node scripts/check-rbac-disable.mjs --write` (re-snapshot baseline)
 */
import { readdirSync, readFileSync, writeFileSync, existsSync, statSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..");
const SCAN_DIRS = ["app", "components"];
const BASELINE = join(HERE, "rbac-disable-baseline.json");
const WRITE = process.argv.includes("--write");

// A `disabled={…}` whose expression references an RBAC/permission signal.
const RE = /disabled=\{[^}]*\b(?:isAdmin|isOwner|isSuperAdmin|isOperator|canManage|can[A-Z]\w*|has(?:Permission|Role|Action)|effectiveActions|allowedActions)\b[^}]*\}/g;

function walk(dir) {
  const out = [];
  let entries;
  try { entries = readdirSync(dir); } catch { return out; }
  for (const e of entries) {
    const p = join(dir, e);
    const st = statSync(p);
    if (st.isDirectory()) { out.push(...walk(p)); continue; }
    if (!/\.tsx$/.test(p)) continue;
    // Exclude the primitive itself, the UI kit, and test files.
    if (p.includes("/components/ui/") || p.includes("action-gate") || /\.test\.tsx$/.test(p) || p.includes("/__tests__/")) continue;
    out.push(p);
  }
  return out;
}

const files = SCAN_DIRS.flatMap((d) => walk(join(ROOT, d)));
let count = 0;
const hits = [];
for (const f of files) {
  const src = readFileSync(f, "utf8");
  const m = src.match(RE);
  if (m) { count += m.length; hits.push(`${f.replace(ROOT + "/", "")}: ${m.length}`); }
}

const baseline = existsSync(BASELINE) ? JSON.parse(readFileSync(BASELINE, "utf8")).count ?? 0 : null;

if (WRITE) {
  writeFileSync(BASELINE, JSON.stringify({ count, note: "ENT-4 raw RBAC-disable ratchet — prefer <ActionGate>; drive to 0 then enforce" }, null, 2) + "\n");
  console.log(`[rbac-disable] baseline written: ${count}`);
  process.exit(0);
}

console.log(`[rbac-disable] raw RBAC \`disabled={…}\` outside <ActionGate>: ${count}${baseline == null ? "" : ` / ${baseline} baseline`}`);
if (baseline != null && count > baseline) {
  console.log(`[rbac-disable] WARN: ${count - baseline} NEW reasonless RBAC disable(s) — use <ActionGate action=… scope=…> (gives a tooltip reason) instead. (non-blocking)`);
  for (const h of hits) console.log(`  ${h}`);
} else if (baseline != null && count < baseline) {
  console.log(`[rbac-disable] improved ${baseline} → ${count}; re-snapshot with --write.`);
} else {
  console.log(`[rbac-disable] no new drift. ✓`);
}
process.exit(0);

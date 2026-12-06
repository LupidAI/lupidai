#!/usr/bin/env node
/**
 * W1-T7 — design-token class codemod (UX overhaul, plan §6 W1-T7).
 *
 * Rewrites Tailwind class tokens inside STRING LITERALS and TEMPLATE LITERALS
 * only (parsed with the TypeScript compiler, so comments, JSX text, regexes
 * and `.toUpperCase()` calls are never touched):
 *
 *   alpha text      text-muted-foreground/(70|75|80|85|90)        → text-fg-secondary
 *                   text-muted-foreground/(30..65)                → text-fg-tertiary
 *                   text-foreground/(80|85|90)                    → text-fg-secondary
 *                   text-foreground/(40..75)                      → text-fg-tertiary
 *   surfaces        bg-card/(20|30|40|50|60)                      → bg-card
 *                   border-border/(40|50|60)                      → border-border
 *   raw px sizes    text-[13px]                                   → text-body
 *                   text-[12px] / text-[11px] / text-[10px]       → text-meta
 *   eyebrow         a literal with text-eyebrow + uppercase: drop font-mono,
 *                   tracking-* → tracking-[0.04em]
 *   mono+uppercase  any other literal with font-mono + uppercase: drop
 *                   uppercase and wide tracking (tracking-mono,
 *                   tracking-display-mono, tracking-wider, tracking-widest,
 *                   tracking-[≥0.06em]); font-mono stays.
 *
 * Variant prefixes (`hover:`, `md:`, `group-hover:` …) and the `!` important
 * marker are preserved.
 *
 * hover-promote (W1P-T1): a hover / group-hover / focus* text colour must be
 * strictly MORE emphatic than the literal's unprefixed text colour in BOTH
 * themes. Names alone cannot decide that — in dark, muted-foreground ==
 * fg-tertiary (#8A8A80), and in light muted-foreground (#4A4C4E) is darker
 * than fg-secondary (#55575A) — so the comparison uses the measured contrast
 * of each colour against the page in light and dark (scripts/text-emphasis.mjs,
 * read from app/globals.css). Any ladder variant (foreground /
 * muted-foreground / fg-secondary / fg-tertiary) that is equal or lower in
 * either theme is promoted to the lowest token above the base in both:
 * fg-tertiary → text-fg-secondary; fg-secondary / muted-foreground →
 * text-foreground. This covers pairs the alpha mapping collapsed
 * (`/70 hover:/85` → same token), pairs it made equal in one theme
 * (`text-muted-foreground/40 hover:text-muted-foreground` →
 * `text-fg-tertiary hover:text-muted-foreground`), reversed pairs
 * (`text-muted-foreground hover:text-foreground/85`) and hand-written ones. A
 * variant identical to a text-foreground base (nothing above it) is dead and
 * dropped (hover-drop-noop). `check-design-tokens.mjs` rule `hover-no-op`
 * enforces the same test.
 *
 * Files under components/ui/ and the files owned by the
 * other W1 tasks (EXCLUDE below) are skipped, as are tests.
 *
 * Run: node scripts/codemod-design-tokens.mjs --dry   (per-rule counts only)
 *      node scripts/codemod-design-tokens.mjs         (apply in place)
 *      add --verbose to list every touched file.
 *      add --root <dir> to run against another checkout of frontend/ (e.g. a
 *      `git archive` of the pre-codemod tree) — EXCLUDE paths and the
 *      text-ladder palette still come from this checkout.
 */
import { readdirSync, readFileSync, writeFileSync, statSync, existsSync } from "node:fs";
import { join, dirname, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import ts from "typescript";
import { loadThemes, hoverNoOps, splitToken } from "./text-emphasis.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = process.argv.includes("--root")
  ? process.argv[process.argv.indexOf("--root") + 1]
  : join(HERE, "..");
const SCAN_DIRS = ["app", "components"];
/** Text-ladder colours per theme, always from THIS checkout's globals.css (the target palette). */
const THEMES = loadThemes(readFileSync(join(HERE, "..", "app", "globals.css"), "utf8"));
const DRY = process.argv.includes("--dry");
const VERBOSE = process.argv.includes("--verbose");
const INCLUDE_DIRTY = process.argv.includes("--include-dirty");

/**
 * Files with uncommitted changes are being edited by someone else (the W1
 * tasks run in parallel in one working tree) — skip them unless
 * --include-dirty is passed. Read-only git call; no git → nothing skipped.
 */
function dirtyFiles() {
  try {
    const out = execFileSync("git", ["status", "--porcelain", "--untracked-files=all", "--", "."], {
      cwd: ROOT,
      encoding: "utf8",
    });
    const prefix = execFileSync("git", ["rev-parse", "--show-prefix"], { cwd: ROOT, encoding: "utf8" }).trim();
    return new Set(
      out
        .split("\n")
        .filter(Boolean)
        .map((l) => l.slice(3).replace(/^"|"$/g, ""))
        .map((f) => (f.startsWith(prefix) ? f.slice(prefix.length) : f)),
    );
  } catch {
    return new Set();
  }
}
const DIRTY = INCLUDE_DIRTY ? new Set() : dirtyFiles();

/** Files owned by W1-T1..T6 and W1-T8 (plan §W1-T7), relative to frontend/. */
const EXCLUDE = new Set([
  "app/globals.css",
  "app/layout.tsx",
  "components/chip.tsx",
  "components/ui/badge.tsx",
  "components/ui/status-badge.tsx",
  "components/alerts/severity-styles.ts",
  "components/page-opener.tsx",
  "components/page-header.tsx",
  "components/page-container.tsx",
  "components/page-skeleton.tsx",
  "components/section-card.tsx",
  "components/ui/card.tsx",
  "components/dashboard/dashboard-card.tsx",
  "components/empty-state.tsx",
  "components/error-state.tsx",
  "components/ui/button.tsx",
  "components/confirm-action-dialog.tsx",
  "components/ui/stat-tile.tsx",
  "components/dashboard/stat-card.tsx",
  "components/dashboard/stat-grid.tsx",
  "components/ui/table.tsx",
  "components/data-table.tsx",
  "components/ui/key-value-list.tsx",
  "components/entity-link.tsx",
  "components/access-denied-boundary.tsx",
  "components/access-denied-panel.tsx",
  "components/tenant/tenant-freeze-control.tsx",
  "app/(dashboard)/workspaces/[ws]/layout.tsx",
  "components/endpoint/EndpointProjectHome.tsx",
  "components/project/AgentProjectHome.tsx",
  "components/endpoint/shell/catalog-browser.tsx",
  "components/endpoint/shell/observed-commands-panel.tsx",
  "app/(dashboard)/workspaces/[ws]/projects/[p]/policies/builder/page.tsx",
]);
const EXCLUDE_PREFIXES = ["components/ui/", "components/charts/"];

function isExcluded(rel) {
  if (EXCLUDE.has(rel)) return true;
  if (EXCLUDE_PREFIXES.some((p) => rel.startsWith(p))) return true;
  if (rel.split("/").includes("__tests__")) return true;
  if (/\.(test|spec)\.tsx?$/.test(rel)) return true;
  return false;
}

function walk(dir) {
  const out = [];
  if (!existsSync(dir)) return out;
  for (const name of readdirSync(dir)) {
    if (name === "node_modules" || name === ".next") continue;
    const p = join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) out.push(...walk(p));
    else if (/\.tsx?$/.test(name) && !name.endsWith(".d.ts")) out.push(p);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Token helpers
// ---------------------------------------------------------------------------

const SECONDARY_MUTED = new Set([70, 75, 80, 85, 90]);
const TERTIARY_MUTED = new Set([30, 35, 40, 45, 50, 55, 60, 65]);
const SECONDARY_FG = new Set([80, 85, 90]);
const TERTIARY_FG = new Set([40, 45, 50, 55, 60, 65, 70, 75]);
const CARD_ALPHA = new Set([20, 30, 40, 50, 60]);
const BORDER_ALPHA = new Set([40, 50, 60]);

/** Map a single base token. Returns { base, rule } or null when untouched. */
function mapBase(base) {
  let m = /^text-muted-foreground\/(\d+)$/.exec(base);
  if (m) {
    const n = Number(m[1]);
    if (SECONDARY_MUTED.has(n)) return { base: "text-fg-secondary", rule: "alpha-text→fg-secondary" };
    if (TERTIARY_MUTED.has(n)) return { base: "text-fg-tertiary", rule: "alpha-text→fg-tertiary" };
    return null;
  }
  m = /^text-foreground\/(\d+)$/.exec(base);
  if (m) {
    const n = Number(m[1]);
    if (SECONDARY_FG.has(n)) return { base: "text-fg-secondary", rule: "alpha-text→fg-secondary" };
    if (TERTIARY_FG.has(n)) return { base: "text-fg-tertiary", rule: "alpha-text→fg-tertiary" };
    return null;
  }
  m = /^bg-card\/(\d+)$/.exec(base);
  if (m && CARD_ALPHA.has(Number(m[1]))) return { base: "bg-card", rule: "bg-card-alpha" };
  m = /^border-border\/(\d+)$/.exec(base);
  if (m && BORDER_ALPHA.has(Number(m[1]))) return { base: "border-border", rule: "border-alpha" };
  if (base === "text-[13px]") return { base: "text-body", rule: "raw-text-px→body" };
  if (base === "text-[12px]" || base === "text-[11px]" || base === "text-[10px]")
    return { base: "text-meta", rule: "raw-text-px→meta" };
  return null;
}

function isWideTracking(base) {
  if (["tracking-mono", "tracking-display-mono", "tracking-wider", "tracking-widest"].includes(base)) return true;
  const m = /^tracking-\[(\d*\.?\d+)em\]$/.exec(base);
  return Boolean(m && Number(m[1]) >= 0.06);
}

// ---------------------------------------------------------------------------
// Literal discovery
// ---------------------------------------------------------------------------

/**
 * Returns literal groups. Each group is a list of {start, end} source ranges
 * (the raw text between the delimiters). A template literal with
 * substitutions is ONE group made of its head/middle/tail parts, so the
 * co-occurrence rules see the whole literal.
 */
function collectLiteralGroups(sf) {
  const groups = [];
  const text = sf.text;
  function visit(node) {
    if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) return;
    if (ts.isLiteralTypeNode(node)) return;
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
      groups.push([{ start: node.getStart(sf) + 1, end: node.getEnd() - 1 }]);
      return;
    }
    if (ts.isTemplateExpression(node)) {
      const parts = [];
      const h = node.head;
      parts.push({ start: h.getStart(sf) + 1, end: h.getEnd() - 2 }); // `…${
      for (const span of node.templateSpans) {
        const lit = span.literal;
        const isTail = ts.isTemplateTail(lit);
        parts.push({ start: lit.getStart(sf) + 1, end: lit.getEnd() - (isTail ? 1 : 2) });
      }
      groups.push(parts);
      node.templateSpans.forEach((s) => visit(s.expression));
      return;
    }
    ts.forEachChild(node, visit);
  }
  visit(sf);
  // sanity: drop malformed ranges
  return groups.filter((g) => g.every((p) => p.start <= p.end && p.end <= text.length));
}

// ---------------------------------------------------------------------------
// Transform one literal group
// ---------------------------------------------------------------------------

function tokenize(s) {
  // keeps whitespace runs so the literal round-trips: even idx = token, odd = ws
  return s.split(/(\s+)/);
}

function transformGroup(src, parts, counts) {
  const partTokens = parts.map((p) => tokenize(src.slice(p.start, p.end)));
  // A token touching a `${…}` boundary (e.g. `text-${tone}`) is only a
  // fragment of a class name — never rewrite or count it.
  const isFragment = (p, i) => {
    const toks = partTokens[p];
    if (i === 0 && p > 0 && toks[0] !== "") return true;
    if (i === toks.length - 1 && p < partTokens.length - 1 && toks[i] !== "") return true;
    return false;
  };
  const eachToken = (fn) => {
    for (let p = 0; p < partTokens.length; p++)
      for (let i = 0; i < partTokens[p].length; i += 2)
        if (partTokens[p][i] && !isFragment(p, i)) fn(p, i, partTokens[p][i]);
  };
  const bump = (rule) => (counts[rule] = (counts[rule] ?? 0) + 1);

  // pass 1: per-token mapping
  const mappedAt = new Set(); // "p:i" of tokens this pass rewrote
  const dropNoop = new Set(); // "p:i" of dead hover variants (pass 1b)
  eachToken((p, i, tok) => {
    const { prefix, base } = splitToken(tok);
    const mapped = mapBase(base);
    if (mapped) {
      partTokens[p][i] = prefix + mapped.base;
      mappedAt.add(`${p}:${i}`);
      bump(mapped.rule);
    }
  });

  // pass 1b: keep interactive colour feedback moving UP in both themes. The
  // alpha buckets are coarse and the ladder order differs per theme, so a
  // base colour and its hover/focus variant can end up equal
  // (`text-muted-foreground/70 hover:text-foreground/85` → same token; or
  // `text-fg-tertiary hover:text-muted-foreground`, identical in dark) or
  // reversed (`text-muted-foreground hover:text-fg-secondary`, lighter in
  // light). Promote every such variant to the lowest ladder token above its
  // base in both themes; drop a variant that merely repeats a text-foreground
  // base (nothing above it — the class is dead).
  const coords = [];
  const flat = [];
  eachToken((p, i, tok) => {
    coords.push([p, i]);
    flat.push(tok);
  });
  for (const hit of hoverNoOps(THEMES, flat)) {
    const [p, i] = coords[hit.index];
    if (hit.target) {
      partTokens[p][i] = hit.prefix + hit.target;
      mappedAt.add(`${p}:${i}`);
      bump("hover-promote");
    } else if (hit.variant === hit.base) {
      dropNoop.add(`${p}:${i}`);
      bump("hover-drop-noop");
    } else {
      bump("hover-no-op-unfixed");
    }
  }

  // pass 2: co-occurrence rules on the whole literal
  const bases = new Set();
  eachToken((_p, _i, tok) => bases.add(splitToken(tok).base));
  const hasUpper = bases.has("uppercase");
  const hasMono = bases.has("font-mono");
  const hasEyebrow = bases.has("text-eyebrow");

  const drop = new Set(dropNoop); // "p:i"
  if (hasUpper && hasEyebrow) {
    if (hasMono) bump("eyebrow-literals");
    eachToken((p, i, tok) => {
      const { prefix, base } = splitToken(tok);
      if (base === "font-mono") {
        drop.add(`${p}:${i}`);
        bump("eyebrow-drop-mono");
      } else if (/^tracking-/.test(base) && base !== "tracking-[0.04em]") {
        partTokens[p][i] = `${prefix}tracking-[0.04em]`;
        bump("eyebrow-tracking");
      }
    });
  } else if (hasUpper && hasMono) {
    bump("mono-uppercase-literals");
    eachToken((p, i, tok) => {
      const { base } = splitToken(tok);
      if (base === "uppercase") {
        drop.add(`${p}:${i}`);
        bump("mono-drop-uppercase");
      } else if (isWideTracking(base)) {
        drop.add(`${p}:${i}`);
        bump("mono-drop-tracking");
      }
    });
  }

  // de-duplicate ONLY tokens a mapping produced that already exist in the
  // literal (`border-border/60 border-border` → `border-border`). Never touch
  // pre-existing repeats — the literal may not be a class list at all
  // (e.g. an SVG viewBox "0 0 48 48").
  const counted = new Map();
  eachToken((p, i, tok) => {
    if (!drop.has(`${p}:${i}`)) counted.set(tok, (counted.get(tok) ?? 0) + 1);
  });
  eachToken((p, i, tok) => {
    const key = `${p}:${i}`;
    if (!mappedAt.has(key) || drop.has(key)) return;
    const n = counted.get(tok) ?? 0;
    if (n > 1) {
      drop.add(key);
      counted.set(tok, n - 1);
      bump("dedupe");
    }
  });

  // pass 3: rebuild. A dropped token takes its following whitespace run with
  // it; when it is the last real token of the part, the preceding run instead.
  return partTokens.map((toks, p) => {
    const out = toks.slice();
    for (let i = 0; i < out.length; i += 2) {
      if (!drop.has(`${p}:${i}`)) continue;
      out[i] = "";
      const nextWs = i + 1 < out.length ? i + 1 : -1;
      const hasLaterToken = out.slice(i + 2).some((t, k) => k % 2 === 0 && t !== "");
      if (nextWs !== -1 && (hasLaterToken || i === 0)) out[nextWs] = "";
      else if (i - 1 >= 0) out[i - 1] = "";
    }
    return out.join("");
  });
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

const counts = {};
let filesChanged = 0;
const touched = [];
for (const dir of SCAN_DIRS) {
  for (const abs of walk(join(ROOT, dir))) {
    const rel = relative(ROOT, abs).split(sep).join("/");
    if (isExcluded(rel)) continue;
    if (DIRTY.has(rel)) {
      if (VERBOSE) console.log(`  skip (uncommitted changes): ${rel}`);
      continue;
    }
    const src = readFileSync(abs, "utf8");
    // cheap prefilter
    if (!/foreground\/|bg-card\/|border-border\/|text-\[1[0-3]px\]|uppercase|(?:hover|focus[a-z-]*):!?text-/.test(src)) continue;
    const sf = ts.createSourceFile(abs, src, ts.ScriptTarget.Latest, true, abs.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS);
    const edits = [];
    for (const parts of collectLiteralGroups(sf)) {
      const before = parts.map((p) => src.slice(p.start, p.end));
      const after = transformGroup(src, parts, counts);
      parts.forEach((p, i) => {
        if (after[i] !== before[i]) edits.push({ start: p.start, end: p.end, text: after[i] });
      });
    }
    if (!edits.length) continue;
    edits.sort((a, b) => b.start - a.start);
    let out = src;
    for (const e of edits) out = out.slice(0, e.start) + e.text + out.slice(e.end);
    filesChanged++;
    touched.push(rel);
    if (!DRY) writeFileSync(abs, out);
  }
}

console.log(`[codemod-design-tokens] ${DRY ? "DRY RUN — no files written" : "applied"}`);
for (const [rule, n] of Object.entries(counts).sort()) console.log(`  ${rule.padEnd(28)} ${String(n).padStart(5)}`);
console.log(`  ${"files".padEnd(28)} ${String(filesChanged).padStart(5)}`);
if (VERBOSE) for (const f of touched) console.log(`    ${f}`);

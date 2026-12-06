#!/usr/bin/env node
/**
 * Design-token drift guard — a per-rule RATCHET (DS-6, extended in UX
 * overhaul W1-T7).
 *
 * Every run counts each rule's violations and compares them with
 * `scripts/design-token-baseline.json`:
 *   - a count ABOVE baseline on a rule with `enforce: true` → exit 1 (blocks
 *     `npm run lint`);
 *   - a count above baseline on a non-enforced rule → WARN only (no rule is
 *     non-enforced today; a NEW rule may start as warn-only while its sites
 *     are being burned down, then flips to enforce);
 *   - a count below baseline → "▼ better"; re-snapshot with --write to lock
 *     the improvement in.
 *
 * Every rule is enforced (UX overhaul W6-T8 flipped hex-in-tsx,
 * off-palette-family, literal-rounded, raw-table and undefined-text-token
 * from warn to enforce): new code may not add a site to any rule. Existing
 * sites are grandfathered by the baseline and only ever go down.
 *
 * `--write` is ratchet-safe: it refuses to RAISE an enforced rule's baseline
 * (exit 1) unless `--allow-increase` is also passed — that flag is for a
 * reviewed rule change (a widened detector), never to wave new drift
 * through.
 *
 * `hover-no-op` (W1P-T1): a hover:/focus: text colour on the
 * foreground / muted-foreground / fg-secondary / fg-tertiary ladder must be
 * strictly MORE emphatic than the literal's base colour in BOTH themes
 * (contrast vs page, read from globals.css — see scripts/text-emphasis.mjs;
 * in dark, muted-foreground == fg-tertiary).
 *
 * `hover-surface-no-op` (W2-T9): a hover:/focus*: `bg-*` / `border-*` colour
 * equal to the literal's base colour (`bg-card hover:bg-card`) is a dead
 * class pair — interactive surfaces step to `hover:bg-surface-2` (or
 * `hover:bg-accent/40`) and borders to `hover:border-fg-tertiary/40`. Inside
 * a `cn()` the base may sit in an unconditional argument and the variant in
 * another argument or in a conditional branch (`cn("bg-card", clickable ?
 * "hover:bg-card" : "")`); both are checked against the call's base.
 *
 * `mono-uppercase`, `hover-no-op`, `hover-surface-no-op` and `undefined-text-token` look at string/template
 * literals that read as class lists (parsed with the TypeScript compiler), so
 * comments, copy and `.toUpperCase()` never count.
 *
 * Run: node scripts/check-design-tokens.mjs              (report + ratchet)
 *      node scripts/check-design-tokens.mjs --write      (re-snapshot baseline; never raises one)
 *      node scripts/check-design-tokens.mjs --write --allow-increase  (reviewed rule change only)
 *      node scripts/check-design-tokens.mjs --list <id>  (print every site)
 */
import { readdirSync, readFileSync, writeFileSync, existsSync, statSync } from "node:fs";
import { join, dirname, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { loadThemes, hoverNoOps } from "./text-emphasis.mjs";
import { surfaceNoOps as surfaceNoOpsIn, classCallSites, branchSurfaceNoOps } from "./hover-surface.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..");
const SCAN_DIRS = ["app", "components", "hooks", "lib"];
const BASELINE = join(HERE, "design-token-baseline.json");
const GLOBALS_CSS = join(ROOT, "app", "globals.css");

const argv = process.argv.slice(2);
const WRITE = argv.includes("--write");
const ALLOW_INCREASE = argv.includes("--allow-increase");
const LIST = argv.includes("--list") ? argv[argv.indexOf("--list") + 1] : null;

const toRel = (abs) => relative(ROOT, abs).split(sep).join("/");
const inUi = (rel) => rel.startsWith("components/ui/");

// ---------------------------------------------------------------------------
// Allowed text-* utilities (undefined-text-token)
// ---------------------------------------------------------------------------

const css = existsSync(GLOBALS_CSS) ? readFileSync(GLOBALS_CSS, "utf8") : "";
/** Text-ladder colours per theme (throws on an unreadable palette — never silently pass). */
const THEMES = loadThemes(css);
/** `--text-NAME:` (not the `--text-NAME--line-height` sub-keys). */
const THEME_TEXT_SIZES = new Set(
  [...css.matchAll(/--text-([a-z0-9-]+?)\s*:/g)].map((m) => m[1]).filter((n) => !n.includes("--")),
);
const THEME_COLORS = new Set([...css.matchAll(/--color-([a-z0-9-]+)\s*:/g)].map((m) => m[1]));
/** hover-surface-no-op (W2-T9), bound to this palette. */
const surfaceNoOps = (tokens) => surfaceNoOpsIn(THEME_COLORS, tokens);
const TW_SIZES = new Set(["xs", "sm", "base", "lg", "xl", "2xl", "3xl", "4xl", "5xl", "6xl", "7xl", "8xl", "9xl"]);
const TW_TEXT_MISC = new Set([
  "left", "center", "right", "justify", "start", "end",
  "wrap", "nowrap", "balance", "pretty", "ellipsis", "clip",
  "black", "white", "transparent", "current", "inherit",
]);
const TW_PALETTE =
  /^(?:slate|gray|zinc|neutral|stone|red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|fuchsia|pink|rose)-(?:50|[1-9]00|950)$/;

function isAllowedTextUtility(word) {
  return (
    THEME_TEXT_SIZES.has(word) ||
    THEME_COLORS.has(word) ||
    TW_SIZES.has(word) ||
    TW_TEXT_MISC.has(word) ||
    TW_PALETTE.test(word)
  );
}

// ---------------------------------------------------------------------------
// Class-literal extraction
// ---------------------------------------------------------------------------

/** Base of a class token: strip variants (`md:hover:`), `!`, and `/alpha`. */
function baseOf(tok) {
  let depth = 0;
  let cut = -1;
  for (let i = 0; i < tok.length; i++) {
    const c = tok[i];
    if (c === "[") depth++;
    else if (c === "]") depth--;
    else if (c === ":" && depth === 0) cut = i;
  }
  return tok.slice(cut + 1).replace(/^!/, "");
}

const CLASS_TOKEN = /^[-!a-z0-9:/._%#(),&>*=@+~]+$/;
function looksLikeClassList(tokens) {
  return tokens.length > 0 && tokens.every((t) => CLASS_TOKEN.test(t.replace(/\[[^\]]*\]/g, "")));
}

// JSX attributes whose string values are never class lists.
const NON_CLASS_ATTR = /^(?:data-|aria-)|^(?:id|href|src|alt|title|placeholder|name|type|role|value|key|htmlFor|target|rel|viewBox|d|fill|stroke|label|description)$/;

/**
 * Yields { tokens, line } for every string / template literal that reads as a
 * class list. A template literal with substitutions is one literal; tokens
 * that touch a `${…}` boundary are fragments and are dropped.
 */
function classLiterals(abs, src) {
  const sf = ts.createSourceFile(abs, src, ts.ScriptTarget.Latest, true, abs.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS);
  const out = [];
  const lineOf = (pos) => sf.getLineAndCharacterOfPosition(pos).line + 1;
  const push = (texts, pos) => {
    const tokens = [];
    texts.forEach((t, idx) => {
      const parts = t.split(/\s+/);
      parts.forEach((p, k) => {
        if (!p) return;
        if (k === 0 && idx > 0 && !/^\s/.test(t)) return; // after `}`
        if (k === parts.length - 1 && idx < texts.length - 1 && !/\s$/.test(t)) return; // before `${`
        tokens.push(p);
      });
    });
    if (looksLikeClassList(tokens)) out.push({ tokens, line: lineOf(pos) });
  };
  function visit(node) {
    if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node) || ts.isLiteralTypeNode(node)) return;
    if (ts.isJsxAttribute(node)) {
      const name = node.name.getText(sf);
      if (NON_CLASS_ATTR.test(name)) return;
    }
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
      push([node.text], node.getStart(sf));
      return;
    }
    if (ts.isTemplateExpression(node)) {
      push([node.head.text, ...node.templateSpans.map((s) => s.literal.text)], node.getStart(sf));
      node.templateSpans.forEach((s) => visit(s.expression));
      return;
    }
    ts.forEachChild(node, visit);
  }
  visit(sf);
  return out;
}

/**
 * `cn(…)` / `clsx(…)` / `cx(…)` calls whose class list is split over several
 * UNCONDITIONAL string arguments (`cn("text-fg-tertiary", "hover:…")`).
 * Yields { tokens, owner, line }: owner[k] is the argument index token k came
 * from, so a rule can tell a cross-argument pair from one inside a single
 * literal (already seen by classLiterals). Conditional arguments
 * (`active && "…"`, ternaries) are ignored — they may legitimately pin a
 * colour.
 */
function classCallGroups(abs, src) {
  const sf = ts.createSourceFile(abs, src, ts.ScriptTarget.Latest, true, abs.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS);
  const out = [];
  function visit(node) {
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && ["cn", "clsx", "cx"].includes(node.expression.text)) {
      const tokens = [];
      const owner = [];
      node.arguments.forEach((arg, k) => {
        if (!ts.isStringLiteral(arg) && !ts.isNoSubstitutionTemplateLiteral(arg)) return;
        for (const t of arg.text.split(/\s+/)) {
          if (!t) continue;
          tokens.push(t);
          owner.push(k);
        }
      });
      if (new Set(owner).size > 1 && looksLikeClassList(tokens))
        out.push({ tokens, owner, line: sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1 });
    }
    ts.forEachChild(node, visit);
  }
  visit(sf);
  return out;
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

/** Regex rule → [{line, match}] */
function regexSites(re) {
  return (src) => {
    const sites = [];
    for (const m of src.matchAll(re)) sites.push({ line: src.slice(0, m.index).split("\n").length, match: m[0] });
    return sites;
  };
}

const RULES = [
  {
    id: "raw-text-px",
    desc: "raw text-[Npx] literal instead of a --text-* token",
    files: /\.tsx?$/,
    sites: regexSites(/text-\[\d+(?:\.\d+)?px\]/g),
    enforce: true,
  },
  {
    id: "alpha-text",
    desc: "alpha on text (use text-foreground / text-fg-secondary / text-fg-tertiary)",
    files: /\.tsx?$/,
    sites: regexSites(/\btext-(?:muted-)?foreground\/\d+/g),
    enforce: true,
  },
  {
    id: "mono-uppercase",
    desc: "one class literal with both font-mono and uppercase (mono is for machine values)",
    files: /\.tsx?$/,
    prefilter: (src) => src.includes("font-mono") && src.includes("uppercase"),
    sites: (src, abs) =>
      classLiterals(abs, src)
        .filter(({ tokens }) => {
          const bases = new Set(tokens.map(baseOf));
          return bases.has("font-mono") && bases.has("uppercase");
        })
        .map(({ line, tokens }) => ({ line, match: tokens.join(" ") })),
    enforce: true,
  },
  {
    id: "hover-no-op",
    desc: "hover/focus text colour equal to or below its base in light or dark (step up: tertiary → secondary → foreground)",
    files: /\.tsx?$/,
    prefilter: (src) => /(?:hover|focus[a-z-]*):!?text-/.test(src),
    sites: (src, abs) => {
      const sites = [];
      const report = (line, tokens, hit) => {
        const why = hit.failures.map((f) => `${f.kind} in ${f.theme}`).join(", ");
        const fix = hit.target ? ` → use ${hit.prefix}${hit.target}` : " → drop the variant or use a non-ladder colour";
        sites.push({ line, match: `${hit.base} ${tokens[hit.index]} (${why})${fix}` });
      };
      for (const { line, tokens } of classLiterals(abs, src)) {
        for (const hit of hoverNoOps(THEMES, tokens)) report(line, tokens, hit);
      }
      // Pairs split across unconditional cn()/clsx() arguments — counted only
      // when the variant's own argument does not already fail on its own.
      for (const { line, tokens, owner } of classCallGroups(abs, src)) {
        for (const hit of hoverNoOps(THEMES, tokens)) {
          const own = tokens.filter((_t, k) => owner[k] === owner[hit.index]);
          const ownIdx = tokens.slice(0, hit.index).filter((_t, k) => owner[k] === owner[hit.index]).length;
          if (!hoverNoOps(THEMES, own).some((h) => h.index === ownIdx)) report(line, tokens, hit);
        }
      }
      return sites;
    },
    enforce: true,
  },
  {
    id: "hover-surface-no-op",
    desc: "hover/focus surface or border equal to its base (bg-card hover:bg-card) — give it a real hover surface (hover:bg-surface-2 / hover:border-fg-tertiary/40)",
    files: /\.tsx?$/,
    prefilter: (src) => /(?:hover|focus[a-z-]*):!?(?:bg|border)-/.test(src),
    sites: (src, abs) => {
      const sites = [];
      for (const { line, tokens } of classLiterals(abs, src)) {
        for (const hit of surfaceNoOps(tokens)) sites.push({ line, match: `${hit.base} ${hit.variant}` });
      }
      // Pairs split across unconditional cn()/clsx() arguments (the base in
      // one literal, the variant in another) — counted once, here.
      for (const { line, tokens, owner } of classCallGroups(abs, src)) {
        for (const hit of surfaceNoOps(tokens)) {
          if (owner[hit.baseIndex] !== owner[hit.index]) sites.push({ line, match: `${hit.base} ${hit.variant}` });
        }
      }
      // Pairs where the variant sits in a conditional branch of the call
      // (ternary arm, `&&`, nested cn()) and the base in its unconditional
      // arguments. A pair inside one branch literal is already counted above.
      for (const { line, base, branches } of classCallSites(ts, src, abs, looksLikeClassList)) {
        for (const hit of branchSurfaceNoOps(THEME_COLORS, base, branches)) {
          sites.push({ line, match: `${hit.base} ${hit.variant} (conditional branch)` });
        }
      }
      return sites;
    },
    enforce: true,
  },
  {
    id: "hex-in-tsx",
    desc: "hardcoded hex color in TSX (use var(--…) / outcomeToken())",
    files: /\.tsx$/,
    sites: regexSites(/#[0-9a-fA-F]{6}\b/g),
    enforce: true,
  },
  {
    id: "off-palette-family",
    desc: "off-palette Tailwind color family (route through semantic tokens)",
    files: /\.tsx$/,
    sites: regexSites(/\b(?:emerald|rose|teal|indigo|lime|fuchsia|cyan|green|red|amber)-\d{2,3}\b/g),
    enforce: true,
  },
  {
    id: "literal-rounded",
    desc: "literal rounded-* outside components/ui (honor --radius)",
    files: /\.tsx$/,
    skip: inUi,
    sites: regexSites(/\brounded-(?:sm|md|lg|xl|2xl|3xl|none)\b/g),
    enforce: true,
  },
  {
    id: "raw-table",
    desc: "raw <table> outside components/ui (use Table / DataTable)",
    files: /\.tsx$/,
    skip: inUi,
    sites: regexSites(/<table\b/g),
    enforce: true,
  },
  {
    id: "undefined-text-token",
    desc: "text-<name> that is neither an @theme --text-* size, a colour token nor a Tailwind utility",
    files: /\.tsx?$/,
    prefilter: (src) => src.includes("text-"),
    sites: (src, abs) => {
      const sites = [];
      for (const { line, tokens } of classLiterals(abs, src)) {
        for (const tok of tokens) {
          const m = /^text-([a-z][a-z0-9-]*)(?:\/[\w.[\]]+)?$/.exec(baseOf(tok));
          if (m && !isAllowedTextUtility(m[1])) sites.push({ line, match: tok });
        }
      }
      return sites;
    },
    enforce: true,
  },
];

// ---------------------------------------------------------------------------
// Scan
// ---------------------------------------------------------------------------

function walk(dir) {
  const out = [];
  if (!existsSync(dir)) return out;
  for (const name of readdirSync(dir)) {
    if (name === "node_modules" || name === ".next" || name === "__tests__") continue;
    const p = join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) out.push(...walk(p));
    else if (!/\.(test|spec)\.tsx?$/.test(name) && !name.endsWith(".d.ts")) out.push(p);
  }
  return out;
}

const files = SCAN_DIRS.flatMap((d) => walk(join(ROOT, d)));
const sources = new Map(files.map((f) => [f, readFileSync(f, "utf8")]));
const counts = {};
const allSites = {};
for (const rule of RULES) {
  let n = 0;
  const list = [];
  for (const f of files) {
    if (!rule.files.test(f)) continue;
    const rel = toRel(f);
    if (rule.skip && rule.skip(rel)) continue;
    const src = sources.get(f);
    if (rule.prefilter && !rule.prefilter(src)) continue;
    const sites = rule.sites(src, f);
    n += sites.length;
    if (LIST === rule.id) for (const s of sites) list.push(`${rel}:${s.line}  ${s.match}`);
  }
  counts[rule.id] = n;
  allSites[rule.id] = list;
}

if (LIST) {
  if (!RULES.some((r) => r.id === LIST)) {
    console.error(`[design-tokens] unknown rule "${LIST}". Rules: ${RULES.map((r) => r.id).join(", ")}`);
    process.exit(2);
  }
  for (const line of allSites[LIST]) console.log(line);
  console.log(`[design-tokens] ${LIST}: ${counts[LIST]} site(s)`);
  process.exit(0);
}

if (WRITE || !existsSync(BASELINE)) {
  if (existsSync(BASELINE) && !ALLOW_INCREASE) {
    const prev = JSON.parse(readFileSync(BASELINE, "utf8"));
    const raised = RULES.filter((r) => r.enforce && counts[r.id] > (prev[r.id] ?? 0));
    if (raised.length) {
      console.error(
        `[design-tokens] ERROR: --write would raise the baseline of enforced rule(s) ` +
          raised.map((r) => `${r.id} (${prev[r.id] ?? 0} → ${counts[r.id]})`).join(", ") +
          ". Fix the new sites (`--list <rule>`) instead; pass --allow-increase only for a reviewed rule change.",
      );
      process.exit(1);
    }
  }
  writeFileSync(BASELINE, JSON.stringify(counts, null, 2) + "\n");
  console.log(`[design-tokens] baseline snapshot written to ${BASELINE}:`);
  console.log(JSON.stringify(counts, null, 2));
  process.exit(0);
}

const baseline = JSON.parse(readFileSync(BASELINE, "utf8"));
const failing = [];
const warning = [];
let improvements = 0;
console.log("[design-tokens] drift ratchet (rules marked ENFORCE fail when above baseline):");
for (const rule of RULES) {
  const now = counts[rule.id];
  const base = baseline[rule.id] ?? 0;
  const arrow = now > base ? "▲ WORSE" : now < base ? "▼ better" : "= same";
  if (now > base) (rule.enforce ? failing : warning).push(rule.id);
  if (now < base) improvements++;
  console.log(
    `  ${rule.id.padEnd(22)} ${String(now).padStart(5)} / ${String(base).padStart(5)}  ${arrow.padEnd(8)} ${rule.enforce ? "ENFORCE" : "warn   "}  (${rule.desc})`,
  );
}
if (improvements) console.log(`[design-tokens] ${improvements} rule(s) improved — re-snapshot with --write to ratchet.`);
if (warning.length)
  console.warn(`[design-tokens] WARN: ${warning.join(", ")} above baseline (non-blocking). Prefer a design token.`);
if (failing.length) {
  console.error(
    `[design-tokens] ERROR: ${failing.join(", ")} went above baseline. ` +
      `Run \`node scripts/check-design-tokens.mjs --list <rule>\` to see the sites, and use a design token ` +
      `instead: text-meta/body/… sizes, text-fg-secondary/tertiary, a sans eyebrow, var(--…) / --status-* colours, ` +
      `rounded via components/ui, <Table>/<DataTable> (frontend/CLAUDE.md › Design system & navigation).`,
  );
  process.exit(1);
}
if (!warning.length) console.log("[design-tokens] no new drift. ✓");
process.exit(0);

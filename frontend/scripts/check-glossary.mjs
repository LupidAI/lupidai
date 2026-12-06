#!/usr/bin/env node
/**
 * UI glossary guard (UX overhaul W1-T7, plan §4 "Glossary (UI copy)") —
 * ENFORCED RATCHET (every term enforced since W6-T8).
 *
 * Scans user-facing copy for terms §4 bans from the UI (internal ticket
 * codes, spec IDs, raw service names, jargon abbreviations):
 *   - JSX text (and string/template literals rendered directly as children),
 *   - copy-bearing JSX attributes (label, title, aria-label, placeholder, …)
 *     and object properties (label:, title:, description:, …),
 *   - every other string literal in app/ and components/ for the terms that
 *     are never legitimate there (imports, class lists, comparisons, case
 *     labels and translation keys are skipped),
 *   - every string value in messages/*.json.
 *
 * Counts are compared with scripts/glossary-baseline.json. Existing hits are
 * grandfathered (reported, non-blocking); a term with `enforce: true` whose
 * count goes ABOVE its baseline exits 1 and blocks `npm run lint`, so new
 * copy can't (re)introduce a banned term. A term without its baseline entry
 * has a baseline of 0. Comments never count (the source is parsed with the
 * TypeScript compiler).
 *
 * `--write` is ratchet-safe: it refuses to RAISE an enforced term's baseline
 * (exit 1) unless `--allow-increase` is also passed (a reviewed widening of a
 * term's pattern only — never to let new copy through).
 *
 * Run: node scripts/check-glossary.mjs              (report + ratchet)
 *      node scripts/check-glossary.mjs --write      (re-snapshot baseline; never raises one)
 *      node scripts/check-glossary.mjs --write --allow-increase  (reviewed pattern change only)
 *      node scripts/check-glossary.mjs --list [id]  (print sites)
 */
import { readdirSync, readFileSync, writeFileSync, existsSync, statSync } from "node:fs";
import { join, dirname, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..");
const SCAN_DIRS = ["app", "components"];
const MESSAGES_DIR = join(ROOT, "messages");
const BASELINE = join(HERE, "glossary-baseline.json");

const argv = process.argv.slice(2);
const WRITE = argv.includes("--write");
const ALLOW_INCREASE = argv.includes("--allow-increase");
const LIST_AT = argv.indexOf("--list");
const LIST = LIST_AT === -1 ? null : (argv[LIST_AT + 1] && !argv[LIST_AT + 1].startsWith("--") ? argv[LIST_AT + 1] : "*");

/**
 * `enforce: true` — the term fails `npm run lint` when its count rises above
 * the baseline (all terms, since W6-T8). A new term may start `false`
 * (report-only) while its existing hits are cleaned up, then flips.
 *
 * Context ladder: "jsx" ⊂ "visible" ⊂ "copy".
 *   jsx     — JSX text / literals rendered as JSX children
 *   visible — jsx + copy attributes / copy properties + messages/*.json
 *   copy    — visible + any other non-structural string literal
 */
const TERMS = [
  { id: "HITL", use: "Approvals / Change reviews", re: /\bHITL\b/g, ctx: "visible", enforce: true },
  { id: "Integ.", use: "Add-ons", re: /\bInteg\./g, ctx: "copy", enforce: true },
  { id: "enrol", use: "Enroll", re: /\b[Ee]nrol\b/g, ctx: "copy", enforce: true },
  { id: "agentum-cli", use: "Lupid CLI (`lupid …`)", re: /\bagentum\s+[a-z][a-z-]*/g, ctx: "copy", enforce: true },
  { id: "Agentum SDK", use: "Lupid SDK", re: /\bAgentum SDK\b/g, ctx: "copy", enforce: true },
  { id: "Spec-N", use: "plain language", re: /\bSpec-\d+/g, ctx: "copy", enforce: true },
  { id: "WS-XX-N", use: "plain language", re: /\bWS-[A-Z]+-\d+/g, ctx: "copy", enforce: true },
  { id: "OPEN-N", use: "plain language", re: /\bOPEN-\d+/g, ctx: "copy", enforce: true },
  { id: "ticket-code", use: "plain language", re: /\bR\d{2}[A-Z]?\b/g, ctx: "visible", enforce: true },
  { id: "firings", use: "Alerts", re: /\b[Ff]irings?\b/g, ctx: "jsx", enforce: true },
  { id: "Revisions orchestrator", use: "Changes here are reviewed like policy changes", re: /\bRevisions orchestrator\b/gi, ctx: "copy", enforce: true },
  { id: "B2B2B", use: "plain language", re: /\bB2B2B\b/g, ctx: "copy", enforce: true },
  { id: "RECONN", use: "Reconnecting…", re: /\bRECONN\b/g, ctx: "copy", enforce: true },
  { id: "MTTR", use: "Median time to resolve", re: /\bMTTR\b/g, ctx: "copy", enforce: true },
];
const CTX_RANK = { jsx: 0, visible: 1, copy: 2 };

const COPY_ATTRS = new Set([
  "label", "title", "aria-label", "aria-description", "placeholder", "description", "alt",
  "tooltip", "heading", "subtitle", "caption", "eyebrow", "emptyText", "emptyMessage",
  "helperText", "hint", "confirmLabel", "consequence", "message", "summary", "text",
]);
const COPY_KEYS = new Set([
  "label", "title", "description", "message", "hint", "tooltip", "placeholder", "heading",
  "subtitle", "caption", "summary", "body", "detail", "details", "help", "helper", "helperText",
  "cta", "text", "consequence", "confirmLabel", "emptyMessage", "emptyText", "eyebrow", "blurb",
  "tagline", "short", "long", "reason",
]);
// JSX attributes / keys that are never copy.
const STRUCTURAL_ATTR = /^(?:data-|aria-(?:controls|labelledby|describedby|owns|hidden|current))|^(?:className|class|id|href|src|key|type|role|name|value|htmlFor|target|rel|testId|variant|size|tone|intent|kind|domain|viewBox|d|fill|stroke)$/;
const CLASS_TOKEN = /^[-!a-z0-9:/._%#(),&>*=@+~]+$/;

const toRel = (abs) => relative(ROOT, abs).split(sep).join("/");

function walk(dir) {
  const out = [];
  if (!existsSync(dir)) return out;
  for (const name of readdirSync(dir)) {
    if (name === "node_modules" || name === ".next" || name === "__tests__") continue;
    const p = join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) out.push(...walk(p));
    else if (/\.tsx?$/.test(name) && !/\.(test|spec)\.tsx?$/.test(name) && !name.endsWith(".d.ts")) out.push(p);
  }
  return out;
}

/** Climb through expression wrappers that don't change whether a string is rendered. */
function climb(node) {
  let n = node;
  for (;;) {
    const p = n.parent;
    if (!p) return { node: n, parent: undefined };
    if (
      ts.isParenthesizedExpression(p) ||
      (ts.isConditionalExpression(p) && p.condition !== n) ||
      (ts.isBinaryExpression(p) &&
        [ts.SyntaxKind.AmpersandAmpersandToken, ts.SyntaxKind.BarBarToken, ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.PlusToken].includes(
          p.operatorToken.kind,
        )) ||
      ts.isAsExpression(p) ||
      ts.isSatisfiesExpression?.(p) ||
      ts.isTemplateSpan(p) ||
      ts.isTemplateExpression(p)
    ) {
      n = p;
      continue;
    }
    return { node: n, parent: p };
  }
}

/** Classify a string-ish node → "jsx" | "visible" | "copy" | null (structural, skip). */
function classify(node, sf, text) {
  const { node: top, parent } = climb(node);
  if (!parent) return "copy";
  if (ts.isImportDeclaration(parent) || ts.isExportDeclaration(parent) || ts.isExternalModuleReference(parent)) return null;
  if (ts.isLiteralTypeNode(parent) || ts.isCaseClause(parent) || ts.isElementAccessExpression(parent)) return null;
  if (ts.isPropertyAssignment(parent) && parent.name === top) return null; // a key, not a value
  if (ts.isBinaryExpression(parent)) {
    const k = parent.operatorToken.kind;
    if ([ts.SyntaxKind.EqualsEqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsEqualsToken, ts.SyntaxKind.EqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsToken, ts.SyntaxKind.InKeyword].includes(k))
      return null;
  }
  if (ts.isCallExpression(parent)) {
    const callee = parent.expression.getText(sf);
    if (/^(?:require|t|useTranslations|getTranslations|cn|clsx|cva)$|\.t$|\.(?:get|has|startsWith|endsWith|includes|split|replace|test|match)$/.test(callee))
      return null;
  }
  if (ts.isJsxExpression(parent)) {
    const gp = parent.parent;
    if (gp && ts.isJsxAttribute(gp)) return attrCtx(gp, sf);
    return "jsx";
  }
  if (ts.isJsxAttribute(parent)) return attrCtx(parent, sf);
  if (ts.isPropertyAssignment(parent)) {
    const key = parent.name.getText(sf).replace(/^["']|["']$/g, "");
    if (COPY_KEYS.has(key)) return "visible";
    if (STRUCTURAL_ATTR.test(key)) return null;
  }
  // a class list is never copy
  const toks = text.trim().split(/\s+/);
  if (toks.length && toks.every((t) => CLASS_TOKEN.test(t.replace(/\[[^\]]*\]/g, "")))) return null;
  return "copy";
}

function attrCtx(attr, sf) {
  const name = attr.name.getText(sf);
  if (COPY_ATTRS.has(name)) return "visible";
  if (STRUCTURAL_ATTR.test(name)) return null;
  return "copy";
}

function stringsOf(abs, src) {
  const sf = ts.createSourceFile(abs, src, ts.ScriptTarget.Latest, true, abs.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS);
  const out = [];
  const lineOf = (pos) => sf.getLineAndCharacterOfPosition(pos).line + 1;
  function visit(node) {
    if (ts.isJsxText(node)) {
      if (node.text.trim()) out.push({ text: node.text, ctx: "jsx", line: lineOf(node.getStart(sf)) });
      return;
    }
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
      const ctx = classify(node, sf, node.text);
      if (ctx) out.push({ text: node.text, ctx, line: lineOf(node.getStart(sf)) });
      return;
    }
    if (ts.isTemplateExpression(node)) {
      const text = [node.head.text, ...node.templateSpans.map((s) => s.literal.text)].join(" ");
      const ctx = classify(node, sf, text);
      if (ctx) out.push({ text, ctx, line: lineOf(node.getStart(sf)) });
      node.templateSpans.forEach((s) => visit(s.expression));
      return;
    }
    ts.forEachChild(node, visit);
  }
  visit(sf);
  return out;
}

function jsonStrings(value, path, out) {
  if (typeof value === "string") out.push({ text: value, ctx: "visible", line: path });
  else if (Array.isArray(value)) value.forEach((v, i) => jsonStrings(v, `${path}[${i}]`, out));
  else if (value && typeof value === "object") for (const [k, v] of Object.entries(value)) jsonStrings(v, path ? `${path}.${k}` : k, out);
  return out;
}

// ---------------------------------------------------------------------------
// Scan
// ---------------------------------------------------------------------------

const units = []; // { rel, strings }
for (const dir of SCAN_DIRS) {
  for (const abs of walk(join(ROOT, dir))) {
    units.push({ rel: toRel(abs), strings: stringsOf(abs, readFileSync(abs, "utf8")) });
  }
}
if (existsSync(MESSAGES_DIR)) {
  for (const name of readdirSync(MESSAGES_DIR).filter((n) => n.endsWith(".json"))) {
    const abs = join(MESSAGES_DIR, name);
    try {
      units.push({ rel: toRel(abs), strings: jsonStrings(JSON.parse(readFileSync(abs, "utf8")), "", []) });
    } catch (err) {
      console.error(`[glossary] could not parse ${toRel(abs)}: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(2);
    }
  }
}

const counts = {};
const sites = {};
for (const term of TERMS) {
  counts[term.id] = 0;
  sites[term.id] = [];
}
for (const { rel, strings } of units) {
  for (const s of strings) {
    for (const term of TERMS) {
      if (CTX_RANK[s.ctx] > CTX_RANK[term.ctx]) continue;
      const hits = s.text.match(term.re);
      if (!hits) continue;
      counts[term.id] += hits.length;
      sites[term.id].push(`${rel}:${s.line}  ${JSON.stringify(s.text.trim().slice(0, 100))}`);
    }
  }
}

if (LIST) {
  for (const term of TERMS) {
    if (LIST !== "*" && LIST !== term.id) continue;
    if (!sites[term.id].length) continue;
    console.log(`── ${term.id} (${counts[term.id]}) → use: ${term.use}`);
    for (const line of sites[term.id]) console.log(`  ${line}`);
  }
  process.exit(0);
}

if (WRITE || !existsSync(BASELINE)) {
  if (existsSync(BASELINE) && !ALLOW_INCREASE) {
    const prev = JSON.parse(readFileSync(BASELINE, "utf8"));
    const raised = TERMS.filter((t) => t.enforce && counts[t.id] > (prev[t.id] ?? 0));
    if (raised.length) {
      console.error(
        `[glossary] ERROR: --write would raise the baseline of enforced term(s) ` +
          raised.map((t) => `${t.id} (${prev[t.id] ?? 0} → ${counts[t.id]})`).join(", ") +
          ". Use the §4 term instead (`--list <id>`); pass --allow-increase only for a reviewed pattern change.",
      );
      process.exit(1);
    }
  }
  writeFileSync(BASELINE, JSON.stringify(counts, null, 2) + "\n");
  console.log(`[glossary] baseline snapshot written to ${BASELINE}:`);
  console.log(JSON.stringify(counts, null, 2));
  process.exit(0);
}

const baseline = JSON.parse(readFileSync(BASELINE, "utf8"));
const worse = [];
const reportOnly = [];
let total = 0;
let improved = 0;
console.log("[glossary] banned UI terms (plan §4) — existing hits grandfathered, ENFORCE: FAIL above baseline:");
for (const term of TERMS) {
  const now = counts[term.id];
  const base = baseline[term.id] ?? 0;
  total += now;
  if (now > base) (term.enforce ? worse : reportOnly).push(term.id);
  if (now < base) improved++;
  if (now === 0 && base === 0) continue;
  const arrow = now > base ? "▲ WORSE" : now < base ? "▼ better" : "= same";
  console.log(
    `  ${term.id.padEnd(24)} ${String(now).padStart(4)} / ${String(base).padStart(4)}  ${arrow.padEnd(8)} ${term.enforce ? "ENFORCE" : "report "}  use: ${term.use}`,
  );
}
if (improved) console.log(`[glossary] ${improved} term(s) improved — re-snapshot with --write to ratchet.`);
if (reportOnly.length) console.warn(`[glossary] WARN: ${reportOnly.join(", ")} above baseline (report-only term).`);
if (worse.length) {
  console.error(
    `[glossary] ERROR: ${worse.join(", ")} went above baseline. ` +
      "Run `node scripts/check-glossary.mjs --list <id>` and use the §4 term instead.",
  );
  process.exit(1);
}
console.log(total ? `[glossary] ${total} grandfathered hit(s); no new ones. ✓` : "[glossary] clean. ✓");
process.exit(0);

/**
 * W2-T9 — same-value hover / focus SURFACE pairs, shared by
 * `check-design-tokens.mjs` (rule `hover-surface-no-op`).
 *
 * The W1-T7 codemod dropped alpha from surface tokens and left dead pairs
 * behind: `bg-card/60 … hover:bg-card` became `bg-card hover:bg-card`, and
 * `border-border/40 … hover:border-border` became
 * `border-border hover:border-border`. An interactive surface must step to
 * `hover:bg-surface-2` (or `hover:bg-accent/40`) and its border to
 * `hover:border-fg-tertiary/40`; a focus variant equal to its base is simply
 * dropped (the ring / primary border already carries focus).
 *
 * Only SEMANTIC colours count (a `--color-*` from globals.css, or
 * transparent / white / black): palette literals such as
 * `border-rose-500/60 focus:border-rose-500/60` pin an error state over a
 * shared input class and belong to `off-palette-family`, not here.
 * `disabled:hover:bg-x` deliberately pins a surface while disabled and is
 * skipped too.
 */

/** Variants under which a surface / border must differ from its base. */
export const STATE_VARIANTS = new Set(["hover", "group-hover", "focus", "focus-visible", "focus-within"]);

const TW_PALETTE =
  /^(?:slate|gray|zinc|neutral|stone|red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|fuchsia|pink|rose)-(?:50|[1-9]00|950)$/;
const KEYWORD_COLORS = new Set(["transparent", "white", "black", "current", "inherit"]);

/** Split a class token into its variant chain and its utility (alpha kept, `!` dropped). */
export function splitVariants(tok) {
  const variants = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < tok.length; i++) {
    const c = tok[i];
    if (c === "[") depth++;
    else if (c === "]") depth--;
    else if (c === ":" && depth === 0) {
      variants.push(tok.slice(start, i));
      start = i + 1;
    }
  }
  return { variants, utility: tok.slice(start).replace(/^!/, "") };
}

/**
 * `bg-card`, `border-border/40`, `bg-transparent` → the utility itself when
 * it is a themed surface / border colour; null for widths, sides, images,
 * palette literals and everything else.
 */
export function surfaceColorOf(themeColors, utility) {
  const m = /^(?:bg|border)-([a-z0-9-]+)(?:\/[\w.[\]]+)?$/.exec(utility);
  if (!m) return null;
  const name = m[1];
  if (TW_PALETTE.test(name)) return null;
  if (!themeColors.has(name) && !KEYWORD_COLORS.has(name)) return null;
  return utility;
}

/**
 * Same-value hover / focus surface pairs in one class list:
 * `bg-card hover:bg-card`, `border-border focus-visible:border-border`.
 * Yields { base, variant, baseIndex, index } per offending variant token.
 */
export function surfaceNoOps(themeColors, tokens) {
  const bases = new Map();
  tokens.forEach((tok, k) => {
    const { variants, utility } = splitVariants(tok);
    if (variants.length) return;
    const key = surfaceColorOf(themeColors, utility);
    if (key && !bases.has(key)) bases.set(key, k);
  });
  if (!bases.size) return [];
  const out = [];
  tokens.forEach((tok, k) => {
    const { variants, utility } = splitVariants(tok);
    if (!variants.some((v) => STATE_VARIANTS.has(v))) return;
    if (variants.some((v) => /^(?:disabled|aria-disabled|data-\[disabled)/.test(v))) return;
    const key = surfaceColorOf(themeColors, utility);
    if (key && bases.has(key)) out.push({ base: key, variant: tok, baseIndex: bases.get(key), index: k });
  });
  return out;
}

/**
 * `cn(…)` / `clsx(…)` / `cx(…)` calls, for pairs the per-literal check cannot
 * see. Yields { line, base, branches } per call: `base` is the tokens of the
 * UNCONDITIONAL string arguments (`cn("bg-card", …)`), `branches` one token
 * list per string literal found inside a conditional argument — a ternary
 * arm, an `&&` / `||` / `??` operand, a nested `cn(…)` argument, or any such
 * nesting (`clickable ? cn("hover:bg-card", ring) : "opacity-90"`).
 * `isClassList(tokens)` decides whether a literal reads as a class list.
 */
export function classCallSites(ts, src, filename, isClassList) {
  const sf = ts.createSourceFile(
    filename,
    src,
    ts.ScriptTarget.Latest,
    true,
    filename.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS,
  );
  const isCn = (node) =>
    ts.isCallExpression(node) && ts.isIdentifier(node.expression) && ["cn", "clsx", "cx"].includes(node.expression.text);
  const isLiteral = (node) => ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node);
  const tokensOf = (text) => text.split(/\s+/).filter(Boolean);
  const out = [];
  const collect = (node, into) => {
    if (isLiteral(node)) {
      const tokens = tokensOf(node.text);
      if (isClassList(tokens)) into.push(tokens);
      return;
    }
    ts.forEachChild(node, (child) => collect(child, into));
  };
  function visit(node) {
    if (isCn(node)) {
      const base = [];
      const branches = [];
      node.arguments.forEach((arg) => {
        if (isLiteral(arg)) {
          const tokens = tokensOf(arg.text);
          if (isClassList(tokens)) base.push(...tokens);
        } else {
          collect(arg, branches);
        }
      });
      out.push({ line: sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1, base, branches });
    }
    ts.forEachChild(node, visit);
  }
  visit(sf);
  return out;
}

/**
 * Same-value pairs where the base lives in a call's unconditional arguments
 * and the state variant in a conditional branch:
 * `cn("bg-card", clickable ? "hover:bg-card" : "")`. A pair that the branch
 * literal already carries on its own (`cn("p-4", x ? "bg-card hover:bg-card"
 * : "")`) is the per-literal rule's and is not repeated here.
 */
export function branchSurfaceNoOps(themeColors, base, branches) {
  const out = [];
  if (!base.length) return out;
  const propOf = (utility) => utility.split("-")[0];
  for (const branch of branches) {
    const own = new Set(surfaceNoOps(themeColors, branch).map((h) => h.index));
    // A branch that re-pins the property itself (`x ? "bg-surface-2
    // hover:bg-card" : ""`) overrides the unconditional base — not a pair.
    const pinned = new Set(
      branch
        .map((tok) => splitVariants(tok))
        .filter(({ variants }) => !variants.length)
        .map(({ utility }) => surfaceColorOf(themeColors, utility))
        .filter(Boolean)
        .map(propOf),
    );
    for (const hit of surfaceNoOps(themeColors, [...base, ...branch])) {
      const k = hit.index - base.length;
      if (k < 0 || own.has(k) || pinned.has(propOf(hit.base))) continue;
      out.push({ base: hit.base, variant: hit.variant });
    }
  }
  return out;
}

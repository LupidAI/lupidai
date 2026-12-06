/**
 * W1P-T1 — text-emphasis ladder shared by `check-design-tokens.mjs` (rule
 * `hover-no-op`) and `codemod-design-tokens.mjs` (pass 1b, hover-promote).
 *
 * Rule: a hover / focus colour must move UP in emphasis
 * (tertiary → secondary → foreground) in BOTH themes. The ladder is not the
 * same in both themes, so names alone cannot decide it:
 *
 *   light  foreground #141516 > muted-foreground #4A4C4E > fg-secondary #55575A > fg-tertiary #6B6D70
 *   dark   foreground #E0E0DC > fg-secondary #A3A39A > muted-foreground #8A8A80 == fg-tertiary #8A8A80
 *
 * so `text-fg-tertiary hover:text-muted-foreground` is a no-op in dark and
 * `text-muted-foreground hover:text-fg-secondary` runs backwards in light.
 * Emphasis is measured as the WCAG contrast ratio of the token's colour (alpha
 * blended over the page background) against the page background, read from
 * the `:root` and `.dark` blocks of app/globals.css — so the check follows
 * the palette if it changes.
 */

/** Ladder colour names (`text-<name>`), lowest emphasis first in the light theme. */
export const LADDER = ["fg-tertiary", "fg-secondary", "muted-foreground", "foreground"];
const LADDER_VARS = [...LADDER, "background"];

/** Body of the first top-level rule whose selector is exactly `selector` and that defines `--fg-tertiary`. */
function ruleBody(css, selector) {
  const re = new RegExp(`(^|\\n)\\s*${selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*\\{`, "g");
  for (const m of css.matchAll(re)) {
    let depth = 1;
    let i = m.index + m[0].length;
    const start = i;
    for (; i < css.length && depth > 0; i++) {
      if (css[i] === "{") depth++;
      else if (css[i] === "}") depth--;
    }
    const body = css.slice(start, i - 1);
    if (/--fg-tertiary\s*:/.test(body)) return body;
  }
  return null;
}

function varsOf(body) {
  const out = {};
  for (const m of body.matchAll(/--([a-z0-9-]+)\s*:\s*([^;]+);/g)) out[m[1]] = m[2].trim();
  return out;
}

function parseHex(v) {
  const m = /^#([0-9a-f]{3}|[0-9a-f]{6})$/i.exec(v ?? "");
  if (!m) return null;
  let h = m[1];
  if (h.length === 3) h = [...h].map((c) => c + c).join("");
  return [0, 2, 4].map((k) => parseInt(h.slice(k, k + 2), 16));
}

/**
 * `{ light: { foreground: [r,g,b], … , background }, dark: { … } }` from
 * globals.css. Throws when a ladder colour cannot be resolved to a hex value
 * (the check must not silently pass on an unreadable palette).
 */
export function loadThemes(css) {
  const lightBody = ruleBody(css, ":root");
  const darkBody = ruleBody(css, ".dark");
  if (!lightBody || !darkBody) throw new Error("text-emphasis: could not find the :root / .dark text ladder in globals.css");
  const light = varsOf(lightBody);
  const dark = { ...light, ...varsOf(darkBody) };
  const resolve = (vars, name, seen = new Set()) => {
    const raw = vars[name];
    const ref = /^var\(--([a-z0-9-]+)\)$/.exec(raw ?? "");
    if (ref && !seen.has(ref[1])) return resolve(vars, ref[1], new Set([...seen, name]));
    return parseHex(raw);
  };
  /** @type {Record<"light" | "dark", Record<string, number[]>>} */
  const themes = { light: {}, dark: {} };
  for (const [theme, vars] of /** @type {const} */ ([["light", light], ["dark", dark]])) {
    for (const name of LADDER_VARS) {
      const rgb = resolve(vars, name);
      if (!rgb) throw new Error(`text-emphasis: --${name} in the ${theme} theme is not a hex colour (${vars[name]})`);
      themes[theme][name] = rgb;
    }
  }
  return themes;
}

function luminance([r, g, b]) {
  const ch = (c) => {
    const s = c / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * ch(r) + 0.7152 * ch(g) + 0.0722 * ch(b);
}

function contrast(a, b) {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

/** `text-fg-secondary` / `text-foreground/80` → { name, alpha } or null when not a ladder colour. */
export function parseLadderToken(base) {
  const m = /^text-(fg-tertiary|fg-secondary|muted-foreground|foreground)(?:\/(\d+))?$/.exec(base);
  if (!m) return null;
  return { name: m[1], alpha: m[2] === undefined ? 1 : Number(m[2]) / 100 };
}

/** Contrast of a ladder token against the page background in `theme`. */
export function emphasis(themes, theme, base) {
  const t = parseLadderToken(base);
  if (!t) return null;
  const pal = themes[theme];
  const bg = pal.background;
  const fg = pal[t.name].map((c, k) => Math.round(c * t.alpha + bg[k] * (1 - t.alpha)));
  return contrast(fg, bg);
}

const EPS = 0.01;

/** Themes in which `variant` is NOT strictly above `base` (equal → "same", below → "lower"). */
export function emphasisFailures(themes, base, variant, onlyThemes = ["light", "dark"]) {
  const out = [];
  for (const theme of onlyThemes) {
    const b = emphasis(themes, theme, base);
    const v = emphasis(themes, theme, variant);
    if (b === null || v === null) continue;
    if (v < b - EPS) out.push({ theme, kind: "lower" });
    else if (v <= b + EPS) out.push({ theme, kind: "same" });
  }
  return out;
}

/** Lowest-emphasis solid ladder token strictly above `base` in every theme; null at the top. */
export function promoteTarget(themes, base, onlyThemes = ["light", "dark"]) {
  const order = ["fg-tertiary", "fg-secondary", "muted-foreground", "foreground"];
  for (const name of order) {
    const cand = `text-${name}`;
    if (cand === base) continue;
    if (emphasisFailures(themes, base, cand, onlyThemes).length === 0) return cand;
  }
  return null;
}

/** Split `md:hover:!text-foreground/80` → { prefix: "md:hover:!", base: "text-foreground/80" }. */
export function splitToken(tok) {
  let depth = 0;
  let cut = -1;
  for (let i = 0; i < tok.length; i++) {
    const c = tok[i];
    if (c === "[") depth++;
    else if (c === "]") depth--;
    else if (c === ":" && depth === 0) cut = i;
  }
  let prefix = tok.slice(0, cut + 1);
  let base = tok.slice(cut + 1);
  if (base.startsWith("!")) {
    prefix += "!";
    base = base.slice(1);
  }
  return { prefix, base };
}

function variants(prefix) {
  return prefix.replace(/!$/, "").split(":").filter(Boolean);
}

/** hover / focus / focus-visible / focus-within, plain or via group-/peer- (named groups too). */
const INTERACTIVE = /^(?:group-|peer-)?(?:hover|focus|focus-visible|focus-within)(?:\/[\w-]+)?$/;
export function isInteractiveVariant(prefix) {
  return variants(prefix).some((v) => INTERACTIVE.test(v));
}

/** Themes a variant chain applies to (`dark:` → dark only). */
export function themesOf(prefix) {
  return variants(prefix).includes("dark") ? ["dark"] : ["light", "dark"];
}

/**
 * Every interactive ladder variant in one class list that does not move up in
 * emphasis from the list's unprefixed ladder colour.
 * `tokens` are whole class tokens; returns [{ index, base, variant, failures, target }].
 */
export function hoverNoOps(themes, tokens) {
  const bases = [];
  tokens.forEach((tok) => {
    const { prefix, base } = splitToken(tok);
    if ((prefix === "" || prefix === "!") && parseLadderToken(base)) bases.push(base);
  });
  if (!bases.length) return [];
  const out = [];
  tokens.forEach((tok, index) => {
    const { prefix, base: variant } = splitToken(tok);
    if (!prefix || !isInteractiveVariant(prefix) || !parseLadderToken(variant)) return;
    const onlyThemes = themesOf(prefix);
    for (const base of bases) {
      const failures = emphasisFailures(themes, base, variant, onlyThemes);
      if (failures.length) {
        out.push({ index, base, variant, prefix, failures, target: promoteTarget(themes, base, onlyThemes) });
        break;
      }
    }
  });
  return out;
}

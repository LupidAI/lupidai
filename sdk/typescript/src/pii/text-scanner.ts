/**
 * Y04 — Stage C (text-scanner / Layer 2) + Stage D (self-check) of the
 * PII pipeline.
 *
 * Layer 2 sweeps free-text values for the 14 canonical patterns embedded
 * at build time from `pii-patterns/default.yaml` (Y01 / generator script
 * at `sdk/typescript/scripts/generate-pii-patterns.mjs`). Operators opt
 * out per-agent via `pii.text_scanners: [{ enabled: false }]` in the
 * manifest, restrict to a subset via `patterns: ["email", "ssn_us"]`,
 * or extend with custom regexes via `custom: [{ id, pattern, severity }]`.
 *
 * Stage D re-scans the masked output once. If any pattern still matches
 * the scanner throws `PiiSelfCheckFailedError`. The caller (Y05) chooses
 * the failure semantic — the spec is fail-CLOSED at the pipeline level
 * (`.claude/rules/pii.md` invariant #11: "drop the event entirely … not
 * ship unmasked-with-warning").
 *
 * Edge safety: pure regex / string code; no `node:*` imports anywhere in
 * the module. Reachable from `index.ts` only via the `pii/*` subpath
 * export, which `tests/edge-entry.test.ts` audits post-build.
 *
 * Composition with Y03: this module is sync. Y03's `applyTrie` is async
 * because the `hash` / `tokenize` modes dynamically import `node:crypto`.
 * Regex replacement has no async dep, so `scanAndMask` stays sync — Y05
 * composes them with an `await applyTrie(...)` followed by a sync
 * `scanAndMask(...)`.
 */

import type { PiiTextScannerConfig } from "../types.js";
import { DEFAULT_PATTERNS, type EmbeddedPattern } from "./pii-patterns-embedded.js";

/**
 * One compiled pattern. The `regex` is constructed once at
 * `compileScanner` time and reused on every `scanAndMask` call — its
 * `lastIndex` is reset before each use so the global flag does not
 * leak state across invocations.
 */
export interface CompiledPattern {
  readonly id: string;
  readonly regex: RegExp;
  readonly severity: "low" | "medium" | "high" | "critical";
  /**
   * Optional code-side validator: a regex match only counts when this
   * returns true. Mirrors the Rust classifiers that pair a regex shape with
   * a validator (`generic_high_entropy` → {@link looksLikeRandomSecret}).
   */
  readonly accept?: (match: string, prefix: string) => boolean;
}

/**
 * True when a `generic_high_entropy` regex match actually looks like a
 * random token rather than a git SHA / digest, a CamelCase identifier or a
 * path. Kept byte-for-byte equivalent to
 * `crates/agentum-dlp/src/detector.rs::looks_like_random_secret` (the
 * cross-language parity fixtures exercise both).
 */
export function looksLikeRandomSecret(match: string): boolean {
  const s = match.replace(/=+$/, "");
  if (s.length < 40) return false;
  if (/^[0-9a-fA-F]+$/.test(s)) return false;
  let upper = 0;
  let lower = 0;
  let digit = 0;
  const counts = new Map<string, number>();
  for (const c of s) {
    if (c >= "A" && c <= "Z") upper += 1;
    else if (c >= "a" && c <= "z") lower += 1;
    else if (c >= "0" && c <= "9") digit += 1;
    counts.set(c, (counts.get(c) ?? 0) + 1);
  }
  if (upper === 0 || lower === 0 || digit === 0) return false;
  let entropy = 0;
  for (const k of counts.values()) {
    const p = k / s.length;
    entropy -= p * Math.log2(p);
  }
  if (entropy < 4.0) return false;
  const cls = (c: string): number =>
    c >= "A" && c <= "Z" ? 0 : c >= "a" && c <= "z" ? 1 : c >= "0" && c <= "9" ? 2 : 3;
  let switches = 0;
  for (let i = 1; i < s.length; i += 1) {
    if (cls(s[i - 1] as string) !== cls(s[i] as string)) switches += 1;
  }
  return switches * 5 >= s.length * 2;
}

const SECRET_KEYWORDS = [
  "key", "secret", "token", "passw", "pwd", "credential", "auth", "bearer", "private",
  "signature",
] as const;

/**
 * True when the 32 chars before a match (same line) contain a credential
 * keyword (`SECRET_HEX=`, `api_key: "`). Mirrors
 * `detector.rs::secret_keyword_before`.
 */
export function secretKeywordBefore(prefix: string): boolean {
  const line = prefix.slice(prefix.lastIndexOf("\n") + 1);
  const window = line.slice(Math.max(0, line.length - 32)).toLowerCase();
  return SECRET_KEYWORDS.some((k) => window.includes(k));
}

const VALIDATORS: Readonly<Record<string, (match: string, prefix: string) => boolean>> = {
  generic_high_entropy: (match, prefix) =>
    secretKeywordBefore(prefix) || looksLikeRandomSecret(match),
};

/**
 * A compiled scanner. Public shape is intentionally narrow — callers
 * receive a `Scanner` from `compileScanner` and pass it back to
 * `scanAndMask` / `selfCheck`. Y05's orchestrator is the only intended
 * consumer outside this module.
 */
export interface Scanner {
  readonly patterns: readonly CompiledPattern[];
}

/**
 * Thrown by {@link selfCheck} when the masked output still contains a
 * matchable PII span. The pipeline must fail-CLOSED on this — surface
 * the error to the orchestrator so the audit event is dropped (per
 * `.claude/rules/pii.md` invariant #11). `unmaskedPatternId` names the
 * offending pattern; `sample` is a short prefix of the residual match
 * for debugging (NEVER log this at info-level — it is by construction
 * still raw PII).
 */
export class PiiSelfCheckFailedError extends Error {
  constructor(
    public readonly unmaskedPatternId: string,
    public readonly sample: string,
  ) {
    super(
      `agentum.pii: self-check failed — pattern '${unmaskedPatternId}' ` +
        `still matches after masking`,
    );
    this.name = "PiiSelfCheckFailedError";
  }
}

/**
 * Build a scanner from the optional manifest config.
 *
 * Semantics:
 *   - `undefined` → enabled with all 14 default patterns.
 *   - `{ enabled: false }` → no patterns; `scanAndMask` is a no-op and
 *     `selfCheck` always succeeds.
 *   - `{ enabled: true }` → enabled with all 14 default patterns.
 *   - `{ enabled: true, patterns: [...] }` → enabled with only the
 *     default patterns whose `id` appears in the list. Unknown ids are
 *     dropped silently (Y09's parity gate is the right place to catch
 *     typos; failing-CLOSED on a single typo would surprise operators).
 *   - `{ enabled: true, custom: [...] }` → enabled with all 14 defaults
 *     plus the custom patterns (subset filter applies to defaults only).
 *
 * Pure: deterministic for a given input, no I/O, no `node:*` imports.
 * Throws on a `custom` entry whose `pattern` is not a valid JS regex —
 * the manifest validator in `manifest-block.ts` checks shape, but only
 * the engine knows whether the regex itself compiles.
 */
export function compileScanner(cfg?: PiiTextScannerConfig): Scanner {
  if (cfg?.enabled === false) {
    return { patterns: [] };
  }
  const defaults: readonly EmbeddedPattern[] = cfg?.patterns
    ? DEFAULT_PATTERNS.filter((p) => cfg.patterns!.includes(p.id))
    : DEFAULT_PATTERNS;

  const compiled: CompiledPattern[] = defaults.map((p) => {
    const accept = VALIDATORS[p.id];
    return {
      id: p.id,
      regex: new RegExp(p.regexSource, p.regexFlags),
      severity: p.severity,
      ...(accept ? { accept } : {}),
    };
  });

  if (cfg?.custom) {
    for (const c of cfg.custom) {
      compiled.push({
        id: c.id,
        // Always include `g` so iterative `replace` walks the whole string.
        regex: new RegExp(c.pattern, "g"),
        severity: c.severity ?? "medium",
      });
    }
  }
  return { patterns: compiled };
}

/**
 * Replace every PII match in `text` with the operator-visible marker
 * `***<pattern_id>***`. The marker is intentionally a fixed shape so
 * downstream tooling (the server-side sampler, the audit UI) can
 * recognise SDK-side masks and avoid double-scanning.
 *
 * Multiple-pass loop: some masks may expose new matches once neighbouring
 * runs collapse (rare, but cheap to handle). Bounded by `MAX_ITERATIONS`
 * so a degenerate pattern that matches its own output never spins
 * forever. The bound is paranoia — well-formed patterns reach a fixed
 * point on the first pass.
 *
 * The regex `lastIndex` is reset before each use (the patterns carry the
 * `g` flag so `replace` walks the whole string regardless, but resetting
 * defends against a `.exec(...)` callsite leaving state behind in
 * `selfCheck`).
 */
export function scanAndMask(text: string, scanner: Scanner): string {
  if (scanner.patterns.length === 0 || text.length === 0) return text;
  const MAX_ITERATIONS = 4;
  let out = text;
  for (let iter = 0; iter < MAX_ITERATIONS; iter += 1) {
    const before = out;
    for (const p of scanner.patterns) {
      p.regex.lastIndex = 0;
      const accept = p.accept;
      out = accept
        ? out.replace(p.regex, (m: string, ...rest: unknown[]) => {
            // replace() passes (match, ...groups, offset, input).
            const offset = rest[rest.length - 2] as number;
            const input = rest[rest.length - 1] as string;
            return accept(m, input.slice(0, offset)) ? `***${p.id}***` : m;
          })
        : out.replace(p.regex, `***${p.id}***`);
    }
    if (out === before) return out;
  }
  return out;
}

/**
 * Stage D — re-scan the masked output. Throws on the first pattern that
 * still matches; otherwise returns silently.
 *
 * `selfCheck` is intentionally a verification gate, not a masker. The
 * caller decides what to do on failure: Y05 drops the event entirely
 * with a `PiiPipelineError` audit (sans content) per the rules-file
 * invariant. Re-running `scanAndMask` from inside `selfCheck` would
 * smear the responsibility and make the failure path indistinguishable
 * from a clean run.
 */
export function selfCheck(masked: string, scanner: Scanner): void {
  if (scanner.patterns.length === 0) return;
  for (const p of scanner.patterns) {
    p.regex.lastIndex = 0;
    let m: RegExpExecArray | null = null;
    for (const candidate of masked.matchAll(p.regex)) {
      if (
        candidate[0] &&
        (!p.accept || p.accept(candidate[0], masked.slice(0, candidate.index ?? 0)))
      ) {
        m = candidate as RegExpExecArray;
        break;
      }
    }
    if (m && m[0]) {
      // Truncate to 30 chars so the error doesn't carry an arbitrarily
      // long PII payload through the throw site.
      const sample = m[0].length > 30 ? `${m[0].slice(0, 30)}…` : m[0];
      throw new PiiSelfCheckFailedError(p.id, sample);
    }
  }
}

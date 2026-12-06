/**
 * Single source of truth for classifying an audit event's `outcome` field
 * into a governance decision group.
 *
 * The vocabulary spans BOTH enforcement planes AND the F-14 canonical set.
 * As of F-14 the backend canonicalizes `outcome` to a 7-value set
 * (`allowed | blocked | filtered | observed | hold | error | alert`) and
 * preserves the original emitted string in a sibling `outcome_raw` column.
 * This classifier is **dual-accept**: it maps BOTH the old emitter
 * vocabulary AND the canonical set so it stays correct during and after the
 * rolling deploy (an un-restarted gateway/shield replica may still emit old
 * strings for a window).
 *
 *   - Cedar / SDK plane → `event_type` ∈ {`policy_allow`, `policy_deny`}
 *     with `outcome` ∈ {`allow`/`allowed`, `deny`/`denied`}.
 *   - Zero-code R22 reverse-proxy plane → `event_type=llm_call` with
 *     `outcome` ∈ {`ok` (allowed), `would_block` (observe-mode counterfactual),
 *     `blocked`/`block`/`deny`/`denied` (enforce-mode deny)}.
 *
 * F-14 KEY SEMANTIC SHIFT: `would_block` / `allow_would_block` are
 * observe-mode **counterfactuals**, NOT enforced denies. Post-canon they
 * map to `observed`, so they live in the OBSERVE group here — never DENY.
 * Folding them into DENY would inflate the enforced-deny rate with shadow
 * signals (the single easiest mis-mapping in the whole vocabulary).
 *
 * Every outcome-aggregating consumer (charts, stats, filters, colors) MUST
 * classify through this helper so the planes can never drift apart again
 * (the original bug: the chart and stats hook only knew the Cedar
 * vocabulary, so R22-onboarded agents showed 0 governance).
 */

export type OutcomeClass =
  | "allow"
  | "deny"
  | "observe"
  | "filtered"
  | "hold"
  | "error"
  | "alert"
  | "other"

// ALLOW group: canonical `allowed` + the union of old governance-allow,
// operational-ok, CRUD-success, Cedar `permit`, R22 `passthrough`, and the
// allowed-but-drift signal.
const ALLOW_OUTCOMES = new Set([
  "allowed",
  "allow",
  "ok",
  "permit",
  "success",
  "passthrough",
  "allow_observed_drift",
])

// DENY group: canonical `blocked` + the old enforced-deny vocabulary.
// NOTE: `would_block` is deliberately NOT here — it is an observe-mode
// counterfactual and belongs to the OBSERVE group post-canon.
const DENY_OUTCOMES = new Set([
  "blocked",
  "deny",
  "denied",
  "block",
  "throttled",
  "blocked_unconfirmed",
])

// OBSERVE group: canonical `observed` + the observe-mode counterfactuals.
const OBSERVE_OUTCOMES = new Set([
  "observed",
  "would_block",
  "allow_would_block",
  "shadow_recorded",
  "observe",
])

// FILTERED group: enforcement acted (DLP/PII mask or tool strip) but the
// call proceeded.
const FILTERED_OUTCOMES = new Set([
  "filtered",
  "redacted",
  "transform",
])

// HOLD group: live HITL pending — awaiting a human decision.
const HOLD_OUTCOMES = new Set(["hold", "pending"])

// ERROR group: operation/engine failure — NOT a governance decision.
const ERROR_OUTCOMES = new Set(["error", "failure"])

// ALERT group: severity / notification fired — orthogonal to the decision axis.
const ALERT_OUTCOMES = new Set(["alert", "warn", "warning", "flagged"])

/**
 * Map a raw `outcome` string (case-insensitive, possibly `undefined`) to a
 * governance decision class. Unknown / empty outcomes (and the operational
 * leaves like `reloaded` / `usage` / lifecycle strings) return `"other"` so
 * they are never counted as an allow or a deny.
 */
export function classifyOutcome(outcome: string | null | undefined): OutcomeClass {
  const lower = outcome?.toLowerCase().trim() ?? ""
  if (ALLOW_OUTCOMES.has(lower)) return "allow"
  if (DENY_OUTCOMES.has(lower)) return "deny"
  if (OBSERVE_OUTCOMES.has(lower)) return "observe"
  if (FILTERED_OUTCOMES.has(lower)) return "filtered"
  if (HOLD_OUTCOMES.has(lower)) return "hold"
  if (ERROR_OUTCOMES.has(lower)) return "error"
  if (ALERT_OUTCOMES.has(lower)) return "alert"
  return "other"
}

/** Convenience predicate: did this outcome represent an allow decision? */
export function isAllowOutcome(outcome: string | null | undefined): boolean {
  return classifyOutcome(outcome) === "allow"
}

/** Convenience predicate: did this outcome represent an enforced deny? */
export function isDenyOutcome(outcome: string | null | undefined): boolean {
  return classifyOutcome(outcome) === "deny"
}

/** Convenience predicate: was this an observe-mode (advisory) record? */
export function isObserveOutcome(outcome: string | null | undefined): boolean {
  return classifyOutcome(outcome) === "observe"
}

/** Convenience predicate: did enforcement act (mask/strip) but proceed? */
export function isFilteredOutcome(outcome: string | null | undefined): boolean {
  return classifyOutcome(outcome) === "filtered"
}

/**
 * The canonical F-14 outcome vocabulary, in display order. Use for
 * autocomplete suggestions and filter-key normalization. Excludes the
 * operational/lifecycle leaves (`reloaded`, `usage`, …) which are never
 * decision-bucketed.
 */
export const CANONICAL_OUTCOMES = [
  "allowed",
  "blocked",
  "filtered",
  "observed",
  "hold",
  "error",
  "alert",
] as const

export type CanonicalOutcome = (typeof CANONICAL_OUTCOMES)[number]

/**
 * Map an {@link OutcomeClass} to the canonical filter/group KEY used by the
 * facet rail and the `?outcome=` URL wire format. Allows the facet rail to
 * collapse every old + canonical synonym onto a single chip.
 */
const CLASS_TO_GROUP_KEY: Record<OutcomeClass, string> = {
  allow: "allowed",
  deny: "blocked",
  observe: "observed",
  filtered: "filtered",
  hold: "hold",
  error: "error",
  alert: "alert",
  other: "other",
}

/**
 * Normalize a raw outcome string to its canonical group key (e.g.
 * `ok`/`allow`/`allowed` → `allowed`, `would_block` → `observed`). Unknown
 * outcomes fall through to themselves (lower-cased) so operational leaves
 * still get their own chip rather than collapsing to `other`.
 */
export function outcomeGroupKey(outcome: string | null | undefined): string {
  const cls = classifyOutcome(outcome)
  if (cls === "other") return outcome?.toLowerCase().trim() ?? ""
  return CLASS_TO_GROUP_KEY[cls]
}

/**
 * Map a raw outcome string to its `--audit-outcome-*` CSS design token.
 * Returns `null` for classes that have no dedicated token (caller falls back
 * to a neutral/muted color). Keeps allow/deny/flag tokens consistent across
 * every facet/detail/row consumer.
 */
export function outcomeToken(outcome: string | null | undefined): string | null {
  switch (classifyOutcome(outcome)) {
    case "allow":
      return "var(--audit-outcome-allow)"
    case "deny":
    case "error":
      return "var(--audit-outcome-deny)"
    case "observe":
    case "alert":
      return "var(--audit-outcome-flag)"
    default:
      return null
  }
}

/**
 * Read the back-compat alias for a `?outcome=` URL filter key. Bookmarked
 * URLs may carry the OLD group keys (`allow`/`deny`/`flagged`); map them to
 * the canonical keys so old links keep filtering correctly. Unknown keys
 * pass through unchanged.
 */
const URL_FILTER_ALIASES: Record<string, string> = {
  allow: "allowed",
  deny: "blocked",
  flagged: "alert",
  warn: "alert",
  warning: "alert",
  denied: "blocked",
  block: "blocked",
  ok: "allowed",
  allowed: "allowed",
  blocked: "blocked",
  would_block: "observed",
}

export function canonicalizeOutcomeFilterKey(key: string): string {
  return URL_FILTER_ALIASES[key.toLowerCase().trim()] ?? key
}

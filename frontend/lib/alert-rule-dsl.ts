/**
 * Alert-rule DSL Zod schema + builder helpers.
 *
 * Pure, framework-free module so the predicate-construction logic is
 * unit-testable and fully type-checked independent of React. The Zod
 * schema mirrors `crates/agentum-core/src/models/alert_rule.rs`
 * `validate()`: the same field/op whitelists, the same
 * window/threshold/regex bounds. The backend is still the source of
 * truth — this is a fast client-side reject so the operator sees errors
 * before the round-trip, and a safe parser for the advanced raw-JSON
 * toggle.
 */

import { z } from "zod"
import type {
  AlertRuleAction,
  AlertRuleLeaf,
  AlertRuleLeafOp,
  AlertRuleLeafPredicate,
  AlertRulePredicate,
  EndpointDurableEvent,
  UpsertAlertRuleRequest,
} from "./types"

// ── Whitelists (kept in lockstep with the Rust validator) ─────────────────

export const LEAF_OPS = [
  "eq",
  "neq",
  "in",
  "not_in",
  "contains",
  "regex",
  // Numeric comparison ops. Scalar only; the value must parse as a
  // finite f64 (the Rust `MatchOp` contract).
  "gt",
  "gte",
  "lt",
  "lte",
] as const

/** The four numeric comparison ops — value must be a finite-number string. */
export const NUMERIC_OPS = ["gt", "gte", "lt", "lte"] as const

/** True for the numeric comparison ops (scalar finite-f64 value). */
export function isNumericOp(op: string): boolean {
  return (NUMERIC_OPS as readonly string[]).includes(op)
}

/**
 * Parse a value as the backend does for a numeric op: a non-empty
 * string that `f64::from_str` would accept *and* is finite. JS
 * `Number()` accepts `""`/whitespace as `0` and hex/`Infinity`, so we
 * reject those explicitly to mirror Rust's `parse::<f64>()` + finite
 * check (which rejects `inf`/`nan`/empty).
 */
export function parseFiniteNumber(raw: string): number | null {
  const s = raw.trim()
  if (s === "") return null
  // Reject inf/nan/hex/exponent-only — same shape Rust's f64 parse takes
  // (decimal float, optional sign/exponent), then assert finiteness.
  if (!/^[+-]?(\d+\.?\d*|\.\d+)(e[+-]?\d+)?$/i.test(s)) return null
  const n = Number(s)
  return Number.isFinite(n) ? n : null
}

/** Fixed fields; `detail.<path>` is allowed as a free-form prefix. */
export const SCALAR_FIELDS = [
  "event_type",
  "severity",
  "agent_id",
  "tenant_id",
  "outcome",
  "tool",
  "resource",
  "user_id",
  "risk_score",
] as const

export const METRICS = [
  "count",
  "distinct_count",
  "avg_risk",
  "deny_rate",
  "p_risk",
] as const

export const PLANES = ["auto", "streaming", "scheduled"] as const

export const ACTION_SEVERITIES = ["info", "warning", "critical"] as const

const WINDOW_MIN = 60
const WINDOW_MAX = 86_400
const SCHEDULE_MIN = 30
const SCHEDULE_MAX = 86_400
const REGEX_MAX_BYTES = 4096

// ── Field validation ──────────────────────────────────────────────────────

/**
 * A field is valid if it is whitelisted OR a `detail.<non-empty>` path.
 *
 * Mirrors the backend exactly (`agentum-core` `is_whitelisted_field` +
 * `ch_string_safe`): a `detail.` prefix, a non-empty remainder, and the
 * remainder must not contain `'` or `\` (the only chars the backend
 * rejects). The previous ASCII-only regex was stricter than the backend
 * and wrongly rejected valid Unicode `detail.*` paths the API accepts.
 */
export function isValidField(field: string): boolean {
  if ((SCALAR_FIELDS as readonly string[]).includes(field)) return true
  const rest = field.startsWith("detail.")
    ? field.slice("detail.".length)
    : null
  return rest !== null && rest.length > 0 && !rest.includes("'") && !rest.includes("\\")
}

const fieldSchema = z
  .string()
  .min(1, "field is required")
  .refine(isValidField, {
    message:
      "field must be one of the whitelisted fields or a detail.<path>",
  })

// ── Predicate schema (recursive) ──────────────────────────────────────────

// The inner leaf object. The backend `MatchPredicate` is an
// externally-tagged enum, so this is wrapped one level deeper as
// `{ leaf: {...} }` (see `leafSchema`). The op/value coherence checks
// live here so the issue paths read `leaf.value`.
const innerLeafSchema = z
  .object({
    field: fieldSchema,
    op: z.enum(LEAF_OPS),
    value: z.union([z.string(), z.array(z.string())]),
  })
  .superRefine((leaf, ctx) => {
    const isListOp = leaf.op === "in" || leaf.op === "not_in"
    // Numeric ops: scalar only, non-empty, must parse to a finite f64 —
    // mirrors the Rust `MatchOp` validate() (4xx on non-numeric).
    if (isNumericOp(leaf.op)) {
      if (Array.isArray(leaf.value)) {
        ctx.addIssue({
          code: "custom",
          message: `op '${leaf.op}' requires a single numeric value`,
          path: ["value"],
        })
      } else if (parseFiniteNumber(leaf.value) === null) {
        ctx.addIssue({
          code: "custom",
          message: `op '${leaf.op}' requires a finite number`,
          path: ["value"],
        })
      }
    }
    if (isListOp && !Array.isArray(leaf.value)) {
      ctx.addIssue({
        code: "custom",
        message: `op '${leaf.op}' requires a list value`,
        path: ["value"],
      })
    }
    if (!isListOp && Array.isArray(leaf.value)) {
      ctx.addIssue({
        code: "custom",
        message: `op '${leaf.op}' requires a scalar value`,
        path: ["value"],
      })
    }
    if (isListOp && Array.isArray(leaf.value) && leaf.value.length === 0) {
      ctx.addIssue({
        code: "custom",
        message: "list value must have at least one entry",
        path: ["value"],
      })
    }
    if (leaf.op === "regex" && typeof leaf.value === "string") {
      // RE2-style cap (the Rust side rejects >4KB and uncompilable patterns).
      if (new TextEncoder().encode(leaf.value).length > REGEX_MAX_BYTES) {
        ctx.addIssue({
          code: "custom",
          message: `regex pattern exceeds ${REGEX_MAX_BYTES} bytes`,
          path: ["value"],
        })
      }
      try {
        // Best-effort compile check. JS RegExp ≠ RE2 but catches typos.
        new RegExp(leaf.value)
      } catch {
        ctx.addIssue({
          code: "custom",
          message: "regex does not compile",
          path: ["value"],
        })
      }
    }
  })

// The externally-tagged leaf variant: `{ "leaf": { field, op, value } }`.
const leafSchema = z.object({ leaf: innerLeafSchema })

// z.lazy for the recursive composition nodes. The inferred output is a
// structurally-compatible superset of `AlertRulePredicate` (Zod widens
// the `field` template-literal union to `string`); callers cast at the
// parse boundary where the backend re-validates against the same
// whitelists anyway.
type ZLeaf = {
  field: string
  op: (typeof LEAF_OPS)[number]
  value: string | string[]
}
type ZPredicate =
  | { leaf: ZLeaf }
  | { all_of: ZPredicate[] }
  | { any_of: ZPredicate[] }
  | { not: ZPredicate }

export const predicateSchema: z.ZodType<ZPredicate> = z.lazy(() =>
  z.union([
    leafSchema,
    z.object({ all_of: z.array(predicateSchema).min(1) }),
    z.object({ any_of: z.array(predicateSchema).min(1) }),
    z.object({ not: predicateSchema }),
  ]),
)

// ── Action + full-rule schema ─────────────────────────────────────────────

export const actionSchema: z.ZodType<AlertRuleAction> = z.object({
  alert_type: z
    .string()
    .min(1, "alert_type is required")
    .max(128)
    .regex(/^[a-z0-9_.:-]+$/i, "alert_type must be a slug"),
  severity: z.enum(ACTION_SEVERITIES),
  title_template: z.string().min(1, "title_template is required").max(512),
  dedup_key_template: z
    .string()
    .min(1, "dedup_key_template is required")
    .max(512),
  suppress_system: z.boolean(),
})

export const upsertRuleSchema = z
  .object({
    name: z.string().trim().min(1, "name is required").max(200),
    enabled: z.boolean(),
    match_predicate: predicateSchema,
    metric: z.enum(METRICS),
    metric_arg: z.string().trim().max(128).optional().nullable(),
    group_by: z
      .string()
      .trim()
      .max(128)
      .optional()
      .nullable()
      .refine((v) => v == null || v === "" || isValidField(v), {
        message: "group_by must be a whitelisted field or detail.<path>",
      }),
    window_secs: z
      .number()
      .int()
      .min(WINDOW_MIN, `window must be ≥ ${WINDOW_MIN}s`)
      .max(WINDOW_MAX, `window must be ≤ ${WINDOW_MAX}s`),
    threshold: z.number().int().positive("threshold must be > 0"),
    plane: z.enum(PLANES),
    schedule_secs: z
      .number()
      .int()
      .min(SCHEDULE_MIN)
      .max(SCHEDULE_MAX)
      .optional()
      .nullable(),
    action: actionSchema,
  })
  .superRefine((rule, ctx) => {
    if (
      (rule.metric === "distinct_count" || rule.metric === "p_risk") &&
      (!rule.metric_arg || rule.metric_arg.trim() === "")
    ) {
      ctx.addIssue({
        code: "custom",
        message: `metric '${rule.metric}' requires a metric_arg`,
        path: ["metric_arg"],
      })
    }
    if (rule.plane === "scheduled" && rule.schedule_secs == null) {
      ctx.addIssue({
        code: "custom",
        message: "scheduled plane requires schedule_secs",
        path: ["schedule_secs"],
      })
    }
  })

export type UpsertRuleSchema = z.infer<typeof upsertRuleSchema>

/** Parse arbitrary JSON (advanced raw editor) into a validated request. */
export function parseRawRule(
  raw: string,
): { ok: true; value: UpsertAlertRuleRequest } | { ok: false; error: string } {
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch (e) {
    return { ok: false, error: `Invalid JSON: ${(e as Error).message}` }
  }
  const result = upsertRuleSchema.safeParse(parsed)
  if (!result.success) {
    const first = result.error.issues[0]
    const path = first?.path.join(".") || "(root)"
    return { ok: false, error: `${path}: ${first?.message ?? "invalid"}` }
  }
  return { ok: true, value: result.data as UpsertAlertRuleRequest }
}

// ── Builder-row model (the structured form's internal representation) ──────
//
// The form keeps a flat list of leaf rows plus a top-level composition so
// non-experts never touch JSON. `buildPredicate` lowers that into the
// recursive `AlertRulePredicate` the backend expects. Nested groups are
// only reachable via the raw-JSON toggle (kept simple by design).

export type Composition = "all_of" | "any_of"

export interface BuilderRow {
  /**
   * Stable identity for React keys. Without it, deleting a mid-list row
   * re-keys by index and steals focus / flashes the inputs below it.
   * Generated once at construction; never derived from content.
   */
  id: string
  field: string
  op: (typeof LEAF_OPS)[number]
  /** Always edited as text; list ops split on comma at build time. */
  value: string
}

/** Stable id with a non-crypto fallback (older runtimes / SSR). */
function rowId(): string {
  const c = globalThis.crypto
  if (c && typeof c.randomUUID === "function") return c.randomUUID()
  return `row-${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}`
}

export function emptyRow(): BuilderRow {
  return { id: rowId(), field: "event_type", op: "eq", value: "" }
}

/** Lower the flat builder rows + composition into a DSL predicate. */
export function buildPredicate(
  composition: Composition,
  rows: BuilderRow[],
): AlertRulePredicate {
  const leaves: AlertRulePredicate[] = rows.map((r) => {
    const isList = r.op === "in" || r.op === "not_in"
    const value: string | string[] = isList
      ? r.value
          .split(",")
          .map((s) => s.trim())
          .filter((s) => s.length > 0)
      : r.value
    const leaf: AlertRuleLeafPredicate = {
      leaf: {
        field: r.field as AlertRuleLeaf["field"],
        op: r.op,
        value,
      },
    }
    return leaf
  })
  if (leaves.length === 1) return leaves[0]
  return composition === "all_of"
    ? { all_of: leaves }
    : { any_of: leaves }
}

/**
 * Best-effort inverse: flatten a predicate back into builder rows for the
 * edit screen. A single top-level all_of/any_of of leaves round-trips
 * cleanly; anything deeper falls back to the raw JSON editor (signalled
 * by `nested: true`).
 */
export function flattenPredicate(pred: AlertRulePredicate): {
  composition: Composition
  rows: BuilderRow[]
  nested: boolean
} {
  const leafToRow = (node: AlertRulePredicate): BuilderRow | null => {
    if ("leaf" in node) {
      const { field, op, value } = node.leaf
      return {
        id: rowId(),
        field,
        op,
        value: Array.isArray(value) ? value.join(", ") : String(value),
      }
    }
    return null
  }
  if ("leaf" in pred) {
    const row = leafToRow(pred)
    return {
      composition: "all_of",
      rows: row ? [row] : [emptyRow()],
      nested: false,
    }
  }
  const branch =
    "all_of" in pred ? pred.all_of : "any_of" in pred ? pred.any_of : null
  if (branch) {
    const rows: BuilderRow[] = []
    let nested = false
    for (const child of branch) {
      const row = leafToRow(child)
      if (row) rows.push(row)
      else nested = true
    }
    // Make the invariant explicit — "nested ⇒ no usable rows".
    // If any child wasn't a flat leaf, the structured form can't
    // faithfully represent this tree, so return a single empty row
    // rather than a partially-populated (and misleading) set. The
    // builder's toggle guard already blocks this path; this just
    // makes the contract clean for any caller.
    return {
      composition: "all_of" in pred ? "all_of" : "any_of",
      rows: nested || rows.length === 0 ? [emptyRow()] : rows,
      nested,
    }
  }
  // `not` or unknown — leave to the raw editor.
  return { composition: "all_of", rows: [emptyRow()], nested: true }
}

// ── Lossless predicate ⇄ condition-group tree ─────────────────────────────
//
// The structured builder is now a recursive AND/OR/NOT tree, not a flat
// list. `predicateToTree`/`treeToPredicate` are exact inverses for ANY
// backend predicate (single leaf, arbitrarily-nested all_of/any_of, and
// `not` at any depth), so the structured form round-trips everything the
// backend serializes — raw-JSON mode is now a power-user escape, not a
// fallback for "too deep". Stable per-node ids (crypto.randomUUID) key
// the React tree; ids never derive from content.

/** A leaf condition node (the editable {field,op,value} row). */
export interface ConditionNode {
  kind: "condition"
  id: string
  field: string
  op: (typeof LEAF_OPS)[number]
  /**
   * Always held as text in the form; list ops (`in`/`not_in`) carry a
   * comma-joined string here and are split at `treeToPredicate` time so
   * the contract value is `string[]`. Scalar ops pass through as-is.
   */
  value: string
}

/**
 * A group node. `combinator` maps to all_of/any_of; `negated` wraps the
 * group (or single child) in a `{not:…}`. A group with `negated` and a
 * single child round-trips a bare `{not:{leaf}}` without inventing an
 * extra all_of wrapper.
 */
export interface GroupNode {
  kind: "group"
  id: string
  combinator: Composition
  negated: boolean
  children: RuleTreeNode[]
}

export type RuleTreeNode = ConditionNode | GroupNode

export function newCondition(field = "event_type"): ConditionNode {
  return { kind: "condition", id: rowId(), field, op: "eq", value: "" }
}

export function newGroup(
  combinator: Composition = "all_of",
  children: RuleTreeNode[] = [newCondition()],
): GroupNode {
  return { kind: "group", id: rowId(), combinator, negated: false, children }
}

// ── Client-side semantic guards (mirror the backend validator) ────────────
//
// The backend `validate()` now 4xx-rejects (a) ≥2 conflicting
// `event_type eq` leaves in one all_of (unsatisfiable), (b) empty
// groups, (c) empty leaf values. We surface the same issues INLINE in
// the structured builder so the operator sees them before the save
// round-trip. These are advisory — the backend stays the final
// authority (raw-JSON mode can still POST whatever the user insists on).

export interface SemanticIssue {
  /** The offending node id (condition or group), for inline placement. */
  nodeId: string
  /** "error" blocks intent; "warning" is advisory. */
  level: "warning" | "error"
  message: string
}

/**
 * Walk the structured tree and collect the semantic issues the backend
 * would 4xx on. Pure + total; safe to call on every render.
 *  - Within ONE group: ≥2 `event_type eq/neq` conditions with different
 *    values → contradictory (event_type can only be one value).
 *  - Empty group (no children) → warn.
 *  - Empty scalar value on a leaf (non-list op) → inline error.
 *  - Empty list value on `in`/`not_in` → inline error.
 */
export function analyzeTree(root: GroupNode): SemanticIssue[] {
  const issues: SemanticIssue[] = []
  const visitGroup = (g: GroupNode): void => {
    if (g.children.length === 0) {
      issues.push({
        nodeId: g.id,
        level: "warning",
        message: "This group has no conditions — it matches nothing.",
      })
    }
    // Contradictory event_type eq within this group's direct conditions.
    const eqValues = new Map<string, ConditionNode>()
    for (const c of g.children) {
      if (c.kind !== "condition") continue
      if (c.field === "event_type" && c.op === "eq") {
        const v = c.value.trim()
        if (v !== "" && !eqValues.has(v)) eqValues.set(v, c)
      }
    }
    if (g.combinator === "all_of" && eqValues.size >= 2) {
      // Flag every conflicting condition so each row shows the hint.
      for (const c of eqValues.values()) {
        issues.push({
          nodeId: c.id,
          level: "warning",
          message:
            "These conditions can never both match (event_type can " +
            "only be one value) — use “is any of” (in) instead.",
        })
      }
    }
    for (const c of g.children) {
      if (c.kind === "group") visitGroup(c)
      else visitCondition(c)
    }
  }
  const visitCondition = (c: ConditionNode): void => {
    const isList = c.op === "in" || c.op === "not_in"
    const entries = c.value
      .split(",")
      .map((s) => s.trim())
      .filter((s) => s.length > 0)
    if (isList) {
      if (entries.length === 0) {
        issues.push({
          nodeId: c.id,
          level: "error",
          message: "Add at least one value for this list condition.",
        })
      }
    } else if (c.value.trim() === "") {
      issues.push({
        nodeId: c.id,
        level: "error",
        message: "This condition needs a value.",
      })
    } else if (isNumericOp(c.op) && parseFiniteNumber(c.value) === null) {
      issues.push({
        nodeId: c.id,
        level: "error",
        message: "Numeric comparison needs a finite number (e.g. 0.8).",
      })
    }
  }
  visitGroup(root)
  return issues
}

/**
 * Lower a tree node into a DSL predicate. Total + lossless:
 *  - condition           → `{leaf:{field,op,value}}` (list ops split)
 *  - group(all_of)        → `{all_of:[…]}` (or the single child if len 1)
 *  - group(any_of)        → `{any_of:[…]}`
 *  - group.negated        → wrap the result in `{not:…}`
 * A 1-child group collapses to its child so the JSON stays minimal and
 * the inverse parse is unambiguous.
 */
export function nodeToPredicate(node: RuleTreeNode): AlertRulePredicate {
  if (node.kind === "condition") {
    const isList = node.op === "in" || node.op === "not_in"
    const value: string | string[] = isList
      ? node.value
          .split(",")
          .map((s) => s.trim())
          .filter((s) => s.length > 0)
      : node.value
    return {
      leaf: {
        field: node.field as AlertRuleLeaf["field"],
        op: node.op,
        value,
      },
    }
  }
  const childPreds = node.children.map(nodeToPredicate)
  let inner: AlertRulePredicate
  if (childPreds.length === 1) {
    inner = childPreds[0]
  } else {
    inner =
      node.combinator === "all_of"
        ? { all_of: childPreds }
        : { any_of: childPreds }
  }
  return node.negated ? { not: inner } : inner
}

/** Tree root → predicate. Root must be a group. */
export function treeToPredicate(root: GroupNode): AlertRulePredicate {
  return nodeToPredicate(root)
}

/**
 * Exact inverse of `nodeToPredicate`. A bare `{leaf}` becomes a group
 * with one condition so the builder always has a stable root group to
 * render; everything else maps structurally. `{not:…}` sets `negated`
 * on the wrapped group (or, for `not` of a leaf, a 1-condition group).
 */
export function predicateToTree(pred: AlertRulePredicate): GroupNode {
  const node = predicateToNode(pred)
  if (node.kind === "group") return node
  // Top-level bare leaf → wrap in an all_of group of one.
  return newGroup("all_of", [node])
}

function predicateToNode(pred: AlertRulePredicate): RuleTreeNode {
  if ("leaf" in pred) {
    const { field, op, value } = pred.leaf
    return {
      kind: "condition",
      id: rowId(),
      field,
      op,
      value: Array.isArray(value) ? value.join(", ") : String(value),
    }
  }
  if ("not" in pred) {
    const child = predicateToNode(pred.not)
    if (child.kind === "group") {
      return { ...child, negated: true }
    }
    // `not` of a single leaf → a negated 1-condition group.
    return {
      kind: "group",
      id: rowId(),
      combinator: "all_of",
      negated: true,
      children: [child],
    }
  }
  const combinator: Composition = "all_of" in pred ? "all_of" : "any_of"
  const branch = "all_of" in pred ? pred.all_of : pred.any_of
  return {
    kind: "group",
    id: rowId(),
    combinator,
    negated: false,
    children: branch.map(predicateToNode),
  }
}

// ── Human-readable predicate rendering ────────────────────────────────────
//
// Render a `match_predicate` tree as a single readable line for the
// alert-detail Rule section, e.g.
//   event_type = tool_call AND tool ~ (bash|sh)
// Pure + total (recurses all_of/any_of/not/leaf); parenthesises nested
// combinators so precedence stays unambiguous.

const LEAF_OP_TEXT: Record<AlertRuleLeafOp, string> = {
  eq: "=",
  neq: "≠",
  in: "in",
  not_in: "not in",
  contains: "contains",
  regex: "~",
  // Numeric comparison symbols (drive predicateToText/Human and the
  // op-select fallback label when the schema omits a label).
  gt: ">",
  gte: "≥",
  lt: "<",
  lte: "≤",
}

function leafValueText(value: string | string[]): string {
  return Array.isArray(value) ? `(${value.join(" | ")})` : value
}

/**
 * Render a predicate tree to a readable string. `depth` controls
 * parenthesisation of nested combinators (the top level is unwrapped).
 */
export function predicateToText(pred: AlertRulePredicate, depth = 0): string {
  if ("leaf" in pred) {
    const { field, op, value } = pred.leaf
    return `${field} ${LEAF_OP_TEXT[op] ?? op} ${leafValueText(value)}`
  }
  if ("all_of" in pred) {
    const inner = pred.all_of.map((p) => predicateToText(p, depth + 1)).join(" AND ")
    return depth > 0 ? `(${inner})` : inner
  }
  if ("any_of" in pred) {
    const inner = pred.any_of.map((p) => predicateToText(p, depth + 1)).join(" OR ")
    return depth > 0 ? `(${inner})` : inner
  }
  if ("not" in pred) {
    return `NOT ${predicateToText(pred.not, depth + 1)}`
  }
  return "(unparseable predicate)"
}

// ── Plain-language summary ────────────────────────────────────────────────
//
// The persistent sentence at the top of the editor, e.g.:
//   Alert (warning) when count of events where event type is `tool_call`
//   is ≥ 3 within 5 minutes, per agent.
// Humanises operators via the schema `ops[].label` (falls back to the
// terse LEAF_OP_TEXT when no schema is loaded yet) and field names via
// the schema `fields[].label`. Pure + total; safe before schema loads.

export interface SummaryCatalog {
  /** op value → human label, e.g. `eq` → "is". */
  ops?: Record<string, string>
  /** field name → human label, e.g. `event_type` → "Event type". */
  fields?: Record<string, string>
  /** metric value → human label, e.g. `count` → "Count of events". */
  metrics?: Record<string, string>
}

/** Friendly "Xs" → "5 minutes" / "2 hours" / "45 seconds". */
export function humanizeSeconds(secs: number): string {
  if (!Number.isFinite(secs) || secs <= 0) return `${secs}s`
  if (secs % 3600 === 0) {
    const h = secs / 3600
    return `${h} hour${h === 1 ? "" : "s"}`
  }
  if (secs % 60 === 0) {
    const m = secs / 60
    return `${m} minute${m === 1 ? "" : "s"}`
  }
  return `${secs} second${secs === 1 ? "" : "s"}`
}

function humanFieldLabel(field: string, cat?: SummaryCatalog): string {
  if (field.startsWith("detail.")) return `detail field “${field.slice(7)}”`
  return cat?.fields?.[field] ?? field
}

function humanLeaf(
  field: string,
  op: AlertRuleLeafOp,
  value: string | string[],
  cat?: SummaryCatalog,
): string {
  // Numeric ops read cleaner as math symbols inline in the English
  // summary ("risk score > 0.8", not "risk score greater than 0.8").
  // Symbol wins over the schema word label here; every other op still
  // uses the humanised schema label.
  const opTxt = isNumericOp(op)
    ? (LEAF_OP_TEXT[op] ?? op)
    : (cat?.ops?.[op] ?? LEAF_OP_TEXT[op] ?? op)
  // Numeric ops compare against a number — render it bare ("> 0.8"), not
  // as a backtick-quoted string literal. String/enum values stay quoted
  // so they read as literals ("is `tool_call`").
  const valTxt = isNumericOp(op)
    ? String(value)
    : Array.isArray(value)
      ? value.map((v) => `\`${v}\``).join(", ")
      : `\`${value}\``
  return `${humanFieldLabel(field, cat)} ${opTxt} ${valTxt}`
}

/** Recursively render a predicate in plain English. */
export function predicateToHuman(
  pred: AlertRulePredicate,
  cat?: SummaryCatalog,
  depth = 0,
): string {
  if ("leaf" in pred) {
    return humanLeaf(pred.leaf.field, pred.leaf.op, pred.leaf.value, cat)
  }
  if ("all_of" in pred) {
    const inner = pred.all_of
      .map((p) => predicateToHuman(p, cat, depth + 1))
      .join(" and ")
    return depth > 0 ? `(${inner})` : inner
  }
  if ("any_of" in pred) {
    const inner = pred.any_of
      .map((p) => predicateToHuman(p, cat, depth + 1))
      .join(" or ")
    return depth > 0 ? `(${inner})` : inner
  }
  if ("not" in pred) {
    return `not (${predicateToHuman(pred.not, cat, depth + 1)})`
  }
  return "(incomplete condition)"
}

export interface SummaryInput {
  severity: string
  metric: string
  metric_arg?: string | null
  threshold: number
  window_secs: number
  group_by?: string | null
  match_predicate: AlertRulePredicate
}

/**
 * Assemble the live one-sentence summary. Bold spans are marked with
 * `**…**` so the renderer can emphasise the editable values without the
 * DSL module importing React.
 */
export function buildRuleSummary(
  input: SummaryInput,
  cat?: SummaryCatalog,
): string {
  const sev = `**${input.severity}**`
  const metricLabel = cat?.metrics?.[input.metric] ?? input.metric
  const metricClause =
    input.metric_arg && input.metric_arg.trim() !== ""
      ? `**${metricLabel}** of **${humanFieldLabel(
          input.metric_arg.trim(),
          cat,
        )}**`
      : `**${metricLabel}**`
  const where = predicateToHuman(input.match_predicate, cat)
  const win = `**${humanizeSeconds(input.window_secs)}**`
  const groupClause =
    input.group_by && input.group_by.trim() !== ""
      ? `, per **${humanFieldLabel(input.group_by.trim(), cat)}**`
      : ""
  // `metricClause` already reads as a full phrase from the schema
  // ("Count of events", "Average risk score", …) — don't append another
  // " of events" (was producing "Count of events of events where").
  return (
    `Alert (${sev}) when ${metricClause} where ${where} ` +
    `is **≥ ${input.threshold}** within ${win}${groupClause}.`
  )
}

// ── Starter templates ─────────────────────────────────────────────────────
//
// One-click prefills shown on the CREATE screen only. Each yields a
// full, valid `UpsertAlertRuleRequest` the builder hydrates into the
// structured tree. These map common asks onto the richer DSL (numeric
// ops, event-aware detail keys). Placeholders
// `<keyword>` / `<host>` / `<tool>` are deliberately left for the
// operator to edit before saving.

export interface RuleTemplate {
  id: string
  title: string
  description: string
  rule: UpsertAlertRuleRequest
}

function baseAction(
  alert_type: string,
  severity: "info" | "warning" | "critical",
  title: string,
): UpsertAlertRuleRequest["action"] {
  return {
    alert_type,
    severity,
    title_template: title,
    dedup_key_template: `{{tenant_id}}:${alert_type}`,
    suppress_system: false,
  }
}

/** Shorthand for a single `{leaf:{field,op,value}}` predicate. */
function leaf(
  field: string,
  op: AlertRuleLeafOp,
  value: string | string[],
): AlertRulePredicate {
  return { leaf: { field: field as AlertRuleLeaf["field"], op, value } }
}

export const RULE_TEMPLATES: RuleTemplate[] = [
  {
    id: "prompt-contains-keyword",
    title: "Prompt contains keyword",
    description:
      "An SDK-instrumented prompt contains a keyword. Edit <keyword>.",
    rule: {
      name: "Prompt contains keyword",
      enabled: false,
      match_predicate: {
        all_of: [
          leaf("event_type", "eq", "llm_prompt_observed"),
          leaf("detail.messages", "contains", "<keyword>"),
        ],
      },
      metric: "count",
      metric_arg: null,
      group_by: null,
      window_secs: 300,
      threshold: 1,
      plane: "auto",
      schedule_secs: null,
      action: baseAction(
        "prompt_keyword",
        "warning",
        "Prompt contained a watched keyword",
      ),
    },
  },
  {
    id: "url-in-prompt",
    title: "URL in a prompt",
    description:
      "An SDK-instrumented prompt contains an http(s):// URL.",
    rule: {
      name: "URL in a prompt",
      enabled: false,
      match_predicate: {
        all_of: [
          leaf("event_type", "eq", "llm_prompt_observed"),
          leaf("detail.messages", "regex", "https?://"),
        ],
      },
      metric: "count",
      metric_arg: null,
      group_by: null,
      window_secs: 300,
      threshold: 1,
      plane: "auto",
      schedule_secs: null,
      action: baseAction(
        "url_in_prompt",
        "warning",
        "A prompt contained a URL",
      ),
    },
  },
  {
    id: "tool-failure-spike",
    title: "Tool failure spike",
    description: "≥ 5 failing tool calls within 5 minutes.",
    rule: {
      name: "Tool failure spike",
      enabled: false,
      match_predicate: {
        all_of: [
          leaf("event_type", "in", [
            "tool_call",
            "mcp_tool_call",
            "llm_tool_call_blocked",
          ]),
          leaf("outcome", "in", ["deny", "denied", "blocked", "error"]),
        ],
      },
      metric: "count",
      metric_arg: null,
      group_by: null,
      window_secs: 300,
      threshold: 5,
      plane: "auto",
      schedule_secs: null,
      action: baseAction(
        "tool_failure_spike",
        "critical",
        "Tool failure spike: {{occurrence_count}} failures",
      ),
    },
  },
  {
    id: "destination-host-watch",
    title: "Destination host watch",
    description:
      "Any event whose resource targets a watched host. Edit <host>.",
    rule: {
      name: "Destination host watch",
      enabled: false,
      match_predicate: leaf("resource", "contains", "<host>"),
      metric: "count",
      metric_arg: null,
      group_by: null,
      window_secs: 600,
      threshold: 1,
      plane: "auto",
      schedule_secs: null,
      action: baseAction(
        "destination_host_watch",
        "warning",
        "Watched host {{occurrence_count}}× in the window",
      ),
    },
  },
  {
    id: "high-risk-events",
    title: "High-risk events",
    description: "Any event with risk score > 0.8 (numeric op).",
    rule: {
      name: "High-risk events",
      enabled: false,
      match_predicate: leaf("risk_score", "gt", "0.8"),
      metric: "count",
      metric_arg: null,
      group_by: null,
      window_secs: 300,
      threshold: 1,
      plane: "auto",
      schedule_secs: null,
      action: baseAction(
        "high_risk_events",
        "critical",
        "High-risk event ({{occurrence_count}} in window)",
      ),
    },
  },
  {
    id: "agent-uses-specific-tool",
    title: "Agent uses a specific tool",
    description: "A specific tool is invoked. Edit <tool>.",
    rule: {
      name: "Agent uses a specific tool",
      enabled: false,
      match_predicate: leaf("tool", "eq", "<tool>"),
      metric: "count",
      metric_arg: null,
      group_by: null,
      window_secs: 600,
      threshold: 1,
      plane: "auto",
      schedule_secs: null,
      action: baseAction(
        "agent_uses_tool",
        "warning",
        "Watched tool used {{occurrence_count}}×",
      ),
    },
  },
]

// ── "Create rule from this alert" prefill ─────────────────────────────────
//
// Build a sensible starter rule from an existing alert/event so the
// operator lands on the builder pre-filled. We key off the alert_type
// and (when present) agent_id — the two most selective fields.

export function ruleDraftFromAlert(input: {
  alert_type?: string
  agent_id?: string
  severity?: string
}): Partial<UpsertAlertRuleRequest> {
  const rows: AlertRulePredicate[] = []
  if (input.alert_type) {
    rows.push({
      leaf: { field: "event_type", op: "eq", value: input.alert_type },
    })
  }
  if (input.agent_id) {
    rows.push({
      leaf: { field: "agent_id", op: "eq", value: input.agent_id },
    })
  }
  const match_predicate: AlertRulePredicate =
    rows.length === 0
      ? {
          leaf: {
            field: "event_type",
            op: "eq",
            value: input.alert_type ?? "",
          },
        }
      : rows.length === 1
        ? rows[0]
        : { all_of: rows }
  return {
    name: input.alert_type
      ? `Rule from ${input.alert_type}`
      : "New rule from alert",
    enabled: false,
    match_predicate,
    metric: "count",
    window_secs: 3600,
    threshold: 5,
    plane: "auto",
    action: {
      alert_type: input.alert_type ?? "custom_rule",
      // Pass a known severity through verbatim (incl. "info"); only
      // genuinely-unknown values fall back to "warning".
      severity:
        input.severity === "critical"
          ? "critical"
          : input.severity === "info"
            ? "info"
            : "warning",
      title_template: input.alert_type
        ? `${input.alert_type} threshold exceeded`
        : "Custom rule fired",
      dedup_key_template: `{{tenant_id}}:${input.alert_type ?? "custom"}`,
      suppress_system: false,
    },
  }
}

/** Encode a rule draft for a deep-link query param (URL-safe JSON). */
export function encodeRuleDraft(
  draft: Partial<UpsertAlertRuleRequest>,
): string {
  return encodeURIComponent(JSON.stringify(draft))
}

export function decodeRuleDraft(
  raw: string | null,
): Partial<UpsertAlertRuleRequest> | null {
  if (!raw) return null
  try {
    const parsed: unknown = JSON.parse(decodeURIComponent(raw))
    if (parsed && typeof parsed === "object") {
      return parsed as Partial<UpsertAlertRuleRequest>
    }
    return null
  } catch {
    return null
  }
}

/**
 * Synthetic event used by the simulator. The operator can paste a JSON
 * array; we also offer a one-click sample derived from the predicate's
 * leaf fields so the panel is never empty.
 */
export function sampleEventFromRule(rule: {
  match_predicate: AlertRulePredicate
}): Record<string, unknown> {
  const ev: Record<string, unknown> = {
    event_type: "tool_call",
    severity: "warning",
    outcome: "deny",
    risk_score: 80,
  }
  // A `neq` / `not_in` leaf must produce a field value that SATISFIES
  // the predicate (so the auto-sample reflects a real match), not the
  // negated value (which never matched its own rule).
  // `eq`/`in`/`contains`/`regex` keep using the leaf value as before.
  const NONMATCH_SENTINEL = "__sample_nonmatch__"
  const satisfyingValue = (
    op: AlertRuleLeafOp,
    value: string | string[],
  ): unknown => {
    if (op === "neq") {
      const excluded = Array.isArray(value) ? value[0] : value
      // Any value distinct from the excluded one satisfies `neq`.
      return excluded === NONMATCH_SENTINEL
        ? `${NONMATCH_SENTINEL}_alt`
        : NONMATCH_SENTINEL
    }
    if (op === "not_in") {
      const excluded = new Set(
        Array.isArray(value) ? value : [value],
      )
      // A value outside the excluded set satisfies `not_in`.
      return excluded.has(NONMATCH_SENTINEL)
        ? `${NONMATCH_SENTINEL}_alt`
        : NONMATCH_SENTINEL
    }
    // eq / in / contains / regex: the leaf value is what matches.
    return Array.isArray(value) ? value[0] : value
  }
  const walk = (p: AlertRulePredicate): void => {
    if ("leaf" in p) {
      const { field, op, value } = p.leaf
      const v = satisfyingValue(op, value)
      if (field.startsWith("detail.")) {
        const key = field.slice("detail.".length)
        const detail =
          (ev.detail as Record<string, unknown> | undefined) ?? {}
        detail[key] = v
        ev.detail = detail
      } else {
        ev[field] = v
      }
      return
    }
    if ("all_of" in p) p.all_of.forEach(walk)
    else if ("any_of" in p) p.any_of.forEach(walk)
    else if ("not" in p) walk(p.not)
  }
  walk(rule.match_predicate)
  return ev
}

/** Narrow a durable endpoint event into the alert-shaped fields. */
export function alertShapeFromEndpointEvent(
  ev: EndpointDurableEvent,
): { alert_type?: string; agent_id?: string; severity?: string } {
  return {
    alert_type: ev.payload?.type ?? ev.kind,
    agent_id: ev.agent_id || undefined,
    severity: ev.severity || undefined,
  }
}

/**
 * Endpoint shell commands — wire schemas, copy, and Cedar block helpers.
 *
 * Backs the observe → allow flow for endpoint (shield-proxy) agents:
 *   - `GET  …/endpoint/observed-commands`      (Task C) — what the agent ran
 *   - `POST …/endpoint/allow-commands`         (Task E) — one-click Allow
 *   - `POST …/policies/simulate-shell`         (Task F) — test a command
 *   - `/api/v1/tenant/shell-catalog/overrides` (Task D) — tier overrides
 *
 * Every response is Zod-validated at the api boundary (these drive grant
 * decisions). Unknown enum values from a newer server degrade to a safe
 * reading ("unknown" tier, "not allowable") rather than failing the parse.
 *
 * The Cedar block helpers mirror `endpoint_allow_commands.rs`
 * (`render_allowed_block` / `parse_generated_block` / `merge_allowed_commands`)
 * byte for byte, so the confirmation dialog can PREVIEW the exact diff the
 * server will propose. The server recomputes it — the preview is never sent.
 */
import { z } from "zod"

// ── Tiers ────────────────────────────────────────────────────────────────────

export type ShellTier = "low" | "medium" | "high" | "unknown"

/** Unknown/new tier strings read as "unknown" (treated as High). */
export const tierSchema = z
  .string()
  .transform((t): ShellTier =>
    t === "low" || t === "medium" || t === "high" ? t : "unknown",
  )

export const TIER_LABEL: Record<ShellTier, string> = {
  low: "Low",
  medium: "Medium",
  high: "High",
  unknown: "Unknown",
}

export const TIER_MEANING: Record<ShellTier, string> = {
  low: "Read-only; risky flags are refused by the command parser.",
  medium: "Read-only, but can expose sensitive data or has side effects the parser can't fully constrain.",
  high: "Can write files, start other programs, or open network connections.",
  unknown: "Not in the command catalog — treated as High risk.",
}

/** CSS colour token per tier (semantic tokens only — no hex in TSX). */
export const TIER_TOKEN: Record<ShellTier, string> = {
  low: "var(--audit-risk-low)",
  medium: "var(--audit-risk-med)",
  high: "var(--audit-risk-high)",
  unknown: "var(--audit-risk-high)",
}

// ── Observed commands (Task C) ───────────────────────────────────────────────

const countsSchema = z.object({
  allowed: z.number(),
  denied: z.number(),
  would_block: z.number(),
  forbid: z.number(),
})

const verdictSchema = z
  .object({
    decision: z.string(),
    deny_kind: z.string().nullable().optional(),
    rule_id: z.string().nullable().optional(),
    policy_hash: z.string().optional(),
  })
  .loose()

export const observedCommandSchema = z
  .object({
    agent_id: z.string(),
    action: z.string(),
    tool: z.string(),
    bin: z.string().nullable(),
    verb: z.string().nullable(),
    count: z.number(),
    last_seen: z.string(),
    example_command_redacted: z.string().nullable(),
    counts: countsSchema,
    tier: tierSchema,
    tier_source: z.string(),
    hard_floor: z.boolean(),
    catalog_example: z.string().nullable(),
    catalog_rationale: z.string().nullable().optional(),
    current_verdict: verdictSchema.nullable(),
    // Fail-closed: a server that omits `allowable` never offers Allow.
    allowable: z.boolean().optional().default(false),
    not_allowable_reason: z.string().nullable().optional(),
  })
  .loose()
export type ObservedCommand = z.infer<typeof observedCommandSchema>

export const unanalyzableSchema = z
  .object({
    agent_id: z.string(),
    tool: z.string(),
    reason: z.string(),
    count: z.number(),
    last_seen: z.string(),
    example_command_redacted: z.string().nullable(),
  })
  .loose()
export type UnanalyzableCommand = z.infer<typeof unanalyzableSchema>

export const observedCommandsResponseSchema = z
  .object({
    catalog_version: z.string(),
    from: z.string(),
    to: z.string(),
    truncated: z.boolean(),
    actions: z.array(observedCommandSchema),
    unanalyzable: z.array(unanalyzableSchema),
  })
  .loose()
export type ObservedCommandsResponse = z.infer<typeof observedCommandsResponseSchema>

// ── Allow commands (Task E) ──────────────────────────────────────────────────

export const allowCommandsResponseSchema = z
  .object({
    revision_id: z.string(),
    state: z.string(),
    self_approvable: z.boolean(),
    self_approval_reason: z.string().nullable().optional(),
    self_approved: z.boolean().optional().default(false),
    added_actions: z.array(z.string()),
    cedar_diff: z
      .object({
        mode: z.string(),
        base_policy_sha256: z.string().nullable().optional(),
        proposed_policy_sha256: z.string().nullable().optional(),
        removed: z.string().nullable().optional(),
        added: z.string(),
      })
      .loose(),
    catalog_version: z.string().optional(),
    auto_approve_error: z.unknown().optional(),
  })
  .loose()
export type AllowCommandsResponse = z.infer<typeof allowCommandsResponseSchema>

export const allowRefusalBodySchema = z
  .object({
    error: z.string(),
    refusals: z.array(z.object({ action: z.string(), reason: z.string() }).loose()),
  })
  .loose()
export type AllowRefusal = { action: string; reason: string }

export const allowConflictBodySchema = z
  .object({
    error: z.unknown().optional(),
    revision_id: z.string().optional(),
    state: z.string().optional(),
  })
  .loose()

export interface AllowCommandsRequest {
  agent_id: string
  actions: string[]
  acknowledge_risk?: boolean
  auto_approve?: boolean
  /** Pin the proposal to the previewed live policy (Task H2); 409 `stale_base` on mismatch. */
  expected_base_sha256?: string
}

// ── Simulate shell (Task F) ──────────────────────────────────────────────────

export const simulateShellResponseSchema = z
  .object({
    overall: z.string(),
    unanalyzable_reason: z.string().nullable().optional(),
    base_action: z.object({ action: z.string(), verdict: z.string() }).loose(),
    commands: z.array(
      z
        .object({
          action: z.string(),
          bin: z.string().nullable(),
          verb: z.string().nullable(),
          verdict: z.string(),
          deny_kind: z.string().nullable().optional(),
          tier: tierSchema,
          tier_source: z.string(),
          hard_floor: z.boolean(),
          catalog_example: z.string().nullable(),
        })
        .loose(),
    ),
    catalog_version: z.string().optional(),
    note: z.string().optional(),
  })
  .loose()
export type SimulateShellResponse = z.infer<typeof simulateShellResponseSchema>

export interface SimulateShellRequest {
  agent_id: string
  tool?: string
  command: string
  /** Draft Cedar for this agent (Admin-only). Omit to test the live policy. */
  policy_source?: string
}

// ── Catalog overrides (Task D) ───────────────────────────────────────────────

export const overrideRowSchema = z
  .object({
    action: z.string(),
    tier: tierSchema,
    catalog_tier: tierSchema,
    catalog_version: z.string(),
    reason: z.string().nullable(),
    created_by: z.string(),
    revision_id: z.string().nullable(),
    created_at: z.string(),
    updated_at: z.string(),
  })
  .loose()
export type OverrideRow = z.infer<typeof overrideRowSchema>

export const overridesListSchema = z
  .object({ catalog_version: z.string(), overrides: z.array(overrideRowSchema) })
  .loose()

export const overrideViewSchema = z
  .object({
    action: z.string(),
    tier: tierSchema,
    tier_source: z.string(),
    catalog_tier: tierSchema,
    hard_floor: z.boolean(),
    customized: z.boolean(),
    catalogued: z.boolean(),
    flag_protection: z.boolean(),
    catalog_version: z.string(),
    override: overrideRowSchema.nullable(),
  })
  .loose()
export type OverrideView = z.infer<typeof overrideViewSchema>

export const overrideWriteResponseSchema = z
  .object({
    outcome: z.string(),
    revision_id: z.string().optional(),
    view: overrideViewSchema.optional(),
    message: z.string().optional(),
  })
  .loose()
export type OverrideWriteResponse = z.infer<typeof overrideWriteResponseSchema>

// ── Action ids ───────────────────────────────────────────────────────────────

export interface ParsedAction {
  tool: string
  bin: string | null
  verb: string | null
}

/** Split `tool:<shell>[:<bin>[:<verb>]]`. `null` for anything else. */
export function parseAction(action: string): ParsedAction | null {
  if (!action.startsWith("tool:")) return null
  const parts = action.slice(5).split(":")
  if (parts.length < 1 || parts.length > 3 || parts.some(p => p === "")) return null
  return { tool: parts[0], bin: parts[1] ?? null, verb: parts[2] ?? null }
}

/** Plain-language reading of a `tool:…` action id (UX-21). */
export interface ActionDescription {
  /** Full label, e.g. `kubectl get`, `Any command (via Bash)`. */
  label: string
  /**
   * Label without the `(via <tool>)` suffix, for rows already grouped under
   * their tool (`Any command`, `Any kubectl command`). Equals `label` for
   * concrete commands.
   */
  shortLabel: string
  /** `true` when the id contains a `*` — it grants (or forbids) a whole family of commands. */
  wildcard: boolean
  /** The shell tool segment (`bash`, `Bash`, `exec_command`, …); `null` for non-`tool:` ids. */
  tool: string | null
}

/**
 * Wildcard ids: `tool:<tool>:*` (every command of a shell tool), the
 * hop umbrellas `tool:<tool>:@ssm:*` / `tool:<tool>:@ssm:@ssh:*` (every
 * command run over a remote hop), `tool:<tool>:<bin>:*` (every sub-command of
 * a program) and anything else carrying a `*`. Never rendered as a bare `*`.
 */
function describeWildcard(tool: string, rest: string[]): { label: string; short: string } {
  const via = ` (via ${tool})`
  if (rest.length === 0 || (rest.length === 1 && rest[0] === "*")) {
    return { label: `Any command${via}`, short: "Any command" }
  }
  if (rest[rest.length - 1] === "*" && !rest.slice(0, -1).some(s => s.includes("*"))) {
    const prefix = rest.slice(0, -1)
    const hops = prefix.filter(s => s.startsWith("@")).map(s => s.slice(1))
    const words = prefix.filter(s => !s.startsWith("@"))
    const what = words.length > 0 ? `Any ${words.join(" ")} command` : "Any command"
    const over = hops.length > 0 ? ` run over ${hops.join(" → ")}` : ""
    return { label: `${what}${over}${via}`, short: `${what}${over}` }
  }
  const pattern = rest.join(" ")
  return { label: `Commands matching “${pattern}”${via}`, short: `Commands matching “${pattern}”` }
}

/** Describe a `tool:…` action id for display. Unknown shapes fall back to the raw id. */
export function describeAction(action: string): ActionDescription {
  if (action.startsWith("tool:") && action.includes("*")) {
    const segs = action.slice(5).split(":")
    const tool = segs[0] ?? ""
    if (tool === "" || tool === "*") {
      return { label: "Any tool", shortLabel: "Any tool", wildcard: true, tool: null }
    }
    const { label, short } = describeWildcard(tool, segs.slice(1).filter(s => s !== ""))
    return { label, shortLabel: short, wildcard: true, tool }
  }
  const p = parseAction(action)
  if (!p) return { label: action, shortLabel: action, wildcard: false, tool: null }
  if (!p.bin) {
    const label = `${p.tool} (the shell itself)`
    return { label, shortLabel: label, wildcard: false, tool: p.tool }
  }
  const label = p.verb ? `${p.bin} ${p.verb}` : p.bin
  return { label, shortLabel: label, wildcard: false, tool: p.tool }
}

/**
 * Human form (string; kept for existing callers): `tool:bash:kubectl:get` →
 * `kubectl get`; base → `bash (the shell itself)`; `tool:Bash:*` →
 * `Any command (via Bash)`. Use `describeAction` for the wildcard flag.
 */
export function humanAction(action: string): string {
  return describeAction(action).label
}

/** `true` when the id grants/forbids a family of commands rather than one. */
export function isWildcardAction(action: string): boolean {
  return action.includes("*")
}

/**
 * Does `pattern` match `action`? Equal ids match; a `…:*` id matches every
 * id that starts with its prefix (`tool:bash:*` ⊇ `tool:bash:kubectl:get`,
 * `tool:bash:kubectl:*` ⊇ `tool:bash:kubectl:get`). Tool names are compared
 * case-sensitively, like Cedar entity ids.
 */
export function actionCovers(pattern: string, action: string): boolean {
  if (pattern === action) return true
  if (!pattern.endsWith(":*")) return false
  const prefix = pattern.slice(0, -1) // keep the trailing ':'
  return action.startsWith(prefix) && action.length > prefix.length
}

/**
 * One phrase for a set of wildcards, e.g. the endpoint default posture's
 * five umbrellas → `Any command via bash, Bash, shell, exec_command or
 * run_shell_command`. Wildcards that are not plain `tool:<tool>:*` keep their
 * own labels, joined with `; `.
 */
export function summarizeWildcards(actions: string[]): string {
  const whole: string[] = []
  const other: string[] = []
  for (const a of actions) {
    const m = /^tool:([^:*]+):\*$/.exec(a)
    if (m) whole.push(m[1])
    else other.push(humanAction(a))
  }
  const parts: string[] = []
  if (whole.length === 1) parts.push(`Any command via ${whole[0]}`)
  else if (whole.length > 1) parts.push(`Any command via ${whole.slice(0, -1).join(", ")} or ${whole[whole.length - 1]}`)
  return [...parts, ...other].join("; ")
}

/**
 * Normalise free-text catalog-override lookup input into a `tool:…` action
 * id (G-2). An operator typing a bare command (`journalctl`) or `bin verb`
 * (`kubectl get`) — the same shapes the catalog browser's search box already
 * accepts as plain text — previously had to know and type the raw action id,
 * and a bare command like `journalctl` returned the raw backend code
 * `not_a_shell_sub_action: \`journalctl\`` instead of a result.
 *
 * Input already in `tool:…` form passes through unchanged (power users can
 * still paste an exact action id, including for other tools). Otherwise the
 * first one or two whitespace-separated words become `tool:<tool>:<bin>` or
 * `tool:<tool>:<bin>:<verb>`; extra words beyond the verb are ignored, since
 * no catalogued command takes a third positional segment.
 */
export function normalizeOverrideLookup(raw: string, tool = "bash"): string {
  const trimmed = raw.trim()
  if (trimmed === "" || trimmed.startsWith("tool:")) return trimmed
  const words = trimmed.split(/\s+/).filter(Boolean)
  const [bin, verb] = words
  return verb ? `tool:${tool}:${bin}:${verb}` : `tool:${tool}:${bin}`
}

// ── Copy ─────────────────────────────────────────────────────────────────────

/** Plain-language reason a row cannot be allowed (Task C/E reason codes). */
export function notAllowableCopy(reason: string | null | undefined): string {
  switch (reason) {
    case "hard_floor":
      return "Never allowed — can run arbitrary programs, reach the network, or escalate privilege."
    case "unknown_tier":
      return "Not in the catalog — ask an admin to classify it first."
    case "forbidden_by_policy":
      return "Blocked by an explicit forbid rule in this agent's policy."
    case "already_allowed":
      return "Already allowed."
    case "base_tool_action":
      return "This is the shell itself, not a command — grant it in the Cedar editor."
    case "not_a_shell_sub_action":
      return "Not a single concrete command (wildcards are never offered)."
    case "no_policy":
      return "This agent has no policy yet — create one in Policies first."
    case "verdict_unavailable":
      return "Couldn't evaluate the current policy — try again shortly."
    case "verdict_error":
      return "The current policy failed to evaluate for this command."
    case "not_observed":
      return "Not seen from this agent in the last 90 days."
    case "not_observed_window_truncated":
      return "Too many distinct commands to confirm this one was observed."
    case "risk_not_acknowledged":
      return "Medium/High risk needs an explicit acknowledgement."
    case "unsupported_characters":
      return "Contains characters that can't be safely written into a policy."
    case "duplicate":
      return "Listed twice."
    case "dry_run_not_allowed":
      return "A test run of the new policy still denied it."
    default:
      return reason ? reason.replace(/_/g, " ") : "Not allowable."
  }
}

/** Why a change can't be self-approved (Task D/E gate reasons). */
export function selfApprovalCopy(reason: string | null | undefined): string {
  switch (reason) {
    case "setting_off":
      return "Self-approval is off for this tenant."
    case "action_not_low_tier":
      return "It includes a Medium or High risk command."
    case "hard_floor_action":
      return "It includes a never-allowed command."
    case "chain_risk_action":
      return "It includes git, kubectl or an environment-printing command (env, printenv, jq), which always needs a second approver."
    case "no_active_approval_key":
      return "This tenant has no active approval key to sign with."
    case "internal_error":
      return "Couldn't check the approval rules right now."
    case "approver_not_tenant_owner_or_superadmin":
    case "approver_role_too_low":
      return "Only a tenant Owner can self-approve."
    case "agent_scoped_key":
    case "read_only_key":
      return "Your credential can't self-approve."
    case "removes_or_changes_existing_policy":
      return "It changes or removes existing rules."
    case "live_policy_changed_since_submit":
      return "The live policy changed after this was proposed."
    default:
      return reason ? reason.replace(/_/g, " ") : "Not eligible."
  }
}

/** Unanalyzable-command guidance for operators (and the agent's prompt). */
export const UNANALYZABLE_GUIDANCE =
  "These were refused before policy was checked because the parser can't see what they would run. " +
  "Ask the agent to rephrase as plain commands: no $( ) or backticks, no redirects (>, <), no eval, " +
  "no here-docs. Pipes (|) and && between plain commands are fine."

// ── Unanalyzable reason copy (H-6/P-1) ──────────────────────────────────────

export interface UnanalyzableCopy {
  /** Plain-language restatement of the parser's reason. */
  message: string
  /** A concrete rewrite suggestion, when one exists. `null` when there is
   *  none — e.g. a path that is never readable, however it's phrased. */
  hint: string | null
  /** `true` for a generic parser-syntax limit, where the catch-all rephrase
   *  guidance (`UNANALYZABLE_GUIDANCE`) also applies. `false` for a specific
   *  reason that already carries its own guidance (or has none) — appending
   *  the generic sentence there would be misleading (P-1). */
  syntax: boolean
}

function capitalize(s: string): string {
  return s.length > 0 ? s[0].toUpperCase() + s.slice(1) : s
}

const SYNTAX_PATTERNS: RegExp[] = [
  /expansion/,
  /backtick/,
  /subshell/,
  /grouping/,
  /reserved word|compound command/,
  /eval\/exec\/source/,
  /inline-code interpreter/,
  /unbalanced .*quote/,
  /backslash escape/,
  /trailing backslash/,
  /glob in command name/,
  /empty side of a pipeline/,
]

/**
 * `true` when `commandText` contains a `..` path component — a segment
 * equal to `..` bounded by `/`, whitespace, or the string's edges (mirrors
 * the intent of `has_dotdot_component` in
 * `crates/agentum-llm-filter/src/shell_parse.rs`, run over the whole
 * command line rather than a single parsed word).
 */
function hasDotDotComponent(commandText: string): boolean {
  return /(?:^|[\s/])\.\.(?:[\s/]|$)/.test(commandText)
}

/**
 * Maps a raw `unanalyzable_reason` from the shell parser
 * (`crates/agentum-llm-filter/src/shell_parse.rs`) to plain language plus a
 * rewrite hint, instead of appending the same generic "no $( ), backticks,
 * redirects or eval" sentence to every reason regardless of whether it
 * applies (P-1/H-6). The parser's reason strings are the contract here —
 * this is pattern matching over already-exposed text, not a change to the
 * parser itself.
 *
 * `commandText` (the command line that triggered the reason, when the
 * caller has it) disambiguates the parser's single combined reason for
 * `has_dotdot_component(v) || names_dev_path(v)` — "argument has a `..`
 * component or names a path under /dev/ (only /dev/null)" — which otherwise
 * always reads as a device message even for plain `..` traversal (e.g.
 * `cat ../secret`), wrongly implying no rewrite helps.
 */
export function unanalyzableReasonCopy(reasonRaw: string, commandText?: string | null): UnanalyzableCopy {
  const reason = reasonRaw.replace(/^unanalyzable shell command:\s*/i, "").trim()
  const r = reason.toLowerCase()

  // The parser's combined `..`-or-/dev/ reason: when the triggering command
  // actually has a `..` component, the device/"never readable" message is
  // wrong — a `..` path can be rewritten as absolute.
  if (r.includes("/dev/") && !r.includes("/proc") && commandText && hasDotDotComponent(commandText)) {
    return {
      message: "Uses a `..` path component",
      hint: "Use an absolute path instead of `..` — Lupid can't follow relative traversal.",
      syntax: false,
    }
  }
  // A path that can never be read, no matter how the command is phrased.
  if (r.includes("/proc") || r.includes("/dev/") || r.includes("device")) {
    return {
      message: "Names a device or /proc path",
      hint: "This path is never readable through the shell gate — there's no rewrite that would allow it.",
      syntax: false,
    }
  }
  if (r === "flag before sub-command") {
    return {
      message: "A flag appears before the sub-command",
      hint: "Put the sub-command first — e.g. `kubectl get pods -n default`, not `kubectl -n default get pods`.",
      syntax: false,
    }
  }
  if (r.includes("tail obsolete")) {
    return {
      message: "Uses tail's old-style +N operand",
      hint: "Use `tail -n +N` instead of `tail +N`.",
      syntax: false,
    }
  }
  if (r.includes("fetches a url")) {
    return { message: "Fetches a remote URL as an argument", hint: null, syntax: false }
  }
  // R91/R96 parser reasons carry their own specific explanation (and the jq
  // one mentions `$ENV`, which must not fall into the generic "$" bucket).
  if (r.includes("jq filter reads the process environment")) {
    return {
      message: "jq filter reads the process environment (env / $ENV)",
      hint: "Reading the environment would expose the agent's secrets — there's no rewrite that allows it.",
      syntax: false,
    }
  }
  if (r.startsWith("jq ") || r.includes("reserved secrets action")) {
    return { message: capitalize(reason), hint: null, syntax: false }
  }
  // Catalog `require_why` / `why` text (e.g. "journalctl may launch a
  // pager: add --no-pager as the first argument") already carries its own
  // specific fix — show it as-is, no generic suffix.
  if (r.includes("may launch a pager") || r.includes("flag") || r.includes("operand")) {
    return { message: reason, hint: null, syntax: false }
  }
  if (SYNTAX_PATTERNS.some(p => p.test(r)) || r.includes("$")) {
    return {
      message: r.includes("$")
        ? "Uses a variable or command substitution ($…, `…`)"
        : capitalize(reason),
      hint: "Lupid can't see the expanded value — pass the literal value instead of a variable, substitution, or glob.",
      syntax: true,
    }
  }
  if (r.includes("redirect") || r.includes("fd-dup") || r.includes("fd device")) {
    return {
      message: "Uses a redirect the parser can't follow",
      hint: "Avoid redirects (>, <, 2>&1) — run the command plain and let Lupid capture its output.",
      syntax: true,
    }
  }
  if (r.includes("not valid json") || r.includes("not a json object") || r.includes("not a string") || r.includes("missing command argument")) {
    return { message: "The tool call's arguments couldn't be parsed", hint: null, syntax: false }
  }
  return { message: capitalize(reason), hint: null, syntax: false }
}

// ── Cedar allowed-commands block (mirror of endpoint_allow_commands.rs) ─────

export const ALLOWED_COMMANDS_MARKER = "// lupid:allowed-commands"

function isSafeActionChar(c: string): boolean {
  const code = c.charCodeAt(0)
  return code >= 0x21 && code <= 0x7e && c !== '"' && c !== "\\"
}

export function isSafeAction(action: string): boolean {
  return action.length > 0 && [...action].every(isSafeActionChar)
}

export function renderAllowedBlock(agentId: string, actions: string[]): string {
  let s = `${ALLOWED_COMMANDS_MARKER}\npermit(\n    principal == Agentum::Agent::"${agentId}",\n    action in [\n`
  actions.forEach((a, i) => {
    const sep = i + 1 < actions.length ? "," : ""
    s += `        Agentum::Action::"${a}"${sep}\n`
  })
  s += "    ],\n    resource\n);"
  return s
}

function markerOffsets(text: string): number[] {
  const out: number[] = []
  let from = 0
  for (;;) {
    const at = text.indexOf(ALLOWED_COMMANDS_MARKER, from)
    if (at < 0) break
    const after = at + ALLOWED_COMMANDS_MARKER.length
    const lineStart = at === 0 || text[at - 1] === "\n"
    const lineEnd = text[after] === "\n"
    if (lineStart && lineEnd) out.push(at)
    from = after
  }
  return out
}

function parseGeneratedBlock(text: string, agentId: string): { actions: string[]; len: number } | null {
  const header = `${ALLOWED_COMMANDS_MARKER}\npermit(\n    principal == Agentum::Agent::"${agentId}",\n    action in [\n`
  if (!text.startsWith(header)) return null
  const rest = text.slice(header.length)
  const actions: string[] = []
  for (const line of rest.split("\n")) {
    if (line === "    ],") break
    const prefix = '        Agentum::Action::"'
    if (!line.startsWith(prefix)) return null
    const inner = line.slice(prefix.length).replace(/,+$/, "")
    if (!inner.endsWith('"')) return null
    const id = inner.slice(0, -1)
    if (!isSafeAction(id)) return null
    actions.push(id)
  }
  if (actions.length === 0) return null
  const rendered = renderAllowedBlock(agentId, actions)
  return text.startsWith(rendered) ? { actions, len: rendered.length } : null
}

/** The first managed block for `agentId` (the one Allow merges into), if any. */
export function findAllowedBlock(
  policy: string,
  agentId: string,
): { actions: string[]; start: number; end: number } | null {
  for (const at of markerOffsets(policy)) {
    const b = parseGeneratedBlock(policy.slice(at), agentId)
    if (b) return { actions: b.actions, start: at, end: at + b.len }
  }
  return null
}

export interface AllowPreview {
  mode: "merge" | "append"
  removed: string | null
  added: string
  proposed: string
}

/**
 * Byte-order comparator — the server sorts the requested actions with Rust's
 * `Vec<String>::sort()` (lexicographic by bytes). Action ids are restricted to
 * printable ASCII (`isSafeAction`), where UTF-16 code-unit order equals byte
 * order, so a plain `<` comparison reproduces the server order exactly.
 */
export function byteOrder(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0
}

/** Preview of the server's `merge_allowed_commands(live, agent, sort(actions), true)`. */
export function previewAllow(live: string, agentId: string, requested: string[]): AllowPreview {
  const newActions = [...requested].sort(byteOrder)
  const block = findAllowedBlock(live, agentId)
  if (block) {
    const have = new Set(block.actions)
    const actions = [...block.actions, ...newActions.filter(a => !have.has(a))]
    const added = renderAllowedBlock(agentId, actions)
    return {
      mode: "merge",
      removed: live.slice(block.start, block.end),
      added,
      proposed: live.slice(0, block.start) + added + live.slice(block.end),
    }
  }
  const added = renderAllowedBlock(agentId, newActions)
  let proposed = live
  if (proposed.length > 0) {
    if (!proposed.endsWith("\n")) proposed += "\n"
    proposed += "\n"
  }
  proposed += added + "\n"
  return { mode: "append", removed: null, added, proposed }
}

/**
 * Remove `actions` from the managed block. When the block empties it is
 * dropped (plus one trailing newline and one preceding blank line, the inverse
 * of an append). `null` when there is no managed block for the agent.
 */
export function previewRemove(
  live: string,
  agentId: string,
  actions: string[],
): { removed: string; added: string | null; proposed: string } | null {
  const block = findAllowedBlock(live, agentId)
  if (!block) return null
  const drop = new Set(actions)
  const keep = block.actions.filter(a => !drop.has(a))
  const removed = live.slice(block.start, block.end)
  if (keep.length > 0) {
    const added = renderAllowedBlock(agentId, keep)
    return { removed, added, proposed: live.slice(0, block.start) + added + live.slice(block.end) }
  }
  let start = block.start
  let end = block.end
  if (live[end] === "\n") end += 1
  if (start >= 2 && live.slice(start - 2, start) === "\n\n") start -= 1
  return { removed, added: null, proposed: live.slice(0, start) + live.slice(end) }
}

/**
 * Every concrete `tool:<shell>:…` action id mentioned in a `permit` statement
 * of `policy`, outside the managed block. Best-effort text scan (no Cedar
 * parser in the browser) — used only to list hand-written grants read-only.
 */
export function handWrittenShellPermits(policy: string, agentId: string): string[] {
  const block = findAllowedBlock(policy, agentId)
  const text = block ? policy.slice(0, block.start) + policy.slice(block.end) : policy
  const noComments = text.replace(/\/\/[^\n]*/g, "")
  const out = new Set<string>()
  const stmtRe = /\b(permit|forbid)\s*\(([\s\S]*?)\)\s*(?:when|unless)?[^;]*;/g
  let m: RegExpExecArray | null
  while ((m = stmtRe.exec(noComments)) !== null) {
    if (m[1] !== "permit") continue
    const actRe = /Action::"(tool:[^"]+)"/g
    let a: RegExpExecArray | null
    while ((a = actRe.exec(m[2])) !== null) {
      const p = parseAction(a[1])
      if (p?.bin) out.add(a[1])
    }
  }
  return [...out].sort()
}

/** Every `tool:…` action id named in a `forbid` statement (best-effort text scan). */
export function forbiddenShellActions(policy: string): string[] {
  const noComments = policy.replace(/\/\/[^\n]*/g, "")
  const out = new Set<string>()
  const stmtRe = /\bforbid\s*\(([\s\S]*?)\)\s*(?:when|unless)?[^;]*;/g
  let m: RegExpExecArray | null
  while ((m = stmtRe.exec(noComments)) !== null) {
    const actRe = /Action::"(tool:[^"]+)"/g
    let a: RegExpExecArray | null
    while ((a = actRe.exec(m[1])) !== null) out.add(a[1])
  }
  return [...out].sort()
}

/** Plain-language names for the endpoint default floor codes (`context.floor`). */
const FLOOR_CODE_LABEL: Record<string, string> = {
  sensitive_path: "sensitive paths",
  inline_code: "inline code",
  output_redirect_file: "writing output to a file",
  dangerous_env: "dangerous environment variables",
  exec_path: "running a program by path",
  stdin_inherited: "reading inherited input",
  recursive_sensitive_root: "recursive reads of sensitive folders",
  pager_risk: "commands that open a pager",
  jq_hazard: "risky jq filters",
  git_output_or_extdiff: "git output files or external diff tools",
  kube_context_flag: "kubectl context switching",
  kube_credential_flag: "kubectl credential flags",
  kube_file_input: "kubectl file input",
  kube_raw: "raw kubectl API calls",
  kube_writes_local: "kubectl writing local files",
  kube_url_arg: "kubectl URL arguments",
  date_set_or_file_glob: "setting the clock or file globs",
  tail_plus: "tail +N",
  grep_long_option: "risky grep options",
}
/** Floor codes listed first in a summary — the ones most operators recognise. */
const FLOOR_CODE_PRIORITY = ["sensitive_path", "inline_code", "output_redirect_file", "dangerous_env"]

/** `kube_raw` → `raw kubectl API calls`; unknown codes read as words. */
export function floorCodeLabel(code: string): string {
  return FLOOR_CODE_LABEL[code] ?? code.replace(/_/g, " ")
}

/** One forbid statement that names shell sub-actions, read for display (UX-21). */
export interface ForbiddenShellRule {
  /** `tool:<tool>:…` ids named in the rule (base `tool:<tool>` ids excluded). */
  actions: string[]
  /** `true` when the rule has a `when` / `unless` clause — it doesn't block every match. */
  conditional: boolean
  /** Plain-language reading of the condition; `null` for an unconditional rule. */
  reason: string | null
  /** Floor codes named in `context.floor.containsAny([...])`, in policy order. */
  floorCodes: string[]
}

function forbidReason(condition: string, floorCodes: string[]): string | null {
  const c = condition.trim()
  if (c === "") return null
  if (floorCodes.length > 0) {
    const ordered = [
      ...FLOOR_CODE_PRIORITY.filter(f => floorCodes.includes(f)),
      ...floorCodes.filter(f => !FLOOR_CODE_PRIORITY.includes(f)),
    ]
    const shown = ordered.slice(0, 3).map(floorCodeLabel)
    const more = ordered.length - shown.length
    return `when a built-in safety check trips: ${shown.join(", ")}${more > 0 ? ` and ${more} more` : ""}`
  }
  if (/^unless\b/.test(c)) return "unless the rule's exception applies"
  return "when the rule's condition matches"
}

/**
 * Every `forbid` statement naming shell sub-actions, with its condition read
 * into plain language, so the UI can say WHAT is blocked and WHEN instead of
 * listing raw ids (a conditional `tool:Bash:*` forbid otherwise renders as a
 * bare "*"). Best-effort text scan, like `forbiddenShellActions`.
 */
export function forbiddenShellRules(policy: string): ForbiddenShellRule[] {
  const noComments = policy.replace(/\/\/[^\n]*/g, "")
  const out: ForbiddenShellRule[] = []
  const stmtRe = /\bforbid\s*\(([\s\S]*?)\)\s*([^;]*);/g
  let m: RegExpExecArray | null
  while ((m = stmtRe.exec(noComments)) !== null) {
    const actions: string[] = []
    const actRe = /Action::"(tool:[^"]+)"/g
    let a: RegExpExecArray | null
    while ((a = actRe.exec(m[1])) !== null) {
      if (a[1].split(":").length > 2 && !actions.includes(a[1])) actions.push(a[1])
    }
    if (actions.length === 0) continue
    const condition = m[2] ?? ""
    const floorCodes: string[] = []
    const floorMatch = /context\.floor\.contains(?:Any|All)?\s*\(\s*\[([^\]]*)\]/.exec(condition)
    if (floorMatch) {
      const codeRe = /"([^"]+)"/g
      let f: RegExpExecArray | null
      while ((f = codeRe.exec(floorMatch[1])) !== null) floorCodes.push(f[1])
    }
    out.push({
      actions,
      conditional: condition.trim() !== "",
      reason: forbidReason(condition, floorCodes),
      floorCodes,
    })
  }
  return out
}

/**
 * `true` when some allowed id and some forbidden id can match the same
 * command (equal ids, or a wildcard on either side covering the other). The
 * UI then explains that forbid always wins.
 */
export function allowForbidOverlap(allowed: string[], forbidden: string[]): boolean {
  return allowed.some(a => forbidden.some(f => actionCovers(a, f) || actionCovers(f, a)))
}

// ── Row status ───────────────────────────────────────────────────────────────

export type ObservedStatus = "allowed" | "would_block" | "blocked" | "forbidden" | "never"

/**
 * Current status of an observed row: the live verdict combined with the
 * agent's CURRENT posture (m-8) — not historical counts. Under Observe every
 * policy deny on the endpoint (R01) — default, forbid, never-allowed, any tier
 * — runs and is recorded as "would be blocked". The kill switch (a suspended or
 * deactivated agent) and an engine without a loaded policy still block; those
 * are agent / engine states, not a row status.
 * `posture` null/undefined = Enforce.
 */
export function observedStatus(
  row: ObservedCommand,
  posture?: "observe" | "enforce" | null,
): ObservedStatus {
  const v = row.current_verdict
  if (v?.decision === "allow") return "allowed"
  if (posture === "observe") return "would_block"
  if (row.hard_floor || v?.deny_kind === "hard_floor") return "never"
  if (v?.deny_kind === "forbid") return "forbidden"
  return "blocked"
}

/** Medium/High (and Unknown) need an explicit risk acknowledgement. */
export function needsRiskAck(tiers: ShellTier[]): boolean {
  return tiers.some(t => t !== "low")
}

// ── Shell catalog (Task H2: GET /api/v1/shell-catalog) ───────────────────────

export const catalogEntrySchema = z
  .object({
    action: z.string(),
    bin: z.string(),
    verb: z.string().nullable(),
    tier: tierSchema,
    catalog_tier: tierSchema,
    tier_source: z.string(),
    hard_floor: z.boolean(),
    catalogued: z.boolean(),
    rationale: z.string().nullable(),
    example_command: z.string().nullable(),
    denied_flags: z.array(z.string()).default([]),
    required_flags: z
      .array(z.object({ any_of: z.array(z.string()), why: z.string().nullable().optional() }).loose())
      .default([]),
    refuses_arguments: z.boolean().default(false),
  })
  .loose()
export type CatalogEntry = z.infer<typeof catalogEntrySchema>

export const shellCatalogSchema = z
  .object({
    catalog_version: z.string(),
    tool: z.string(),
    tools: z.array(z.string()).default([]),
    entries: z.array(catalogEntrySchema),
    bins: z
      .array(z.object({ bin: z.string(), bin_action: z.string().nullable().optional(), verbs: z.array(z.string()) }).loose())
      .default([]),
  })
  .loose()
export type ShellCatalog = z.infer<typeof shellCatalogSchema>

// ── Allow-commands dry run (Task H2) ─────────────────────────────────────────

export const allowDryRunSchema = z
  .object({
    // Task M #8: required fields mirror what the Rust
    // `AllowCommandsDryRunResponse` always serialises — a body missing any
    // of them fails to parse (⇒ "couldn't check", never a guessed routing).
    dry_run: z.literal(true),
    expected_state: z.string(),
    self_approvable: z.boolean(),
    self_approval_reason: z.string().nullable(),
    will_self_approve: z.boolean(),
    will_self_approve_blocker: z.string().nullable(),
    added_actions: z.array(z.string()),
    cedar_diff: z
      .object({
        mode: z.string(),
        base_policy_sha256: z.string(),
        proposed_policy_sha256: z.string(),
        // Present only for `merge` (the replaced marked block).
        removed: z.string().nullable().optional(),
        added: z.string(),
      })
      .loose(),
    proposed_policy: z.string(),
    policy_warnings: z.array(z.unknown()),
    catalog_version: z.string(),
  })
  .loose()
export type AllowDryRun = z.infer<typeof allowDryRunSchema>

/** 409 `{error:"stale_base", current_base_sha256}` from a pinned propose (H2 CAS). */
export const staleBaseBodySchema = z
  .object({ error: z.literal("stale_base"), current_base_sha256: z.string().optional(), message: z.string().optional() })
  .loose()

/**
 * Fingerprint of a live policy, identical to the server's `policy_fingerprint`:
 * hex SHA-256 of the UTF-8 text, or `"absent"` when there is no policy row.
 */
export async function policyFingerprint(text: string | null | undefined): Promise<string> {
  if (text == null) return "absent"
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text))
  return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, "0")).join("")
}

// ── Raw-editor safety hints (m-10, catalog-driven since H3) ──────────────────

export type ShellWarningSeverity = "notice" | "error"

export type ShellWarningKind = "wildcard" | "hard_floor" | "uncatalogued" | "catalog_unavailable"

/** One renderable draft warning, carrying its own severity and human copy. */
export interface ShellWarningItem {
  kind: ShellWarningKind
  /** `notice` = expected posture worth knowing (amber/info); `error` = a risk to fix (red). */
  severity: ShellWarningSeverity
  /** Raw action ids behind the warning (empty for `catalog_unavailable`). */
  actions: string[]
  /** Human labels for `actions`, same order. */
  labels: string[]
  /** One plain-language sentence for the warning. */
  message: string
}

/**
 * The five shell-tool umbrellas the endpoint default policy permits
 * (`agentum-policy-bundle/src/templates/endpoint_default.cedar`) so a fresh
 * endpoint keeps running every command of its shell tool.
 */
export const DEFAULT_SHELL_WILDCARDS: readonly string[] = [
  "tool:bash:*",
  "tool:Bash:*",
  "tool:shell:*",
  "tool:exec_command:*",
  "tool:run_shell_command:*",
]

export interface DraftShellWarnings {
  /** Catalog hard-floor actions named in a permit. */
  hardFloor: string[]
  /** `tool:…*` wildcards in a permit (grant every command). */
  wildcards: string[]
  /** Concrete shell sub-actions not in the catalog (treated as High, no flag checks). */
  uncatalogued: string[]
  /** The catalog couldn't be loaded — the draft could not be checked. */
  catalogUnavailable: boolean
  /** Human labels for `wildcards`, same order (never a bare `*`). */
  wildcardLabels: string[]
  /**
   * `notice` when the only wildcards are the untouched default permit (the
   * five default shell umbrellas in one unconditional permit — the product's
   * own default posture); `error` for any other wildcard; `null` when none.
   */
  wildcardSeverity: ShellWarningSeverity | null
  /** Highest severity across `items`; `null` when there is nothing to report. */
  severity: ShellWarningSeverity | null
  /** Every warning as a renderable item (render by `item.severity`). */
  items: ShellWarningItem[]
}

function sameSet(a: readonly string[], b: readonly string[]): boolean {
  const sa = new Set(a)
  const sb = new Set(b)
  return sa.size === sb.size && [...sa].every(x => sb.has(x))
}

/**
 * Permit-side risks in a raw Cedar draft, judged against the server catalog
 * (`GET /shell-catalog`). Without a catalog it never says "fine": it reports
 * `catalogUnavailable` so the UI warns. Comments are ignored; best-effort
 * text scan — the server stays authoritative.
 */
export function draftShellWarnings(policy: string, catalog: ShellCatalog | null | undefined): DraftShellWarnings {
  const noComments = policy.replace(/\/\/[^\n]*/g, "")
  const hardFloor = new Set<string>()
  const wildcards = new Set<string>()
  const uncatalogued = new Set<string>()
  const byAction = new Map((catalog?.entries ?? []).map(e => [e.action, e]))
  let anyShell = false
  // Per permit statement that grants a wildcard: all action ids it names,
  // and whether it carries a condition (UX-21 default-posture detection).
  const wildcardStmts: { ids: string[]; conditional: boolean }[] = []
  const stmtRe = /\bpermit\s*\(([\s\S]*?)\)\s*([^;]*);/g
  let m: RegExpExecArray | null
  while ((m = stmtRe.exec(noComments)) !== null) {
    const ids: string[] = []
    let stmtHasWildcard = false
    const allActRe = /Action::"([^"]+)"/g
    let any: RegExpExecArray | null
    while ((any = allActRe.exec(m[1])) !== null) ids.push(any[1])
    const actRe = /Action::"(tool:[^"]+)"/g
    let a: RegExpExecArray | null
    while ((a = actRe.exec(m[1])) !== null) {
      const id = a[1]
      if (id.includes("*")) {
        wildcards.add(id)
        stmtHasWildcard = true
        continue
      }
      const p = parseAction(id)
      if (!p?.bin) continue
      if (catalog && p.tool !== catalog.tool) continue
      anyShell = true
      const e = byAction.get(id)
      if (e?.hard_floor) hardFloor.add(id)
      else if (catalog && (!e || !e.catalogued)) uncatalogued.add(id)
    }
    if (stmtHasWildcard) wildcardStmts.push({ ids, conditional: m[2].trim() !== "" })
  }

  const wildcardList = [...wildcards].sort(byteOrder)
  const hardFloorList = [...hardFloor].sort(byteOrder)
  const uncataloguedList = [...uncatalogued].sort(byteOrder)
  const catalogUnavailable = !catalog && anyShell

  // Untouched default posture: exactly one wildcard permit, unconditional,
  // naming exactly the five default umbrellas and nothing else.
  const isDefaultPosture =
    wildcardStmts.length === 1 &&
    !wildcardStmts[0].conditional &&
    sameSet(wildcardStmts[0].ids, DEFAULT_SHELL_WILDCARDS)
  const wildcardSeverity: ShellWarningSeverity | null =
    wildcardList.length === 0 ? null : isDefaultPosture ? "notice" : "error"

  const items: ShellWarningItem[] = []
  if (wildcardSeverity) {
    const summary = summarizeWildcards(wildcardList)
    items.push({
      kind: "wildcard",
      severity: wildcardSeverity,
      actions: wildcardList,
      labels: wildcardList.map(humanAction),
      message:
        wildcardSeverity === "notice"
          ? `All shell commands are allowed (default posture): ${summary}.`
          : `A permit allows whole families of commands: ${summary}. Every command they cover runs without a per-command check.`,
    })
  }
  if (hardFloorList.length > 0) {
    items.push({
      kind: "hard_floor",
      severity: "error",
      actions: hardFloorList,
      labels: hardFloorList.map(humanAction),
      message: `Permits never-allowed commands: ${hardFloorList.map(humanAction).join(", ")}.`,
    })
  }
  if (uncataloguedList.length > 0) {
    items.push({
      kind: "uncatalogued",
      severity: "error",
      actions: uncataloguedList,
      labels: uncataloguedList.map(humanAction),
      message: `Permits commands that aren't in the catalog (treated as High risk, flags not checked): ${uncataloguedList.map(humanAction).join(", ")}.`,
    })
  }
  if (catalogUnavailable) {
    items.push({
      kind: "catalog_unavailable",
      severity: "error",
      actions: [],
      labels: [],
      message: "Couldn't load the command catalog, so the shell commands in this draft weren't checked.",
    })
  }
  const severity: ShellWarningSeverity | null =
    items.length === 0 ? null : items.some(i => i.severity === "error") ? "error" : "notice"

  return {
    hardFloor: hardFloorList,
    wildcards: wildcardList,
    uncatalogued: uncataloguedList,
    catalogUnavailable,
    wildcardLabels: wildcardList.map(humanAction),
    wildcardSeverity,
    severity,
    items,
  }
}

/**
 * Client-side helpers for the visual policy builder.
 *
 * Mirrors `crates/agentum-policy-dsl/src/compiler.rs` closely enough for:
 *  - live Cedar preview as the operator edits rules
 *  - offline decision simulation against the in-flight draft (no round-trip)
 *
 * The server is authoritative — when Apply succeeds it returns the
 * real compiled Cedar and overwrites the preview. If the client preview
 * ever drifts from server output, the server wins.
 */

import type {
  DeclarativeHttpMethod,
  DeclarativePolicySpec,
  DeclarativeRule,
  DeclarativeUserCondition,
} from "./types"

// ─── Cedar string helpers ───────────────────────────────────────────────────

const RESOURCE_WILDCARD = "*"

export function containsUnsafeChars(s: string): boolean {
  for (const ch of s) {
    const code = ch.charCodeAt(0)
    if (ch === "\"" || ch === "\\") return true
    if (code < 0x20 || code === 0x7f) return true
  }
  return false
}

function escapeCedarString(s: string): string {
  return s.replace(/\\/g, "\\\\").replace(/"/g, '\\"')
}

// ─── Method → action mapping (mirror of HttpMethod::cedar_actions) ─────────

const HTTP_ACTIONS: Record<DeclarativeHttpMethod, string[]> = {
  GET: ["http.get"],
  POST: ["http.post"],
  PUT: ["http.put"],
  DELETE: ["http.delete"],
  PATCH: ["http.patch"],
  "*": ["http.get", "http.post", "http.put", "http.delete", "http.patch"],
}

// ─── Validation ─────────────────────────────────────────────────────────────

export interface CompileIssue {
  ruleIndex: number
  message: string
}

function validateRule(rule: DeclarativeRule, idx: usize): CompileIssue | null {
  if (rule.kind === "http") {
    const host = rule.host.trim()
    if (!host) return { ruleIndex: idx, message: "http rule: host is empty" }
    if (host !== RESOURCE_WILDCARD && containsUnsafeChars(host)) {
      return { ruleIndex: idx, message: "http rule: host contains invalid characters" }
    }
    if (rule.path_like != null) {
      if (!rule.path_like) return { ruleIndex: idx, message: "http rule: path_like is empty" }
      if (containsUnsafeChars(rule.path_like)) {
        return { ruleIndex: idx, message: "http rule: path_like contains invalid characters" }
      }
    }
  } else if (rule.kind === "mcp_tool") {
    const tool = rule.tool.trim()
    if (!tool) return { ruleIndex: idx, message: "mcp rule: tool is empty" }
    if (tool !== RESOURCE_WILDCARD && containsUnsafeChars(tool)) {
      return { ruleIndex: idx, message: "mcp rule: tool contains invalid characters" }
    }
    if (rule.server != null) {
      const srv = rule.server.trim()
      if (!srv) {
        return {
          ruleIndex: idx,
          message:
            "mcp rule: server is present but empty — leave blank to match any server",
        }
      }
      if (containsUnsafeChars(srv)) {
        return { ruleIndex: idx, message: "mcp rule: server contains invalid characters" }
      }
    }
  }
  if (rule.when_user) {
    const issue = validateUserCondition(rule.when_user, idx)
    if (issue) return issue
  }
  // HITL escalation is only meaningful on a `forbid` rule — the advice fires
  // when the deny would otherwise block, escalating to a human. Mirrors the
  // backend semantics where `require_hitl` lives on a deny/forbid advice.
  if (rule.require_approval && rule.permit) {
    return {
      ruleIndex: idx,
      message: "require_approval (HITL) requires the effect to be forbid",
    }
  }
  // Capability gate — emitted as a `principal.capabilities.contains("...")`
  // when-clause. Reject unsafe characters so the assembled Cedar stays valid.
  if (rule.capability_required != null) {
    const cap = rule.capability_required.trim()
    if (cap && containsUnsafeChars(cap)) {
      return {
        ruleIndex: idx,
        message: "capability_required contains invalid characters",
      }
    }
  }
  return null
}

// eslint allows 'type usize = number' — keep for symbolism with Rust code.
type usize = number

function validateUserCondition(
  uc: DeclarativeUserCondition,
  idx: usize,
): CompileIssue | null {
  if (uc.kind === "email_like") {
    if (!uc.pattern) return { ruleIndex: idx, message: "when_user.email_like is empty" }
    if (containsUnsafeChars(uc.pattern))
      return { ruleIndex: idx, message: "when_user.email_like contains invalid characters" }
  } else if (uc.kind === "attribute_equals") {
    const key = uc.key.trim()
    if (!key) return { ruleIndex: idx, message: "when_user.attribute_equals.key is empty" }
    if (containsUnsafeChars(key))
      return { ruleIndex: idx, message: "when_user.attribute_equals.key contains invalid characters" }
    if (containsUnsafeChars(uc.value))
      return { ruleIndex: idx, message: "when_user.attribute_equals.value contains invalid characters" }
  }
  return null
}

// ─── Cedar stringifier ──────────────────────────────────────────────────────

function compileUserCondition(uc: DeclarativeUserCondition): string {
  if (uc.kind === "email_like") {
    return `context has user && context.user.email like "${escapeCedarString(uc.pattern)}"`
  }
  if (uc.kind === "attribute_equals") {
    const k = escapeCedarString(uc.key.trim())
    const v = escapeCedarString(uc.value)
    return `context has user && context.user.attributes has "${k}" && context.user.attributes["${k}"] == "${v}"`
  }
  // trust_equals
  return `context has user && context.user.trust == "${uc.trust}"`
}

function compileRule(agentId: string, rule: DeclarativeRule): string {
  const verb = rule.permit ? "permit" : "forbid"
  const whenClauses: string[] = []
  let actionLine: string
  let resourceLine: string

  if (rule.kind === "http") {
    const host = rule.host.trim()
    if (rule.path_like) {
      whenClauses.push(`context.path like "${escapeCedarString(rule.path_like)}"`)
    }
    const actions = HTTP_ACTIONS[rule.method]
    if (actions.length === 1) {
      actionLine = `  action    == Agentum::Action::"${actions[0]}",\n`
    } else {
      const list = actions.map((a) => `Agentum::Action::"${a}"`).join(", ")
      actionLine = `  action    in [${list}],\n`
    }
    resourceLine =
      host === RESOURCE_WILDCARD
        ? "  resource  is Agentum::Resource\n"
        : `  resource  == Agentum::Resource::"${escapeCedarString(host.toLowerCase())}"\n`
  } else if (rule.kind === "mcp_tool") {
    if (rule.server && rule.server.trim()) {
      whenClauses.push(
        `context.mcp_server_name == "${escapeCedarString(rule.server.trim())}"`,
      )
    }
    const tool = rule.tool.trim()
    actionLine = `  action    == Agentum::Action::"mcp.tool.call",\n`
    resourceLine =
      tool === RESOURCE_WILDCARD
        ? "  resource  is Agentum::Resource\n"
        : `  resource  == Agentum::Resource::"${escapeCedarString(tool)}"\n`
  } else {
    // all_actions
    actionLine = "  action,\n"
    resourceLine = "  resource  is Agentum::Resource\n"
  }

  if (rule.when_user) whenClauses.push(compileUserCondition(rule.when_user))

  // Capability gate — `principal.capabilities` is a Cedar `Set<String>`
  // (ADR-0015 + S3-15), so the canonical form is `.contains("cap.X")`. Bare
  // keys (e.g. `web_search`) and dotted keys both work; the registry decides
  // the exact string. `validateRule` already rejected unsafe characters.
  if (rule.capability_required != null) {
    const cap = rule.capability_required.trim()
    if (cap) {
      whenClauses.push(`principal.capabilities.contains("${escapeCedarString(cap)}")`)
    }
  }

  // HITL advice — emitted as an `@advice(...)` annotation line before the
  // effect keyword. Wire format mirrors `format_hitl_advice` at
  // `crates/agentum-policy-dsl/src/compiler.rs:476`: bare `require_hitl` or
  // `require_hitl:approvals=N,timeout=S`. Only valid on forbid rules
  // (enforced by `validateRule`).
  let advicePrefix = ""
  if (rule.require_approval) {
    const cfg = rule.approval_config
    const params: string[] = []
    if (cfg?.required_approvals != null) params.push(`approvals=${cfg.required_approvals}`)
    if (cfg?.timeout_seconds != null) params.push(`timeout=${cfg.timeout_seconds}`)
    advicePrefix =
      params.length === 0
        ? `@advice("require_hitl")\n`
        : `@advice("require_hitl:${params.join(",")}")\n`
  }

  let out = advicePrefix
  out += `${verb}(\n`
  out += `  principal == Agentum::Agent::"${escapeCedarString(agentId)}",\n`
  out += actionLine
  out += resourceLine
  out += ")"
  if (whenClauses.length > 0) {
    out += "\nwhen {\n  "
    out += whenClauses.join(" &&\n  ")
    out += "\n}"
  }
  out += ";"
  return out
}

export interface CompileResult {
  ok: boolean
  cedar: string
  issues: CompileIssue[]
}

/**
 * Compile a `DeclarativePolicySpec` to Cedar source string, matching the
 * server-side `compile()` output for the rule variants the UI supports.
 */
export function compileClientSide(spec: DeclarativePolicySpec): CompileResult {
  const issues: CompileIssue[] = []
  const agentId = spec.agent_id.trim()
  if (!agentId) {
    return { ok: false, cedar: "", issues: [{ ruleIndex: -1, message: "agent_id is empty" }] }
  }
  if (containsUnsafeChars(agentId)) {
    return { ok: false, cedar: "", issues: [{ ruleIndex: -1, message: "agent_id contains invalid characters" }] }
  }

  const forbids: string[] = []
  const permits: string[] = []

  spec.rules.forEach((rule, idx) => {
    const issue = validateRule(rule, idx)
    if (issue) {
      issues.push(issue)
      return
    }
    const compiled = compileRule(agentId, rule)
    if (rule.permit) permits.push(compiled)
    else forbids.push(compiled)
  })

  let out = forbids.join("\n\n")
  if (forbids.length > 0 && permits.length > 0) out += "\n\n"
  out += permits.join("\n\n")
  return { ok: issues.length === 0, cedar: out, issues }
}

// ─── Decision match-engine (for simulator widget) ──────────────────────────

export interface SimulateInput {
  /** Canonical action string: e.g. `http.get`, `mcp.tool.call`. */
  action: string
  /** Resource identifier — host for HTTP, tool name for MCP. */
  resource: string
  /** HTTP request path when simulating an HTTP rule (matched against `path_like`). */
  path?: string
  /** MCP server name when simulating an MCP rule. */
  mcpServer?: string
  /** Optional user binding for user-conditional rules. */
  user?: {
    email?: string
    trust?: "trusted" | "verified" | "service"
    attributes?: Record<string, string>
  }
}

export interface SimulateDecision {
  outcome: "Allow" | "Deny"
  /** Rule index (0-based) that fired, or `null` for default-deny. */
  matchedRuleIndex: number | null
  /** Plain-English reason for the dashboard UI. */
  reason: string
}

function matchGlob(pattern: string, value: string): boolean {
  // Cedar `like` uses `*` as match-any (including `/`). Turn into a regex.
  const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*")
  return new RegExp(`^${escaped}$`).test(value)
}

function userConditionMatches(
  uc: DeclarativeUserCondition,
  user: SimulateInput["user"],
): boolean {
  if (!user) return false
  if (uc.kind === "email_like") {
    if (!user.email) return false
    return matchGlob(uc.pattern, user.email)
  }
  if (uc.kind === "attribute_equals") {
    const attrs = user.attributes ?? {}
    const key = uc.key.trim()
    return Object.prototype.hasOwnProperty.call(attrs, key) && attrs[key] === uc.value
  }
  // trust_equals
  return user.trust === uc.trust
}

function ruleMatches(rule: DeclarativeRule, input: SimulateInput): boolean {
  if (rule.kind === "http") {
    const actions = HTTP_ACTIONS[rule.method]
    if (!actions.includes(input.action)) return false
    const host = rule.host.trim()
    if (host !== "*" && host.toLowerCase() !== input.resource.toLowerCase()) return false
    if (rule.path_like) {
      if (!input.path) return false
      if (!matchGlob(rule.path_like, input.path)) return false
    }
  } else if (rule.kind === "mcp_tool") {
    if (input.action !== "mcp.tool.call") return false
    const tool = rule.tool.trim()
    if (tool !== "*" && tool !== input.resource) return false
    if (rule.server && rule.server.trim()) {
      if (!input.mcpServer || rule.server.trim() !== input.mcpServer) return false
    }
  }
  // all_actions matches anything unconditionally (user condition still applies below).
  if (rule.when_user && !userConditionMatches(rule.when_user, input.user)) return false
  return true
}

/**
 * Evaluate a simulation input against a draft `DeclarativePolicySpec` using
 * Cedar's forbid-wins semantics. Returns Deny when no rule matches
 * (Cedar's default-deny), matching the server-side behaviour.
 */
export function simulateLocally(
  spec: DeclarativePolicySpec,
  input: SimulateInput,
): SimulateDecision {
  // Forbid wins: scan forbid rules first.
  for (let i = 0; i < spec.rules.length; i++) {
    const r = spec.rules[i]
    if (!r.permit && ruleMatches(r, input)) {
      // A forbid rule carrying `require_approval` is a HITL escalation, not a
      // hard deny — the simulator can't grant approval at design time, so it
      // surfaces the deny with an explanatory note rather than guessing.
      const reason = r.require_approval
        ? `forbid rule #${i + 1} matches → HITL escalation required`
        : `forbid rule #${i + 1} matches`
      return {
        outcome: "Deny",
        matchedRuleIndex: i,
        reason,
      }
    }
  }
  for (let i = 0; i < spec.rules.length; i++) {
    const r = spec.rules[i]
    if (r.permit && ruleMatches(r, input)) {
      return {
        outcome: "Allow",
        matchedRuleIndex: i,
        reason: `permit rule #${i + 1} matches`,
      }
    }
  }
  return {
    outcome: "Deny",
    matchedRuleIndex: null,
    reason: "no rule matched — default deny",
  }
}

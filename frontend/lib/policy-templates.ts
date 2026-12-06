/**
 * POLR-7 — Template-first policy authoring.
 *
 * A small, parameterized library of policy templates that compile to Cedar via
 * the EXISTING `lib/policy-dsl.ts` (`compileClientSide`). The ICP operator is
 * not a Cedar author: rather than hand-write rules (or raw Cedar), they pick a
 * template, fill a few typed parameters, and the template emits the same
 * `DeclarativeRule` shape the visual builder already understands.
 *
 * No new Cedar emission lives here — each template materialises into
 * `DeclarativeRule`s the DSL already supports (HTTP / MCP-tool / all-actions,
 * with `require_approval` + `approval_config` driving `@advice("require_hitl…")`
 * and `capability_required` driving `principal.capabilities.contains(...)`).
 *
 * Raw Cedar stays as the advanced escape hatch (the page's "Advanced: raw
 * Cedar" surface) — never removed; just demoted from the default surface.
 */

import type {
  DeclarativeHttpMethod,
  DeclarativeRule,
  DeclarativeUserTrust,
} from "./types"

/** Template parameter kinds the builder can render a typed control for. */
export type PolicyTemplateParamKind =
  | "tool" // MCP tool name (free text)
  | "capability" // capability id — rendered as the registry-backed Select
  | "trust" // user trust level — fixed enum
  | "method" // HTTP method — fixed enum
  | "approvals" // required approvals (positive integer)
  | "timeout" // HITL timeout in seconds (positive integer)

export interface PolicyTemplateParam {
  /** Stable key the template's `build` reads from `params[key]`. */
  key: string
  label: string
  kind: PolicyTemplateParamKind
  /** Placeholder / hint for the input control. */
  placeholder?: string
  /** Optional — when set, the param may be left blank (the build skips it). */
  optional?: boolean
}

/** Filled-in parameter values, keyed by `PolicyTemplateParam.key`. */
export type PolicyTemplateParams = Record<string, string>

export interface PolicyTemplate {
  id: string
  name: string
  description: string
  params: PolicyTemplateParam[]
  /**
   * Materialise the template into the declarative rules the DSL compiles.
   * Pure — no side effects, no Cedar string assembly (the DSL owns that).
   */
  build: (params: PolicyTemplateParams) => DeclarativeRule[]
}

// ─── Param coercion helpers ──────────────────────────────────────────────────

const TRUST_VALUES: readonly DeclarativeUserTrust[] = ["trusted", "verified", "service"]
const METHOD_VALUES: readonly DeclarativeHttpMethod[] = [
  "GET",
  "POST",
  "PUT",
  "DELETE",
  "PATCH",
  "*",
]

function asTrust(v: string | undefined): DeclarativeUserTrust {
  return TRUST_VALUES.includes(v as DeclarativeUserTrust)
    ? (v as DeclarativeUserTrust)
    : "verified"
}

function asMethod(v: string | undefined): DeclarativeHttpMethod {
  return METHOD_VALUES.includes(v as DeclarativeHttpMethod)
    ? (v as DeclarativeHttpMethod)
    : "*"
}

/** Parse a positive integer param; blank / non-numeric → undefined (DSL skips). */
function asPositiveInt(v: string | undefined): number | undefined {
  if (v == null) return undefined
  const trimmed = v.trim()
  if (trimmed === "") return undefined
  const n = Number(trimmed)
  if (!Number.isFinite(n) || !Number.isInteger(n) || n <= 0) return undefined
  return n
}

/**
 * Build the optional HITL `approval_config` from `approvals` / `timeout`
 * params. Returns `undefined` when neither is set so the DSL emits a bare
 * `@advice("require_hitl")` rather than `…:approvals=…`.
 */
function approvalConfig(
  params: PolicyTemplateParams,
): { required_approvals?: number; timeout_seconds?: number } | undefined {
  const required_approvals = asPositiveInt(params.approvals)
  const timeout_seconds = asPositiveInt(params.timeout)
  if (required_approvals == null && timeout_seconds == null) return undefined
  const cfg: { required_approvals?: number; timeout_seconds?: number } = {}
  if (required_approvals != null) cfg.required_approvals = required_approvals
  if (timeout_seconds != null) cfg.timeout_seconds = timeout_seconds
  return cfg
}

// ─── The starter library ─────────────────────────────────────────────────────

export const POLICY_TEMPLATES: PolicyTemplate[] = [
  {
    id: "require-hitl-tool",
    name: "Require human approval for a tool",
    description:
      "Forbid an MCP tool call and escalate to a human (HITL). Emits @advice(require_hitl…).",
    params: [
      { key: "tool", label: "Tool name", kind: "tool", placeholder: "send_email" },
      {
        key: "approvals",
        label: "Required approvals",
        kind: "approvals",
        placeholder: "1 (default)",
        optional: true,
      },
      {
        key: "timeout",
        label: "Timeout (seconds)",
        kind: "timeout",
        placeholder: "60 (default)",
        optional: true,
      },
    ],
    build: (params) => {
      const tool = (params.tool ?? "").trim()
      const rule: DeclarativeRule = {
        kind: "mcp_tool",
        permit: false,
        server: null,
        tool,
        when_user: null,
        require_approval: true,
      }
      const cfg = approvalConfig(params)
      if (cfg) rule.approval_config = cfg
      return [rule]
    },
  },
  {
    id: "allow-capability-scope",
    name: "Allow a capability for a scope",
    description:
      "Permit any action only when the agent holds a capability, optionally scoped by user trust.",
    params: [
      {
        key: "capability",
        label: "Capability",
        kind: "capability",
        placeholder: "web_search",
      },
      {
        key: "trust",
        label: "User trust (scope)",
        kind: "trust",
        placeholder: "verified",
        optional: true,
      },
    ],
    build: (params) => {
      const capability = (params.capability ?? "").trim()
      const trust = (params.trust ?? "").trim()
      const rule: DeclarativeRule = {
        kind: "all_actions",
        permit: true,
        when_user: trust ? { kind: "trust_equals", trust: asTrust(trust) } : null,
        capability_required: capability || null,
      }
      return [rule]
    },
  },
  {
    id: "deny-tool",
    name: "Deny a tool",
    description: "Forbid an MCP tool call outright (no escalation).",
    params: [
      { key: "tool", label: "Tool name", kind: "tool", placeholder: "shell.exec" },
    ],
    build: (params) => {
      const tool = (params.tool ?? "").trim()
      return [
        {
          kind: "mcp_tool",
          permit: false,
          server: null,
          tool,
          when_user: null,
        },
      ]
    },
  },
  {
    id: "forbid-action-hitl",
    name: "Forbid an action with HITL",
    description:
      "Forbid an HTTP method and escalate to a human (HITL). Emits @advice(require_hitl…).",
    params: [
      {
        key: "method",
        label: "HTTP method",
        kind: "method",
        placeholder: "* (any)",
      },
      {
        key: "approvals",
        label: "Required approvals",
        kind: "approvals",
        placeholder: "1 (default)",
        optional: true,
      },
      {
        key: "timeout",
        label: "Timeout (seconds)",
        kind: "timeout",
        placeholder: "60 (default)",
        optional: true,
      },
    ],
    build: (params) => {
      const rule: DeclarativeRule = {
        kind: "http",
        permit: false,
        method: asMethod(params.method),
        host: "*",
        path_like: null,
        when_user: null,
        require_approval: true,
      }
      const cfg = approvalConfig(params)
      if (cfg) rule.approval_config = cfg
      return [rule]
    },
  },
]

export function findTemplate(id: string): PolicyTemplate | undefined {
  return POLICY_TEMPLATES.find((t) => t.id === id)
}

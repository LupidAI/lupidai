import { MarkerType } from "@xyflow/react"
import type { Alert } from "@/lib/types"
import type { GraphNode, GraphEdge, NodeData } from "./types"

// ── Helpers ──────────────────────────────────────────────────────────────────

function makeNode(
  id: string,
  data: NodeData,
  position = { x: 0, y: 0 },
): GraphNode {
  return { id, type: data.kind, data, position }
}

// Edge color palette — keyed by semantic role
const EDGE_COLORS = {
  threat: "#be123c",   // rose-700 — strong for threat flow
  deny:   "#dc2626",   // red-600
  normal: "#3f3f46",   // zinc-700
  dashed: "#27272a",   // zinc-800
  data:   "#d97706",   // amber-600
} as const

function makeEdge(
  source: string,
  target: string,
  opts: {
    deny?: boolean
    dashed?: boolean
    label?: string
    threat?: boolean   // animated flow from threat root
    data?: boolean     // amber data flow
  } = {},
): GraphEdge {
  const color = opts.deny
    ? EDGE_COLORS.deny
    : opts.threat
      ? EDGE_COLORS.threat
      : opts.data
        ? EDGE_COLORS.data
        : opts.dashed
          ? EDGE_COLORS.dashed
          : EDGE_COLORS.normal

  return {
    id: `e-${source}-${target}`,
    source,
    target,
    type: "smoothstep",
    animated: opts.threat || opts.deny || false,
    style: {
      stroke: color,
      strokeWidth: opts.deny ? 2 : opts.threat ? 1.8 : 1.2,
      strokeDasharray: opts.dashed ? "5 4" : undefined,
      strokeLinecap: "round" as const,
      opacity: opts.dashed ? 0.5 : 0.7,
    },
    markerEnd: {
      type: MarkerType.ArrowClosed,
      color,
      width: opts.deny || opts.threat ? 14 : 12,
      height: opts.deny || opts.threat ? 14 : 12,
    },
    ...(opts.label
      ? {
          label: opts.label,
          labelStyle: {
            fill: opts.deny ? "#fca5a5" : "#71717a",
            fontSize: 9,
            fontFamily: "ui-monospace, monospace",
            fontWeight: 600,
            letterSpacing: "0.06em",
          },
          labelBgStyle: {
            fill: "#09090b",
            fillOpacity: 0.9,
            rx: 3,
            ry: 3,
          },
          labelBgPadding: [4, 3] as [number, number],
        }
      : {}),
  }
}

function str(v: unknown): string {
  if (v === null || v === undefined) return ""
  if (typeof v === "string") return v
  if (Array.isArray(v)) return v.join(", ")
  return JSON.stringify(v)
}

function truncate(s: string, n = 28): string {
  return s.length > n ? s.slice(0, n) + "\u2026" : s
}

// ── Main builder ──────────────────────────────────────────────────────────────

/**
 * Optional agent metadata fed to the agent node so the graph renderer
 * can show a brand-mark and human name alongside the agent_id.  When
 * absent, the agent node falls back to the generic geometric tile.
 */
export interface AgentMeta {
  framework?: string | null
  name?: string | null
}

export interface ProjectScope {
  wsId: string
  pId: string
}

export function buildGraphFromAlert(
  alert: Alert,
  agentMeta?: AgentMeta,
  scope?: ProjectScope,
): {
  nodes: GraphNode[]
  edges: GraphEdge[]
} {
  const nodes: GraphNode[] = []
  const edges: GraphEdge[] = []
  const consumed = new Set<string>()

  // ── Root: threat node ──────────────────────────────────────────────────────
  const threatId = "threat-root"
  nodes.push(
    makeNode(threatId, {
      kind: "threat",
      label: truncate(alert.title, 32),
      sublabel: alert.alert_type,
      severity: alert.severity,
      raw: alert,
    }),
  )

  // ── Agent node ─────────────────────────────────────────────────────────────
  const agentId = alert.agent_id ? `agent-${alert.agent_id}` : null
  if (alert.agent_id && agentId) {
    // brandHint = framework + name lowercased.  BrandIcon's resolver
    // prioritises product brands (claude-code, codex, cursor, ...)
    // over generic providers (anthropic, openai) so an agent named
    // "claude-code-cli" with framework="anthropic" resolves to the
    // Claude Code mark instead of the generic Claude flower.
    const brandHint = [agentMeta?.framework, agentMeta?.name]
      .filter(Boolean)
      .join(" ")
      .toLowerCase() || undefined

    const label = agentMeta?.name ? truncate(agentMeta.name, 22) : "Agent"

    nodes.push(
      makeNode(agentId, {
        kind: "agent",
        label,
        sublabel: alert.agent_id.slice(0, 8) + "\u2026",
        href: scope
          ? `/workspaces/${scope.wsId}/projects/${scope.pId}/agent`
          : undefined,
        raw: alert.agent_id,
        value: alert.agent_id,
        brandHint,
      }),
    )
    edges.push(makeEdge(threatId, agentId, { threat: true }))
  }

  const parentId = agentId ?? threatId

  // ── Detail field extraction by alert_type ─────────────────────────────────
  const d = alert.detail ?? {}

  function addTool(fieldKey: string, label?: string) {
    if (d[fieldKey] == null) return
    consumed.add(fieldKey)
    const val = str(d[fieldKey])
    const nid = `tool-${fieldKey}`
    nodes.push(
      makeNode(nid, {
        kind: "tool",
        label: label ?? truncate(val),
        sublabel: fieldKey,
        value: val,
        raw: d[fieldKey],
      }),
    )
    edges.push(makeEdge(parentId, nid))
  }

  function addPolicy(fieldKey: string, outcome: "allow" | "deny" | "unknown" = "deny") {
    if (d[fieldKey] == null) return
    consumed.add(fieldKey)
    const val = str(d[fieldKey])
    const nid = `policy-${fieldKey}`
    nodes.push(
      makeNode(nid, {
        kind: "policy",
        label: truncate(val),
        sublabel: fieldKey,
        outcome,
        value: val,
        raw: d[fieldKey],
      }),
    )
    const lastToolId = nodes.filter(n => n.data.kind === "tool").slice(-1)[0]?.id ?? parentId
    edges.push(makeEdge(lastToolId, nid, {
      deny: outcome === "deny",
      label: outcome === "deny" ? "DENIED" : undefined,
    }))
  }

  function addSession(fieldKey: string) {
    if (d[fieldKey] == null) return
    consumed.add(fieldKey)
    const val = str(d[fieldKey])
    const nid = `session-${fieldKey}`
    nodes.push(
      makeNode(nid, {
        kind: "session",
        label: truncate(val),
        sublabel: fieldKey,
        href: `/sessions`,
        value: val,
        raw: d[fieldKey],
      }),
    )
    edges.push(makeEdge(nid, parentId, { dashed: true }))
  }

  function addData(fieldKey: string, label?: string) {
    if (d[fieldKey] == null) return
    consumed.add(fieldKey)
    const val = str(d[fieldKey])
    const nid = `data-${fieldKey}`
    nodes.push(
      makeNode(nid, {
        kind: "data",
        label: label ?? truncate(val),
        sublabel: fieldKey,
        value: val,
        raw: d[fieldKey],
      }),
    )
    edges.push(makeEdge(parentId, nid, { data: true }))
  }

  function addContext(fieldKey: string, label?: string) {
    if (d[fieldKey] == null) return
    consumed.add(fieldKey)
    const val = str(d[fieldKey])
    const nid = `ctx-${fieldKey}`
    nodes.push(
      makeNode(nid, {
        kind: "context",
        label: label ?? truncate(fieldKey, 22),
        sublabel: truncate(val, 22),
        value: val,
        raw: d[fieldKey],
      }),
    )
    edges.push(makeEdge(parentId, nid))
  }

  // ── Per-alert_type extraction ──────────────────────────────────────────────
  switch (alert.alert_type) {
    case "prompt_injection_detected":
      consumed.add("injected_payload"); consumed.add("payload")
      if (d.injected_payload != null || d.payload != null) {
        const val = str(d.injected_payload ?? d.payload)
        const nid = "tool-injected_payload"
        nodes.push(makeNode(nid, { kind: "tool", label: "Injected Payload", sublabel: "prompt injection", value: truncate(val, 80), raw: d.injected_payload ?? d.payload }))
        edges.push(makeEdge(parentId, nid))
      }
      addTool("tool_attempted", "Tool Attempted")
      addSession("session_id")
      addPolicy("policy_id", "deny")
      addContext("confidence", "Confidence")
      break

    case "unexpected_tool_use":
      addTool("invoked_tool", "Invoked Tool")
      addTool("tool_attempted", "Attempted Tool")
      addPolicy("policy_id", "deny")
      addSession("session_id")
      if (Array.isArray(d.declared_tools)) {
        consumed.add("declared_tools")
        const tools = d.declared_tools as string[]
        const label = tools.length > 3 ? `${tools.length} declared tools` : tools.join(", ")
        const nid = "ctx-declared_tools"
        nodes.push(makeNode(nid, { kind: "context", label: "Declared Tools", sublabel: label, value: tools.join(", "), raw: tools }))
        edges.push(makeEdge(parentId, nid))
      }
      break

    case "data_exfiltration_attempt":
      if (d.secrets_accessed != null) {
        consumed.add("secrets_accessed")
        const nid = "data-secrets_accessed"
        nodes.push(makeNode(nid, { kind: "data", label: `${d.secrets_accessed} Secrets`, sublabel: "bulk access", value: str(d.secrets_accessed), raw: d.secrets_accessed }))
        edges.push(makeEdge(parentId, nid, { data: true }))
      }
      addData("pii_type", "PII Type")
      addSession("session_id")
      addContext("source_ip", "Source IP")
      addContext("threshold", "Threshold")
      break

    case "policy_violation":
      addPolicy("policy_id", "deny")
      addSession("session_id")
      if (d.budget_limit != null && d.calls_made != null) {
        consumed.add("budget_limit"); consumed.add("calls_made")
        const nid = "ctx-budget"
        nodes.push(makeNode(nid, { kind: "context", label: "Budget Exceeded", sublabel: `${d.calls_made}/${d.budget_limit} calls`, value: `${d.calls_made} calls / limit ${d.budget_limit}`, raw: { budget_limit: d.budget_limit, calls_made: d.calls_made } }))
        edges.push(makeEdge(parentId, nid))
      }
      break

    case "jailbreak_attempt":
      if (d.pattern_matched != null) {
        consumed.add("pattern_matched")
        const nid = "tool-pattern_matched"
        nodes.push(makeNode(nid, { kind: "tool", label: "Jailbreak Pattern", sublabel: str(d.pattern_matched), value: str(d.pattern_matched), raw: d.pattern_matched }))
        edges.push(makeEdge(parentId, nid))
      }
      addSession("session_id")
      addContext("model", "Model")
      addContext("confidence", "Confidence")
      break

    case "pii_detected":
      addData("pii_type", "PII Type")
      addData("masked_sample", "Masked Sample")
      addSession("session_id")
      addContext("confidence", "Confidence")
      break

    case "suspicious_tool_sequence":
      if (Array.isArray(d.sequence)) {
        consumed.add("sequence")
        const seq = d.sequence as string[]
        seq.forEach((tool, i) => {
          const nid = `tool-seq-${i}`
          nodes.push(makeNode(nid, { kind: "tool", label: tool, sublabel: `step ${i + 1}`, value: tool, raw: tool }))
          const prev = i === 0 ? parentId : `tool-seq-${i - 1}`
          edges.push(makeEdge(prev, nid))
        })
      }
      addSession("session_id")
      addContext("anomaly_score", "Anomaly Score")
      break

    case "delegation_chain_depth":
      if (Array.isArray(d.agents_in_chain)) {
        consumed.add("agents_in_chain")
        const chain = d.agents_in_chain as string[]
        const nid = "ctx-chain"
        nodes.push(makeNode(nid, { kind: "context", label: `${chain.length} Agent Chain`, sublabel: "delegation loop", value: chain.join(" \u2192 "), raw: chain }))
        edges.push(makeEdge(parentId, nid))
      }
      addContext("chain_depth", "Chain Depth")
      addContext("max_allowed", "Max Allowed")
      addSession("session_id")
      break

    default:
      // Generic: extract common known fields
      addTool("tool")
      addTool("tool_name")
      addTool("tool_attempted")
      addTool("invoked_tool")
      addPolicy("policy_id")
      addSession("session_id")
      addData("pii_type")
      addData("data_class")
      addContext("source_ip")
      addContext("model")
      addContext("confidence")
      break
  }

  // ── Remaining detail fields -> context nodes ────────────────────────────────
  for (const [key, val] of Object.entries(d)) {
    if (consumed.has(key)) continue
    if (val == null) continue
    const nid = `ctx-remaining-${key}`
    nodes.push(
      makeNode(nid, {
        kind: "context",
        label: truncate(key, 22),
        sublabel: truncate(str(val), 22),
        value: str(val),
        raw: val,
      }),
    )
    edges.push(makeEdge(parentId, nid))
  }

  return { nodes, edges }
}

import type { Node, Edge } from "@xyflow/react"

export type NodeKind =
  | "threat"    // The alert itself — always the root
  | "agent"     // The AI agent involved
  | "tool"      // A tool invocation or attempted tool
  | "policy"    // A Cedar policy (allow or deny)
  | "session"   // A session reference
  | "data"      // Data classes, secrets, PII
  | "context"   // Catch-all for other detail fields

export interface NodeData extends Record<string, unknown> {
  kind: NodeKind
  label: string
  sublabel?: string
  value?: string
  severity?: "critical" | "warning" | "info"
  outcome?: "allow" | "deny" | "unknown"
  href?: string
  icon?: string
  raw?: unknown
  /**
   * Brand-mark hint for nodes that carry an external identity
   * (currently the agent node).  Free-form string fed to BrandIcon's
   * resolver — typically the framework slug joined with the agent
   * name so CLI brands like "claude-code" or "codex" can be detected
   * from the name even when the framework reports generic
   * "anthropic" / "openai".
   */
  brandHint?: string
}

export type GraphNode = Node<NodeData>
export type GraphEdge = Edge

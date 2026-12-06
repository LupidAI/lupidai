"use client"
import { Handle, Position, type NodeProps } from "@xyflow/react"
import { cn } from "@/lib/utils"
import { BrandIcon } from "@/components/brand/brand-icon"
import { Chip } from "@/components/chip"
import type { GraphNode, NodeKind } from "./types"

// ── Per-kind visual identity ────────────────────────────────────────────────
//
// Per Lupid Maturity Addendum §2: graph-node visualization in security UIs
// drops pastel gradient backgrounds (`bg-gradient-to-b from-X-950/40
// via-X-950/20 to-X-950/5`) — those signal "graph vendor demo" rather
// than "operator analysis tool".  Each node renders as:
//   * 1px hairline border + 2px tone left-rule (encodes severity / kind)
//   * flat 4% tone tint background (no gradient, no via-stops)
//   * 6px tone dot + mono uppercase kind eyebrow inside the body
//   * label in semantic tokens (`text-foreground`), tag in muted-foreground
// No glow shadows, no scale-on-hover, no brightness-shift — those are
// graph-demo affordances that read as untrustworthy at scan distance.
//
// Severity overrides on the threat node only adjust the rule tone
// (rose/amber/sky); they don't change the surface treatment.  Policy
// outcome similarly retunes the rule but keeps the same flat surface.

interface KindStyle {
  /** 2px tone-coded left rule */
  rule: string
  /** Flat 4% tone tint */
  bg: string
  /** Tone dot inside the body eyebrow */
  dot: string
  /** Eyebrow text tone (light + dark) */
  eyebrow: string
  /** Handle color when this node has parents/children */
  handle: string
}

const KIND_STYLES: Record<NodeKind, KindStyle> = {
  threat: {
    rule: "border-l-rose-500",
    bg: "bg-rose-500/[0.04]",
    dot: "bg-rose-500",
    eyebrow: "text-rose-700 dark:text-rose-400",
    handle: "!bg-rose-500/70 !border-rose-500/50",
  },
  agent: {
    rule: "border-l-indigo-500",
    bg: "bg-indigo-500/[0.04]",
    dot: "bg-indigo-500",
    eyebrow: "text-indigo-700 dark:text-indigo-400",
    handle: "!bg-indigo-500/70 !border-indigo-500/50",
  },
  tool: {
    rule: "border-l-violet-500",
    bg: "bg-violet-500/[0.04]",
    dot: "bg-violet-500",
    eyebrow: "text-violet-700 dark:text-violet-400",
    handle: "!bg-violet-500/70 !border-violet-500/50",
  },
  policy: {
    rule: "border-l-foreground/30",
    bg: "bg-muted/30",
    dot: "bg-foreground/40",
    eyebrow: "text-muted-foreground",
    handle: "!bg-foreground/40 !border-foreground/30",
  },
  session: {
    rule: "border-l-foreground/30",
    bg: "bg-muted/25",
    dot: "bg-foreground/40",
    eyebrow: "text-muted-foreground",
    handle: "!bg-foreground/40 !border-foreground/30",
  },
  data: {
    rule: "border-l-amber-500",
    bg: "bg-amber-500/[0.04]",
    dot: "bg-amber-500",
    eyebrow: "text-amber-700 dark:text-amber-400",
    handle: "!bg-amber-500/70 !border-amber-500/50",
  },
  context: {
    rule: "border-l-muted-foreground/30",
    bg: "bg-muted/20",
    dot: "bg-muted-foreground/50",
    eyebrow: "text-fg-secondary",
    handle: "!bg-muted-foreground/50 !border-muted-foreground/30",
  },
}

// Policy nodes retune the rule + tone-dot based on outcome; the surface
// stays flat.  This separates "category color" from "outcome color"
// which the previous gradient approach conflated.
function getPolicyOverrides(outcome?: string): Partial<KindStyle> {
  if (outcome === "deny") {
    return {
      rule: "border-l-rose-500",
      bg: "bg-rose-500/[0.04]",
      dot: "bg-rose-500",
      eyebrow: "text-rose-700 dark:text-rose-400",
      handle: "!bg-rose-500/70 !border-rose-500/50",
    }
  }
  if (outcome === "allow") {
    return {
      rule: "border-l-emerald-500",
      bg: "bg-emerald-500/[0.04]",
      dot: "bg-emerald-500",
      eyebrow: "text-emerald-700 dark:text-emerald-400",
      handle: "!bg-emerald-500/70 !border-emerald-500/50",
    }
  }
  return {}
}

// Severity overrides for threat node — only retune the rule + dot,
// not the surface.  Operators reading a threat-graph at scan distance
// can read "what severity?" off the left edge alone.
function getThreatSeverityStyles(severity?: string): Partial<KindStyle> {
  if (severity === "critical") return { rule: "border-l-rose-500", dot: "bg-rose-500" }
  if (severity === "warning")  return { rule: "border-l-amber-500", dot: "bg-amber-500" }
  return { rule: "border-l-sky-500", dot: "bg-sky-500" }
}

// ── Node component ──────────────────────────────────────────────────────────

function GraphNodeBase({ data, selected }: NodeProps<GraphNode>) {
  const kind = data.kind
  const base = KIND_STYLES[kind]
  const policyOv = kind === "policy" ? getPolicyOverrides(data.outcome as string) : {}
  const threatOv = kind === "threat" ? getThreatSeverityStyles(data.severity) : {}
  const style = { ...base, ...policyOv, ...threatOv }

  const isSource = kind !== "context" && kind !== "data" && kind !== "session"
  const isTarget = kind !== "threat"
  const isMajor = kind === "threat" || kind === "agent" || kind === "tool"

  return (
    <div
      className={cn(
        "group relative flex flex-col px-3 py-2.5 border-l-2 border border-border transition-colors duration-150",
        isMajor ? "min-w-[180px] max-w-[220px]" : "min-w-[140px] max-w-[180px]",
        style.bg,
        style.rule,
        // Selected = thicker dark border instead of glow ring; hover gets
        // a subtle muted background lift, not brightness/scale chrome.
        selected
          ? "outline outline-1 outline-foreground"
          : "hover:bg-muted/40",
        "cursor-pointer select-none",
      )}
    >
      {isTarget && (
        <Handle
          type="target"
          position={Position.Top}
          className={cn("!w-2 !h-2 !rounded-full !-top-1 !border", style.handle)}
        />
      )}

      {/* Kind eyebrow — mono uppercase + 6px tone dot.  Operators read
          kind in the eyebrow row; severity / outcome lives in the rule
          + dot.  Agent nodes additionally show a brand mark when a
          `brandHint` is supplied — replaces the tone dot with the
          actual product icon (Claude Code, Codex, Cursor, OpenAI,
          Anthropic, …) so operators recognise the agent's runtime at
          scan distance. */}
      <div className="flex items-center gap-1.5 mb-1">
        {kind === "agent" && data.brandHint ? (
          <BrandIcon name={data.brandHint} size={12} className="shrink-0" />
        ) : (
          <span aria-hidden className={cn("size-1.5 rounded-full", style.dot)} />
        )}
        <span className={cn("text-eyebrow uppercase tracking-[0.04em]", style.eyebrow)}>
          {kind}
        </span>
        {kind === "policy" && data.outcome && (
          <Chip
            tone={data.outcome === "deny" ? "danger" : "ok"}
            className="ml-auto text-eyebrow px-1 py-0"
          >
            {String(data.outcome)}
          </Chip>
        )}
      </div>

      {/* Label — semantic foreground tone, no per-kind text-X-200 deep shades. */}
      <span
        className={cn(
          "font-mono leading-tight truncate text-foreground",
          isMajor ? "text-body font-semibold" : "text-body",
        )}
      >
        {data.label}
      </span>

      {data.sublabel && (
        <span className="text-meta font-mono text-muted-foreground truncate leading-tight mt-0.5">
          {data.sublabel}
        </span>
      )}

      {isSource && (
        <Handle
          type="source"
          position={Position.Bottom}
          className={cn("!w-2 !h-2 !rounded-full !-bottom-1 !border", style.handle)}
        />
      )}
    </div>
  )
}

// ── Export registry ──────────────────────────────────────────────────────────

export const nodeTypes = {
  threat:  GraphNodeBase,
  agent:   GraphNodeBase,
  tool:    GraphNodeBase,
  policy:  GraphNodeBase,
  session: GraphNodeBase,
  data:    GraphNodeBase,
  context: GraphNodeBase,
}

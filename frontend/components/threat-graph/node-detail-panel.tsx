"use client"
import { ExternalLink, X, Copy, Check } from "lucide-react"
import { cn } from "@/lib/utils"
import { useState, useCallback } from "react"
import { Chip } from "@/components/chip"
import type { GraphNode, NodeKind } from "./types"

// Per Lupid Design Playbook addendum §2: pastel gradient backgrounds
// (`bg-gradient-to-r from-X-950/30 via-X-950/10 to-transparent`) read as
// untrustworthy in dense operator UIs — they consume non-data ink with no
// information payload.  Severity / kind is now encoded as:
//   * a 2px left-rule (`border-l-2 border-[tone]-500`)
//   * a flat `bg-[tone]-500/[0.04]` tint (no gradient, no via stops)
//   * a 6px colored dot in the eyebrow row
// Hairline + flat tint + dot = the same visual hierarchy with a fraction
// of the ink, and stays legible across dark / light themes.
const KIND_PANEL: Record<NodeKind, { rule: string; bg: string; dot: string; accent: string }> = {
  threat:  { rule: "border-l-rose-500",    bg: "bg-rose-500/[0.04]",    dot: "bg-rose-500",    accent: "text-rose-700 dark:text-rose-400"       },
  agent:   { rule: "border-l-indigo-500",  bg: "bg-indigo-500/[0.04]",  dot: "bg-indigo-500",  accent: "text-indigo-700 dark:text-indigo-400"   },
  tool:    { rule: "border-l-violet-500",  bg: "bg-violet-500/[0.04]",  dot: "bg-violet-500",  accent: "text-violet-700 dark:text-violet-400"   },
  policy:  { rule: "border-l-foreground/30", bg: "bg-muted/30",          dot: "bg-foreground/40", accent: "text-muted-foreground"               },
  session: { rule: "border-l-foreground/30", bg: "bg-muted/25",          dot: "bg-foreground/40", accent: "text-muted-foreground"               },
  data:    { rule: "border-l-amber-500",   bg: "bg-amber-500/[0.04]",   dot: "bg-amber-500",   accent: "text-amber-700 dark:text-amber-400"     },
  context: { rule: "border-l-muted-foreground/30", bg: "bg-muted/20",   dot: "bg-muted-foreground/50", accent: "text-fg-secondary"       },
}

function getPolicyPanel(outcome?: string) {
  if (outcome === "deny")  return { rule: "border-l-rose-500",    bg: "bg-rose-500/[0.04]",    dot: "bg-rose-500",    accent: "text-rose-700 dark:text-rose-400"       }
  if (outcome === "allow") return { rule: "border-l-emerald-500", bg: "bg-emerald-500/[0.04]", dot: "bg-emerald-500", accent: "text-emerald-700 dark:text-emerald-400" }
  return null
}

interface NodeDetailPanelProps {
  node: GraphNode
  onClose?: () => void
}

export function NodeDetailPanel({ node, onClose }: NodeDetailPanelProps) {
  const { data } = node
  const policyOverride = data.kind === "policy" ? getPolicyPanel(data.outcome as string) : null
  const style = policyOverride ?? KIND_PANEL[data.kind] ?? KIND_PANEL.context

  const [copied, setCopied] = useState(false)
  const copyValue = useCallback(() => {
    if (!data.value) return
    navigator.clipboard.writeText(data.value).then(() => {
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    }).catch(() => {})
  }, [data.value])

  return (
    <div
      className={cn(
        "border border-l-2 border-border px-3.5 py-3 font-mono space-y-2 animate-in fade-in-0 slide-in-from-top-1 duration-150",
        style.rule, style.bg,
      )}
    >
      {/* Header — 6px tone dot + mono kind eyebrow + optional outcome chip.
          Per addendum §2: the dot encodes severity, the rule encodes
          category, and the chip carries the outcome verb when present. */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <span className="inline-flex items-center gap-1.5">
            <span aria-hidden className={cn("size-1.5 rounded-full", style.dot)} />
            <span className={cn("text-eyebrow uppercase tracking-[0.04em] font-medium", style.accent)}>
              {data.kind}
            </span>
          </span>
          {data.kind === "policy" && data.outcome && (
            <Chip
              tone={(data.outcome as string) === "deny" ? "danger" : "ok"}
              className="text-eyebrow px-1"
            >
              {String(data.outcome)}
            </Chip>
          )}
        </div>
        <div className="flex items-center gap-1.5">
          {data.value && (
            <button
              onClick={copyValue}
              className="flex items-center gap-0.5 px-1 py-0.5 text-meta text-zinc-600 hover:text-zinc-300 hover:bg-zinc-800/40 rounded transition-all"
              title="Copy value"
            >
              {copied
                ? <><Check className="h-2.5 w-2.5 text-emerald-400" /> copied</>
                : <><Copy className="h-2.5 w-2.5" /> copy</>
              }
            </button>
          )}
          {data.href && (
            <a
              href={data.href as string}
              className="flex items-center gap-0.5 px-1 py-0.5 text-meta text-zinc-600 hover:text-zinc-300 hover:bg-zinc-800/40 rounded transition-all"
            >
              <ExternalLink className="h-2.5 w-2.5" />
              open
            </a>
          )}
          {onClose && (
            <button
              onClick={onClose}
              className="p-0.5 text-zinc-700 hover:text-zinc-300 hover:bg-zinc-800/40 rounded transition-all"
            >
              <X className="h-3 w-3" />
            </button>
          )}
        </div>
      </div>

      {/* Label */}
      <p className="text-body font-semibold text-zinc-100 leading-tight">{data.label}</p>

      {/* Sublabel */}
      {data.sublabel && (
        <p className="text-meta text-zinc-500 leading-snug">{data.sublabel}</p>
      )}

      {/* Value */}
      {data.value && data.value !== data.label && data.value !== data.sublabel && (
        <div className="border-t border-zinc-800/30 pt-2 mt-1">
          <p className="text-meta text-zinc-400 break-all leading-relaxed">
            {data.value}
          </p>
        </div>
      )}
    </div>
  )
}

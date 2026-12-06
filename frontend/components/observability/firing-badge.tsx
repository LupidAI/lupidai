"use client"

import Link from "next/link"
import { AlertOctagon, AlertTriangle, Info } from "lucide-react"
import type { RecentFiring } from "@/lib/types"
import { cn } from "@/lib/utils"

const SEV_ICON = {
  critical: AlertOctagon,
  warning: AlertTriangle,
  info: Info,
} as const

const SEV_CLASS = {
  critical: "border-red-500/50 text-red-300 bg-red-950/40",
  warning: "border-amber-500/50 text-amber-300 bg-amber-950/40",
  info: "border-sky-500/50 text-sky-300 bg-sky-950/40",
} as const

interface SingleProps {
  firing: RecentFiring
  workspaceSlug: string
  firings?: never
}

interface MultiProps {
  firings: RecentFiring[]
  workspaceSlug: string
  firing?: never
}

type FiringBadgeProps = SingleProps | MultiProps

export function FiringBadge(props: FiringBadgeProps) {
  if ("firings" in props && props.firings) {
    const list = props.firings
    if (list.length === 0) return null
    if (list.length === 1) {
      return <FiringBadge firing={list[0]} workspaceSlug={props.workspaceSlug} />
    }
    // Use the highest severity in the list for visual cue
    const top = list.reduce((a, b) =>
      sevRank(b.severity) > sevRank(a.severity) ? b : a
    )
    const Icon = SEV_ICON[top.severity] ?? Info
    return (
      <span
        data-testid="firing-badge"
        data-severity={top.severity}
        className={cn(
          "inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-xs font-medium",
          SEV_CLASS[top.severity]
        )}
        title={list.map((f) => f.rule_name).join(", ")}
      >
        <Icon size={12} />
        {list.length} firings
      </span>
    )
  }
  const f = props.firing!
  const Icon = SEV_ICON[f.severity] ?? Info
  return (
    <Link
      href={`/workspaces/${props.workspaceSlug}/projects/${f.project_id}/alerts/${f.alert_id}`}
      data-testid="firing-badge"
      data-severity={f.severity}
      className={cn(
        "inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-xs font-medium hover:underline",
        SEV_CLASS[f.severity]
      )}
    >
      <Icon size={12} />
      {f.rule_name}
    </Link>
  )
}

function sevRank(s: RecentFiring["severity"]): number {
  return s === "critical" ? 3 : s === "warning" ? 2 : 1
}

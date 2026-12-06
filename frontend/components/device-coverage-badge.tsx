"use client"

/**
 * Per-device coverage badge for the `DevicesTable` row.
 *
 * PURE PROP-DRIVEN.
 *
 *   The `DevicesTable` parent calls `coverageByDevice(events)` ONCE in
 *   a `useMemo` over the project-scoped `useProjectEndpointEvents`
 *   response, and passes the resolved bucket (`DeviceCoverage |
 *   undefined`) to each row. The badge does NO data fetching of its
 *   own — no per-row `useQuery`, no per-row `useProjectEndpointEvents`.
 *   This avoids the N×N memoisation blowup risk.
 *
 * Pill priority (gap > passthrough > intercepted > none):
 *
 *   gap          rose     "⚠ gap"           — any non-zero gap dominates
 *   passthrough  amber    "passthrough"     — observed-but-not-decoded
 *   intercepted  emerald  "✓ intercepted"   — clean, full visibility
 *   none         muted    "no traffic"     — `coverage === undefined`
 *                                            (never_seen, NOT failure;
 *                                             rose is reserved for gap)
 */

import {
  AlertTriangle,
  CheckCircle2,
  CircleDashed,
  HelpCircle,
} from "lucide-react"

import { cn } from "@/lib/utils"
import type { DeviceCoverage } from "@/lib/endpoint-coverage"
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from "@/components/ui/tooltip"

export interface DeviceCoverageBadgeProps {
  /** Resolved per-device bucket, or `undefined` when this device has
   *  emitted no events in the project's audit window. */
  coverage: DeviceCoverage | undefined
}

type PillState = "gap" | "passthrough" | "intercepted" | "none"

function classify(c: DeviceCoverage | undefined): PillState {
  if (!c) return "none"
  if (c.gap > 0) return "gap"
  if (c.passthrough > 0) return "passthrough"
  if (c.intercepted > 0) return "intercepted"
  return "none"
}

const PILL_CFG: Record<
  PillState,
  {
    label: string
    className: string
    Icon: typeof CheckCircle2
  }
> = {
  gap: {
    label: "gap",
    className:
      "bg-rose-500/15 text-rose-500 border border-rose-500/30",
    Icon: AlertTriangle,
  },
  passthrough: {
    label: "passthrough",
    className:
      "bg-amber-500/15 text-amber-600 dark:text-amber-400 border border-amber-500/30",
    Icon: CircleDashed,
  },
  intercepted: {
    label: "intercepted",
    className:
      "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border border-emerald-500/30",
    Icon: CheckCircle2,
  },
  none: {
    label: "no traffic",
    className: "bg-muted/40 text-muted-foreground border border-border",
    Icon: HelpCircle,
  },
}

function tooltipBody(state: PillState, c: DeviceCoverage | undefined): string {
  if (!c) return "No endpoint events for this device in the last 24h."
  const total = c.intercepted + c.passthrough + c.gap
  switch (state) {
    case "gap":
      return `${c.gap.toLocaleString()} of ${total.toLocaleString()} events were audit gaps (lost segments). ${c.intercepted.toLocaleString()} intercepted, ${c.passthrough.toLocaleString()} passthrough.`
    case "passthrough":
      return `${c.passthrough.toLocaleString()} of ${total.toLocaleString()} events were destination-only (no body inspection). ${c.intercepted.toLocaleString()} intercepted.`
    case "intercepted":
      return `${c.intercepted.toLocaleString()} of ${total.toLocaleString()} events fully intercepted. No passthrough, no gaps.`
    case "none":
      return "No endpoint events for this device in the last 24h."
  }
}

export function DeviceCoverageBadge({ coverage }: DeviceCoverageBadgeProps) {
  const state = classify(coverage)
  const cfg = PILL_CFG[state]
  const Icon = cfg.Icon
  const body = tooltipBody(state, coverage)
  return (
    <TooltipProvider delay={150}>
      <Tooltip>
        <TooltipTrigger
          render={
            <span
              data-testid="device-coverage-badge"
              data-coverage-state={state}
              className={cn(
                "inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-meta font-semibold uppercase tracking-mono",
                cfg.className,
              )}
            >
              <Icon className="size-3" aria-hidden />
              {cfg.label}
            </span>
          }
        />
        <TooltipContent>{body}</TooltipContent>
      </Tooltip>
    </TooltipProvider>
  )
}

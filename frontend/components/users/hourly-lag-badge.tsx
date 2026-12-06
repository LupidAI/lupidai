"use client"

/**
 * HourlyLagBadge — a small "updated hourly · may lag" indicator for surfaces
 * backed by the `agent_users` lifetime aggregates (`total_requests` /
 * `total_tool_calls`).
 *
 * Those columns are filled by an HOURLY materializer pass
 * (`run_user_activity_pass`) sourcing counts from ClickHouse, so they can be
 * stale by up to an hour — and show zeros for a brand-new user until the first
 * tick — while the Sessions tab and the live cohort heatmap (ClickHouse-direct)
 * are current. Surfacing the lag honestly stops operators reading the
 * stale-looking zeros as "no activity" (finding F-12). No backend change.
 */

import { Clock } from "lucide-react"

import { cn } from "@/lib/utils"
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from "@/components/ui/tooltip"

export function HourlyLagBadge({ className }: { className?: string }) {
  return (
    <TooltipProvider delay={150}>
      <Tooltip>
        <TooltipTrigger
          render={
            <span
              data-testid="hourly-lag-badge"
              className={cn(
                "inline-flex items-center gap-1 rounded border border-amber-500/30",
                "bg-amber-500/10 px-1.5 py-0.5 text-eyebrow uppercase tracking-[0.04em]",
                "text-amber-700 dark:text-amber-400 cursor-help",
                className,
              )}
            >
              <Clock className="size-3 shrink-0" aria-hidden />
              hourly
            </span>
          }
        />
        <TooltipContent>
          Lifetime totals refresh on an hourly materializer and may lag up to an
          hour. New users can show 0 until the next tick. The Sessions tab and
          cohort heatmap are live.
        </TooltipContent>
      </Tooltip>
    </TooltipProvider>
  )
}

"use client"

/**
 * Cross-project "Critical open alerts" rail.
 *
 * Up to five rows of the workspace's newest open CRITICAL alerts (the
 * backend caps + orders by `severity_rank DESC, last_seen_at DESC`).
 * Each row links to the alert detail page at
 * `/workspaces/:ws/projects/:p/alerts/:alert_id`. Empty list renders a
 * subtle "all clear" placeholder rather than an empty box, so a healthy
 * workspace still looks intentional.
 *
 * The file / component / test-id names keep their historical "firings"
 * spelling for API continuity; UI copy says "alerts" (plan §4 glossary).
 *
 * Severity tokens are imported from `severity-styles.ts` so this rail and the
 * project Alerts page paint the same Tailwind palette.
 */
import Link from "next/link"
import { Flame } from "lucide-react"

import type { FiringSummary } from "@/lib/types"
import {
  SEVERITY_CLASSES,
  SEVERITY_LABELS,
} from "@/components/alerts/severity-styles"
import { EYEBROW_CLASS } from "@/components/page-header"
import { fmtRelative } from "@/lib/format"
import { cn } from "@/lib/utils"

export interface HotFiringsListProps {
  workspaceId: string
  firings: FiringSummary[]
}

export function HotFiringsList({ workspaceId, firings }: HotFiringsListProps) {
  return (
    <section
      data-testid="hot-firings-list"
      className="flex flex-col gap-2 rounded-lg border border-border bg-card p-4"
    >
      <div className="flex items-baseline justify-between gap-2">
        <h2 className="flex items-center gap-1.5 text-sm font-semibold text-foreground">
          <Flame className="size-3.5 text-red-500" aria-hidden />
          Critical open alerts
        </h2>
        <span className={EYEBROW_CLASS}>Newest first</span>
      </div>

      {firings.length === 0 ? (
        <p
          className="py-3 text-xs text-muted-foreground"
          data-testid="hot-firings-empty"
        >
          No open critical alerts in this workspace.
        </p>
      ) : (
        <ul className="flex flex-col divide-y divide-border/30">
          {firings.map((f) => (
            <li key={f.alert_id}>
              <Link
                href={`/workspaces/${workspaceId}/projects/${f.project_id}/alerts/${f.alert_id}`}
                data-testid={`hot-firing-row-${f.alert_id}`}
                className={cn(
                  "flex items-center gap-3 py-2 text-sm",
                  "hover:bg-accent/30 -mx-2 px-2 rounded transition-colors",
                  "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/40",
                )}
              >
                <span
                  className={cn(
                    "inline-flex shrink-0 items-center rounded px-1.5 py-0.5 text-xs font-medium",
                    SEVERITY_CLASSES[f.severity],
                  )}
                >
                  {SEVERITY_LABELS[f.severity]}
                </span>
                <span className="min-w-0 flex-1 truncate font-medium text-foreground">
                  {f.rule_name || "(unnamed rule)"}
                </span>
                <span className="hidden truncate text-xs text-muted-foreground sm:inline">
                  {f.project_name || "—"}
                </span>
                <span className="shrink-0 text-xs tabular-nums text-muted-foreground">
                  {fmtRelative(f.last_seen_at)}
                </span>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}

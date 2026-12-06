"use client"

/**
 * Live audit stream card.
 *
 * Renders the last 10 audit events for this project as a tight timeline.
 * Same source as the legacy `RecentActivityCard` (`api.audit.list({
 * project_id, limit: 10 })`) but in a denser visual: dot + event_type + id
 * + outcome + relative time. Refetches every 30s.
 *
 * Each row deep-links into the project's `/audit?event_id=<id>` page.
 */

import Link from "next/link"
import { useQuery } from "@tanstack/react-query"

import { api } from "@/lib/api"
import { cn } from "@/lib/utils"
import { classifyOutcome } from "@/lib/audit-outcome"

import { DashboardCard } from "./dashboard-card"

interface Props {
  projectId: string
  workspaceId: string
}

function formatRelative(iso: string): string {
  const ts = new Date(iso).getTime()
  if (!Number.isFinite(ts)) return iso
  const delta = Date.now() - ts
  const s = Math.max(1, Math.floor(delta / 1000))
  if (s < 60) return `${s}s ago`
  const m = Math.floor(s / 60)
  if (m < 60) return `${m}m ago`
  const h = Math.floor(m / 60)
  if (h < 24) return `${h}h ago`
  const d = Math.floor(h / 24)
  return `${d}d ago`
}

// F-14: classify through the shared canonical classifier. The amber observe
// tone is the only place that wants the `would_block` sub-signal, which post-
// canon lives in `outcome_raw` (the canonical `outcome` is `observed`). Read
// `outcome_raw` first so a would-block counterfactual keeps its amber tone;
// any other observe row also ambers.
function outcomeTone(ev: { outcome: string; outcome_raw?: string | null }): {
  dot: string
  text: string
} {
  const cls = classifyOutcome(ev.outcome)
  if (cls === "allow")
    return {
      dot: "bg-emerald-500",
      text: "text-emerald-700 dark:text-emerald-300",
    }
  // Hard enforced deny across both planes.
  if (cls === "deny" || cls === "error")
    return { dot: "bg-red-500", text: "text-red-700 dark:text-red-300" }
  // Observe-mode (incl. the `would_block` counterfactual preserved in
  // `outcome_raw`) + severity/alert rows take the amber/warning tone — a
  // governed signal, not benign, and not a hard deny.
  if (cls === "observe" || cls === "alert" || cls === "filtered")
    return { dot: "bg-amber-500", text: "text-amber-700 dark:text-amber-300" }
  // Unknown / operational-leaf / hold outcomes stay muted.
  return { dot: "bg-muted-foreground/50", text: "text-muted-foreground" }
}

export function AuditStreamCard({ projectId, workspaceId }: Props) {
  const { data, isLoading } = useQuery({
    queryKey: ["audit", "stream", workspaceId, projectId],
    queryFn: () =>
      api.audit.list(workspaceId, projectId, { limit: 10 }),
    refetchInterval: 30_000,
    staleTime: 15_000,
  })

  const events = data?.events ?? []
  const projectBase = `/workspaces/${workspaceId}/projects/${projectId}`
  const cta = (
    <Link
      href={`${projectBase}/audit`}
      data-testid="audit-stream-view-all"
      className="text-xs text-muted-foreground hover:text-foreground"
    >
      View all →
    </Link>
  )

  return (
    <DashboardCard
      title="Live audit stream"
      subtitle="Last 10 events · refreshed every 30s"
      cta={cta}
      testId="audit-stream"
    >
      {isLoading ? (
        <div className="py-3 text-sm text-muted-foreground">Loading…</div>
      ) : events.length === 0 ? (
        <div className="py-3 text-sm text-muted-foreground">
          No audit events yet.
        </div>
      ) : (
        <ul
          className="flex flex-col gap-2"
          data-testid="audit-stream-list"
        >
          {events.map((e) => {
            const tone = outcomeTone(e)
            return (
              <li
                key={e.event_id}
                data-testid="audit-stream-row"
                className="flex items-start gap-2 border-b border-border pb-2 last:border-0"
              >
                <span
                  aria-hidden
                  className={cn(
                    "mt-1.5 size-1.5 shrink-0 rounded-full",
                    tone.dot,
                  )}
                />
                <Link
                  href={`${projectBase}/audit?event_id=${e.event_id}`}
                  className="flex min-w-0 flex-1 items-baseline justify-between gap-2"
                >
                  <div className="min-w-0">
                    <div className="flex items-baseline gap-2 truncate">
                      <span className="text-xs font-medium text-foreground truncate">
                        {e.event_type}
                      </span>
                      <span className="font-mono text-meta text-fg-secondary truncate">
                        {e.event_id.slice(0, 12)}
                      </span>
                    </div>
                    <div
                      className={cn(
                        "text-meta truncate",
                        tone.text,
                      )}
                    >
                      {e.outcome || "—"}
                      {e.tool ? ` · ${e.tool}` : ""}
                    </div>
                  </div>
                  <span className="shrink-0 text-meta font-mono text-fg-secondary">
                    {formatRelative(e.ts)}
                  </span>
                </Link>
              </li>
            )
          })}
        </ul>
      )}
    </DashboardCard>
  )
}

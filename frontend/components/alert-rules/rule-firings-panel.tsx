"use client"

/**
 * Rule firing observability (Firings panel).
 *
 * Sits adjacent to the Backtest panel on the rule edit screen and
 * answers the operator's first question: *did this rule fire, how
 * often, and when last?* The summary line comes from the rule's
 * `firings` rollup (GET /alert-rules/:id); the recent list reuses the
 * existing alerts client scoped by `rule_id` (GET /alerts?rule_id=) —
 * NO new endpoint, NO parallel triage table. Each row deep-links into
 * the existing /alerts triage UI focused on this rule. Server state is
 * React Query only.
 */

import Link from "next/link"
import { useQuery } from "@tanstack/react-query"
import { Flame, ArrowRight } from "lucide-react"

import { Skeleton } from "@/components/ui/skeleton"
import { api } from "@/lib/api"
import { cn } from "@/lib/utils"
import { fmtRelative } from "@/lib/format"
import type { AlertSeverity } from "@/lib/types"

const SEV_CLS: Record<AlertSeverity, string> = {
  critical: "bg-rose-500/10 text-rose-700 dark:text-rose-400",
  warning: "bg-amber-500/10 text-amber-700 dark:text-amber-400",
  info: "bg-sky-500/10 text-sky-700 dark:text-sky-400",
}

export function RuleFiringsPanel({ ruleId, wsId, pId }: { ruleId: string; wsId: string; pId: string }) {
  // The rule object (incl. the `firings` rollup) is already fetched on
  // the edit screen under ["alert-rules", id]; reuse that exact key so
  // we share the cache entry rather than issuing a duplicate request.
  const { data: rule } = useQuery({
    queryKey: ["alert-rules", ruleId],
    queryFn: () => api.alertRules.get(ruleId),
  })

  const firings = rule?.firings

  const {
    data: alertsData,
    isLoading: alertsLoading,
  } = useQuery({
    queryKey: ["alert-rule-firings", wsId, pId, ruleId],
    queryFn: () => api.alerts.list(wsId, pId, { rule_id: ruleId, limit: 20 }),
    refetchInterval: 60_000,
  })

  const alerts = alertsData?.alerts ?? []
  const fired = (firings?.count ?? 0) > 0

  return (
    <section
      className="flex flex-col gap-3 rounded-md border border-border bg-card p-4"
      data-testid="rule-firings-panel"
    >
      <div className="flex items-center justify-between flex-wrap gap-3">
        <h2 className="text-sm font-semibold flex items-center gap-2">
          <Flame className="size-4" />
          Firings
        </h2>
        <Link
          href={`/alerts?rule=${encodeURIComponent(ruleId)}`}
          data-testid="rule-firings-view-all"
          className="inline-flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground"
        >
          View all alerts for this rule
          <ArrowRight className="size-3.5" />
        </Link>
      </div>

      <div data-testid="rule-firings-summary" className="text-sm">
        {fired ? (
          <span className="text-fg-secondary">
            Fired{" "}
            <span className="font-semibold tabular-nums">
              {firings?.count}
            </span>{" "}
            time{firings?.count === 1 ? "" : "s"} · last{" "}
            <span className="font-medium">
              {fmtRelative(firings?.last_fired_at)}
            </span>{" "}
            ·{" "}
            <span
              className={cn(
                "tabular-nums",
                (firings?.open_count ?? 0) > 0
                  ? "text-rose-700 dark:text-rose-400 font-semibold"
                  : "text-muted-foreground",
              )}
            >
              {firings?.open_count ?? 0} open
            </span>
          </span>
        ) : (
          <span className="text-muted-foreground">
            Never fired yet — this rule has not produced an alert.
          </span>
        )}
      </div>

      {fired && (
        <div
          className="rounded-md border border-border divide-y divide-border/30"
          data-testid="rule-firings-list"
        >
          {alertsLoading ? (
            <div className="p-3 space-y-2">
              {Array.from({ length: 3 }).map((_, i) => (
                <Skeleton key={i} className="h-8 w-full" />
              ))}
            </div>
          ) : alerts.length === 0 ? (
            <p className="p-3 text-meta text-fg-tertiary">
              No recent alerts in the retained window.
            </p>
          ) : (
            alerts.map((a) => (
              <Link
                key={a.alert_id}
                href={`/alerts?rule=${encodeURIComponent(ruleId)}`}
                data-testid={`rule-firing-row-${a.alert_id}`}
                className="flex items-center gap-3 px-3 py-2 hover:bg-muted/20"
              >
                <span className="font-mono text-eyebrow text-fg-secondary tabular-nums shrink-0 w-[5.5rem]">
                  {fmtRelative(a.first_seen_at ?? a.ts)}
                </span>
                <span
                  className={cn(
                    "shrink-0 inline-flex items-center px-1.5 py-0.5 rounded-sm text-eyebrow uppercase tracking-[0.04em]",
                    SEV_CLS[a.severity] ??
                      "bg-muted text-muted-foreground",
                  )}
                >
                  {a.severity}
                </span>
                <span
                  className="flex-1 min-w-0 truncate text-sm text-fg-secondary"
                  title={a.title}
                >
                  {a.title}
                </span>
                {(a.occurrence_count ?? 1) > 1 && (
                  <span
                    className="shrink-0 px-1.5 py-0.5 text-eyebrow font-mono leading-none rounded bg-muted/40 text-fg-secondary tabular-nums"
                    title={`Fired ${a.occurrence_count}×`}
                  >
                    ×{a.occurrence_count}
                  </span>
                )}
              </Link>
            ))
          )}
        </div>
      )}
    </section>
  )
}

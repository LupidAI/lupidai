"use client"
/**
 * R34 — capability toggle-history panel.
 *
 * Shows the `capability_toggle_history` rows for a `(scope, capability)` via
 * `api.capabilities.history`. Only meaningful when a scope value is selected
 * (the history table is keyed on `scope_value`); the no-scope default view
 * has no history to show.
 */
import { useQuery } from "@tanstack/react-query"

import { api } from "@/lib/api"
import { fmtDateTime } from "@/lib/format"
import { cn } from "@/lib/utils"

export interface CapabilityHistoryProps {
  tenantId: string
  agentName: string
  dimension: string
  scopeValue: string
  /** The capability whose history is shown; null = none selected. */
  capabilityId: string | null
}

export function CapabilityHistory({
  tenantId,
  agentName,
  dimension,
  scopeValue,
  capabilityId,
}: CapabilityHistoryProps): React.JSX.Element {
  const enabled = !!capabilityId && !!scopeValue
  const { data, isLoading, isError } = useQuery({
    queryKey: ["capability-history", tenantId, agentName, dimension, scopeValue, capabilityId],
    queryFn: () =>
      api.capabilities.history(tenantId, agentName, dimension, scopeValue, capabilityId as string, {
        limit: 50,
      }),
    enabled,
    retry: false,
    staleTime: 30_000,
  })

  if (!enabled) {
    return (
      <p
        data-testid="capability-history-hint"
        className="rounded-md border border-dashed border-border bg-card p-4 text-center text-xs text-muted-foreground"
      >
        Select a scope and a capability to view its toggle history.
      </p>
    )
  }

  const rows = data ?? []

  return (
    <div data-testid="capability-history" className="space-y-2">
      <span className="text-meta font-semibold uppercase tracking-mono text-fg-tertiary block">
        History · <code className="font-mono">{capabilityId}</code>
      </span>
      {isLoading ? (
        <div className="space-y-2" aria-busy="true">
          {Array.from({ length: 3 }).map((_, i) => (
            <div key={i} className="h-8 bg-muted/20 animate-pulse rounded-none" />
          ))}
        </div>
      ) : isError ? (
        <p role="alert" className="text-xs text-rose-700 dark:text-rose-300">
          Failed to load history.
        </p>
      ) : rows.length === 0 ? (
        <p
          data-testid="capability-history-empty"
          className="rounded-md border border-dashed border-border bg-card p-4 text-center text-xs text-muted-foreground"
        >
          No toggle history for this capability in this scope yet.
        </p>
      ) : (
        <div className="rounded-none border border-border overflow-hidden">
          <table className="w-full">
            <thead>
              <tr className="bg-muted/30 border-b border-border">
                <th className="text-body font-semibold uppercase tracking-mono text-fg-secondary h-9 px-3 text-left">
                  When
                </th>
                <th className="text-body font-semibold uppercase tracking-mono text-fg-secondary h-9 px-3 text-left">
                  Change
                </th>
                <th className="text-body font-semibold uppercase tracking-mono text-fg-secondary h-9 px-3 text-left">
                  By
                </th>
                <th className="text-body font-semibold uppercase tracking-mono text-fg-secondary h-9 px-3 text-left">
                  Via
                </th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr
                  key={row.id}
                  data-testid={`capability-history-row-${row.id}`}
                  className="border-b border-border/30"
                >
                  <td className="px-3 py-2 text-xs text-muted-foreground tabular-nums whitespace-nowrap">
                    {fmtDateTime(row.occurred_at)}
                  </td>
                  <td className="px-3 py-2 text-xs">
                    <span className="text-fg-tertiary">{row.from_state}</span>
                    <span className="mx-1 text-fg-tertiary">{"→"}</span>
                    <span
                      className={cn(
                        "font-medium",
                        row.to_state === "enabled"
                          ? "text-emerald-600 dark:text-emerald-400"
                          : "text-foreground",
                      )}
                    >
                      {row.to_state}
                    </span>
                  </td>
                  <td className="px-3 py-2 text-xs text-muted-foreground truncate max-w-[180px]">
                    {row.actor_id}
                    <span className="text-fg-tertiary"> · {row.actor_role}</span>
                  </td>
                  <td className="px-3 py-2 text-xs text-muted-foreground">{row.via}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}

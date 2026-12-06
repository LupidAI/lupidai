"use client"

/**
 * Tenant posture-trend card.
 *
 * Backed by the new `GET /tenant/posture/series` aggregate (one ClickHouse
 * pass across every workspace in the tenant). Replaces the old, structurally-
 * always-empty tenant TrendChart — the per-workspace posture query was gated
 * `enabled: !!workspaceId`, so at tenant scope it never fired and rendered an
 * empty flatline that misrepresented a busy tenant.
 *
 * Reuses the shared `TrendChart` (stacked / multi-line over deny · masked ·
 * hitl · anom · ok) on a real time axis spanning the whole horizon, with the
 * API's bucket width so empty stretches drop to zero. A horizon control (24h / 7d / 30d) drives the `since` param;
 * an empty window renders a real `EmptyState` rather than blank axes.
 */

import { useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { Activity } from "lucide-react"

import { api } from "@/lib/api"
import { Card, CardContent } from "@/components/ui/card"
import { EmptyState } from "@/components/empty-state"
import { TrendChart } from "@/components/observability/page/trend-chart"
import { cn } from "@/lib/utils"

export type Horizon = "24h" | "7d" | "30d"
type TrendMode = "stacked" | "multiline"

const HOUR_MS = 3_600_000

const HORIZONS: ReadonlyArray<{ value: Horizon; label: string; ms: number }> = [
  { value: "24h", label: "24h", ms: 24 * HOUR_MS },
  { value: "7d", label: "7d", ms: 7 * 24 * HOUR_MS },
  { value: "30d", label: "30d", ms: 30 * 24 * HOUR_MS },
]

/**
 * The window the series covers, `[since, until]` in epoch ms, anchored on
 * when the data was fetched. The chart's time axis spans the whole window,
 * so a quiet stretch keeps its true width and the dates line up with the
 * horizon the operator picked. Exported for unit tests.
 */
export function horizonWindow(h: Horizon, fetchedAt: number): [number, number] {
  const ms = HORIZONS.find((x) => x.value === h)?.ms ?? 7 * 24 * HOUR_MS
  return [fetchedAt - ms, fetchedAt]
}

function HorizonToggle({
  value,
  onChange,
}: {
  value: Horizon
  onChange: (h: Horizon) => void
}) {
  return (
    <div className="flex gap-1" data-testid="tenant-trend-horizon">
      {HORIZONS.map((h) => (
        <button
          key={h.value}
          type="button"
          aria-pressed={value === h.value}
          onClick={() => onChange(h.value)}
          className={cn(
            "rounded px-2 py-0.5 text-xs font-medium transition-colors",
            value === h.value
              ? "bg-primary text-primary-foreground"
              : "bg-muted text-muted-foreground hover:bg-muted/80",
          )}
          data-testid={`tenant-trend-horizon-${h.value}`}
        >
          {h.label}
        </button>
      ))}
    </div>
  )
}

export function TenantTrendCard() {
  const [since, setSince] = useState<Horizon>("7d")
  const [mode, setMode] = useState<TrendMode>("stacked")

  const { data, isLoading, isError, dataUpdatedAt } = useQuery({
    queryKey: ["posture-series", "tenant", since],
    queryFn: () => api.posture.tenantSeries(since),
    staleTime: 30_000,
    refetchInterval: 60_000,
    retry: false,
  })

  const buckets = data?.buckets ?? []
  const hasData = buckets.some(
    (b) => b.deny + (b.masked ?? 0) + b.anom + b.hitl + b.ok > 0,
  )
  const domain = dataUpdatedAt > 0 ? horizonWindow(since, dataUpdatedAt) : undefined

  return (
    <Card data-testid="tenant-trend">
      <CardContent className="space-y-2 pt-4">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">
            <Activity className="h-3 w-3" aria-hidden strokeWidth={1.75} />
            Tenant-wide · governed activity
          </div>
          <HorizonToggle value={since} onChange={setSince} />
        </div>

        {isLoading ? (
          <div
            className="h-[228px] animate-pulse rounded bg-muted/40"
            data-testid="tenant-trend-loading"
          />
        ) : isError ? (
          <EmptyState
            icon={Activity}
            eyebrow="posture trend"
            title="Couldn't load posture trend"
            description="The tenant posture series failed to load. Retry shortly."
          />
        ) : hasData ? (
          <TrendChart
            buckets={buckets}
            bucketSeconds={data?.bucket_seconds}
            domain={domain}
            mode={mode}
            onModeChange={(m) => setMode(m)}
            onBandClick={() => {
              /* tenant scope has no chip-filter surface — selection is a no-op */
            }}
          />
        ) : (
          <EmptyState
            icon={Activity}
            eyebrow="posture trend"
            title="No governed activity"
            description="No deny, masked, HITL, anomaly, or allow events were recorded across this tenant in the selected window."
          />
        )}
      </CardContent>
    </Card>
  )
}

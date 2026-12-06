"use client"

import { useQuery } from "@tanstack/react-query"
import { Skeleton } from "@/components/ui/skeleton"
import { api } from "@/lib/api"
import { fmtDateTime } from "@/lib/format"

// Per addendum §1 + R3 SummaryCell pattern: borderless cells inside a
// single bordered+divided strip, no per-cell Card chrome.  Variant
// tints are applied to the value only — the label stays neutral so
// the tinted numerals don't drown out the eyebrow.
interface MetricCellProps {
  label: string
  value: string | number
  subtitle?: string
  variant?: "default" | "success" | "danger" | "warning"
}

function MetricCell({ label, value, subtitle, variant = "default" }: MetricCellProps) {
  const valueTone =
    variant === "success" ? "text-emerald-700 dark:text-emerald-400" :
    variant === "danger"  ? "text-rose-700 dark:text-rose-400" :
    variant === "warning" ? "text-amber-700 dark:text-amber-400" :
    "text-foreground"

  return (
    <div className="px-4 py-3">
      <div className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">
        {label}
      </div>
      <div className={`mt-1 text-[22px] font-mono tabular-nums font-semibold ${valueTone}`}>
        {value}
      </div>
      {subtitle && (
        <p className="text-meta text-fg-secondary mt-0.5 truncate" title={subtitle}>
          {subtitle}
        </p>
      )}
    </div>
  )
}

export function DeliveryStatus() {
  const { data, isLoading } = useQuery({
    queryKey: ["siem-status"],
    queryFn: () => api.tenant.siem.status(),
    refetchInterval: 30_000,
  })

  if (isLoading) {
    // Shape-of-content — mirrors the actual 5-up bordered strip with
    // hairline dividers.  Each placeholder cell echoes the eyebrow + value
    // + subtitle layout, so the load-to-paint transition has zero visual
    // jump (addendum §6).
    return (
      <div className="border border-border bg-card grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 divide-x divide-y sm:divide-y-0 lg:divide-x divide-border/40" aria-busy>
        {Array.from({ length: 5 }).map((_, i) => (
          <div key={i} className="px-4 py-3 space-y-1.5">
            <Skeleton className="h-2 w-24" />
            <Skeleton className="h-6 w-16" />
            <Skeleton className="h-2 w-32" />
          </div>
        ))}
      </div>
    )
  }

  return (
    <div className="border border-border bg-card grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 divide-x divide-y sm:divide-y-0 lg:divide-x divide-border/40">
      <MetricCell
        label="sent · 24h"
        value={data?.events_sent ?? 0}
        subtitle="events delivered to SIEM"
        variant="success"
      />
      <MetricCell
        label="failed · 24h"
        value={data?.events_failed ?? 0}
        subtitle="delivery failures"
        variant={(data?.events_failed ?? 0) > 0 ? "danger" : "default"}
      />
      <MetricCell
        label="in dlq"
        value={data?.events_dlq ?? 0}
        subtitle="queued for retry"
        variant={(data?.events_dlq ?? 0) > 0 ? "warning" : "default"}
      />
      <MetricCell
        label="last success"
        value={data?.last_success_at ? fmtDateTime(data.last_success_at) : "—"}
        variant="success"
      />
      <MetricCell
        label="last error"
        value={data?.last_error ? "see details" : "—"}
        subtitle={data?.last_error ?? undefined}
        variant={data?.last_error ? "danger" : "default"}
      />
    </div>
  )
}

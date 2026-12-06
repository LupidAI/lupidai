"use client"

/**
 * Tenant risk posture card.
 *
 * Extracts the single tenant-useful sub-part of the old full-viewport
 * `<ObservabilityPage scope="tenant" />` — the `RiskHeader` band — into a
 * standalone, height-auto card. Fed by `GET /tenant/risk` (the one live
 * tenant-level risk aggregate). The previous mount dragged in an always-empty
 * posture chart, empty timeline tabs, and a `100vh` container; this is just
 * the risk signal.
 *
 * `RiskHeader` is a pure display component (band pill + non-zero count chips +
 * 24h sparkline, colored by `self.band`), reused verbatim so the workspace /
 * project observability pages and this card stay visually identical.
 */

import { useQuery } from "@tanstack/react-query"
import { ShieldAlert } from "lucide-react"

import { api } from "@/lib/api"
import { RiskHeader } from "@/components/observability/page/risk-header"

export function TenantRiskCard() {
  const { data, isLoading, isError } = useQuery({
    queryKey: ["observability", "risk", "tenant"],
    queryFn: () => api.observability.risk.tenant(),
    staleTime: 30_000,
    refetchInterval: 60_000,
    retry: false,
  })

  return (
    <section className="flex flex-col gap-2" data-testid="tenant-risk">
      <div className="flex items-center gap-1.5 text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">
        <ShieldAlert className="h-3 w-3" aria-hidden strokeWidth={1.75} />
        Risk posture · last 24h
      </div>
      {isLoading ? (
        <div
          className="h-[92px] animate-pulse rounded-lg bg-muted/40"
          data-testid="tenant-risk-loading"
        />
      ) : isError ? (
        <div
          className="rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-sm text-destructive"
          data-testid="tenant-risk-error"
        >
          Failed to load tenant risk posture.
        </div>
      ) : data?.self ? (
        <RiskHeader self={data.self} />
      ) : (
        <div className="rounded-lg border border-border bg-card p-4 text-sm text-muted-foreground">
          No risk signal for this tenant yet.
        </div>
      )}
    </section>
  )
}

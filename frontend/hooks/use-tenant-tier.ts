"use client"

/**
 * The operator's own tenant tier
 * ("free" | "starter" | "pro" | "enterprise"), sourced from the
 * operator-self-readable `GET /api/v1/tenants/:id`.
 *
 * Returns "" while loading / on error → the integration-card's
 * `tierAtLeast()` fail-opens (treats an unknown tier as sufficient), so
 * no false tier-locks appear on first paint or when the self-read gate is
 * unavailable. Tier rarely changes; cache aggressively. TanStack dedupes
 * the single query across every `<IntegrationCard>` via the shared
 * `queryKey`, so the per-card call is a no-op after the first fetch.
 */

import { useQuery } from "@tanstack/react-query"
import { useSession } from "next-auth/react"

import { api } from "@/lib/api"

export function useTenantTier(): string {
  const { data: session } = useSession()
  const tenantId = session?.user?.tenant_id
  const q = useQuery({
    queryKey: ["tenant", tenantId, "tier"],
    queryFn: () => api.tenant.get(tenantId as string),
    enabled: !!tenantId,
    staleTime: 5 * 60_000,
    gcTime: 30 * 60_000,
    retry: false,
  })
  return q.data?.tier ?? ""
}

"use client"

/**
 * MISSING-8 / UX-60 — the tenant's plan and usage card.
 *
 * Renders the caller's OWN tenant quota snapshot from `GET /api/v1/tenant/quota`
 * (NOT the SuperAdmin `/superadmin/.../limits` surface — this is the operator's
 * read-only self view). The card header carries the plan (tier) — it is shown
 * once, here, rather than in a separate "Current plan" card — and each
 * dimension (agents, team members, API keys, MCP servers) is shown as a
 * count with its limit via `formatQuota`: a missing limit is "Unlimited"
 * with no bar (never a fake partial bar).
 *
 * The quota endpoint is the single source for every count it carries (the
 * Plan page used to show a second, locally-derived agent count that
 * disagreed with it). Counts the endpoint does not carry (workspaces,
 * projects) can be passed in by the page as `extraDimensions`.
 *
 * Limits are advisory in pre-release — going over is flagged, not blocked.
 */

import type { ReactNode } from "react"
import { useQuery } from "@tanstack/react-query"

import { api } from "@/lib/api"
import type { TenantQuota, TenantQuotaLimits, TenantQuotaUsage } from "@/lib/types"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import { INTENT_STYLES } from "@/lib/status"
import { cn } from "@/lib/utils"
import { Chip } from "@/components/chip"
import { formatQuota } from "@/components/ui/stat-tile"
import { SectionCard } from "@/components/section-card"
import { Skeleton } from "@/components/ui/skeleton"

/** Test-id slugs are stable; labels follow the glossary ("Team members"). */
const DIMENSIONS: ReadonlyArray<{
  slug: string
  label: string
  usageKey: keyof TenantQuotaUsage
  limitKey: keyof TenantQuotaLimits
}> = [
  { slug: "agents", label: "Agents", usageKey: "agents", limitKey: "max_agents" },
  { slug: "operators", label: "Team members", usageKey: "operators", limitKey: "max_operators" },
  { slug: "api-keys", label: "API keys", usageKey: "api_keys", limitKey: "max_api_keys" },
  { slug: "mcp-servers", label: "MCP servers", usageKey: "mcp_servers", limitKey: "max_mcp_servers" },
]

/** A count the quota endpoint does not carry, supplied by the page. */
export interface ExtraQuotaDimension {
  /** Stable test-id slug (`tenant-quota-dim-<slug>`). */
  slug: string
  label: string
  used: number | null
  /** `null`/`undefined` means unlimited. Ignored when `limitFrom` is set. */
  limit?: number | null
  /** Read the limit from the quota response instead (e.g. `max_workspaces`). */
  limitFrom?: keyof TenantQuotaLimits
  /** Replaces the "of N" / "Unlimited" line (e.g. "Up to 5 per workspace"). */
  caption?: (quota: TenantQuota) => ReactNode
  loading?: boolean
  testId?: string
}

function capitalize(s: string): string {
  return s ? s.charAt(0).toUpperCase() + s.slice(1) : ""
}

function numericLimit(v: TenantQuotaLimits[keyof TenantQuotaLimits]): number | null {
  return typeof v === "number" ? v : null
}

/**
 * Replaces the count of one built-in dimension (keyed by its slug, e.g.
 * `operators`) with a page-supplied source, so the page can show the same
 * number the rest of the console shows for it (W6P-T2: Team members come
 * from the Team card's source, not the quota endpoint's operator records).
 */
export interface QuotaUsageOverride {
  used: number | null
  loading?: boolean
  /** Replaces the "of N" / "Unlimited" line. */
  caption?: (quota: TenantQuota) => ReactNode
}

/** "7 years" / "90 days" for an audit retention window in days. */
export function formatRetentionDays(days: number): string {
  if (days >= 365 && days % 365 === 0) {
    const y = days / 365
    return `${y} year${y === 1 ? "" : "s"}`
  }
  if (days >= 365 && Math.abs(days / 365 - Math.round(days / 365)) < 0.01) {
    const y = Math.round(days / 365)
    return `${y} year${y === 1 ? "" : "s"}`
  }
  return `${days.toLocaleString("en-US")} day${days === 1 ? "" : "s"}`
}

function QuotaRow({
  slug,
  label,
  used,
  limit,
  caption,
  loading,
  testId,
}: {
  slug: string
  label: string
  used: number | null
  limit: number | null
  caption?: ReactNode
  loading?: boolean
  testId?: string
}) {
  const q = formatQuota(used, limit)
  const overCap = !q.unlimited && used != null && limit != null && used >= limit
  const near = !overCap && q.ratio != null && q.ratio >= 0.8
  const barStyle = overCap ? INTENT_STYLES.danger.dot : near ? INTENT_STYLES.warn.dot : INTENT_STYLES.ok.dot

  return (
    <div
      className="flex flex-col gap-1.5 rounded border border-border bg-card p-3"
      data-testid={`tenant-quota-dim-${slug}`}
    >
      <div className="flex items-center justify-between gap-2" data-testid={testId}>
        <span className="text-body text-fg-secondary">{label}</span>
        {overCap ? (
          <Chip tone="danger" withDot data-testid="tenant-quota-over-cap">
            Over limit
          </Chip>
        ) : near ? (
          <Chip tone="warn" withDot>
            Near limit
          </Chip>
        ) : null}
      </div>
      {loading ? (
        <Skeleton className="h-7 w-16" />
      ) : (
        <div className="flex items-baseline gap-1.5 tabular-nums">
          <span className="text-title font-semibold text-foreground" data-testid="tenant-quota-used">
            {used == null ? "—" : used.toLocaleString("en-US")}
          </span>
          <span className="text-meta text-fg-secondary" data-testid="tenant-quota-limit">
            {caption ?? (q.unlimited ? "Unlimited" : `of ${limit?.toLocaleString("en-US")}`)}
          </span>
        </div>
      )}
      {/* Only a real limit gets a bar — an unlimited quota draws none. */}
      {!loading && q.ratio != null && (
        <div
          className="h-1.5 w-full overflow-hidden rounded-full bg-surface-2"
          aria-hidden
          data-testid="tenant-quota-bar"
        >
          <div
            className={cn("h-full rounded-full transition-all", barStyle)}
            style={{ width: `${Math.round(q.ratio * 100)}%` }}
          />
        </div>
      )}
    </div>
  )
}

export function TenantQuotaCard({
  extraDimensions = [],
  usageOverrides = {},
  footer,
  actions,
}: {
  extraDimensions?: ExtraQuotaDimension[]
  /** Page-supplied counts for built-in dimensions, keyed by slug. */
  usageOverrides?: Partial<Record<string, QuotaUsageOverride>>
  /**
   * Replaces the default footer (the plan's retention allowance). The Plan
   * page passes the tenant's actual audit lifecycle here.
   */
  footer?: ReactNode
  /** Header-right actions (e.g. a cross-link to Billing). */
  actions?: ReactNode
} = {}) {
  const { data, isLoading, error } = useQuery<TenantQuota>({
    queryKey: ["tenant", "quota"],
    queryFn: () => api.tenantQuota.get(),
    staleTime: 60_000,
    retry: false,
  })

  const retentionDays = data?.effective_limits.audit_retention_days

  return (
    <SectionCard
      testId="tenant-quota-card"
      icon={ENTITY_ICONS.billing}
      title={
        <span className="flex items-center gap-2">
          Your plan
          {data?.tier && (
            <Chip tone="info" data-testid="tenant-quota-tier">
              {capitalize(data.tier)}
            </Chip>
          )}
        </span>
      }
      description="What this tenant uses against the plan's limits."
      info="Limits aren't enforced yet: going over a limit is flagged here, not blocked."
      actions={actions}
      footer={
        footer !== undefined ? (
          footer
        ) : typeof retentionDays === "number" ? (
          <p className="text-meta text-fg-secondary" data-testid="tenant-quota-retention">
            Activity is kept for {formatRetentionDays(retentionDays)} on this plan.
          </p>
        ) : undefined
      }
    >
      {error ? (
        <p className="text-body text-destructive" data-testid="tenant-quota-error">
          Unable to load your plan&apos;s limits.
        </p>
      ) : isLoading || !data ? (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {Array.from({ length: DIMENSIONS.length + extraDimensions.length }).map((_, i) => (
            <Skeleton key={i} className="h-20 w-full" />
          ))}
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {extraDimensions.map((d) => (
            <QuotaRow
              key={d.slug}
              slug={d.slug}
              label={d.label}
              used={d.used}
              limit={d.limitFrom ? numericLimit(data.effective_limits[d.limitFrom]) : (d.limit ?? null)}
              caption={d.caption?.(data)}
              loading={d.loading}
              testId={d.testId}
            />
          ))}
          {DIMENSIONS.map((d) => {
            const override = usageOverrides[d.slug]
            return (
              <QuotaRow
                key={d.slug}
                slug={d.slug}
                label={d.label}
                used={override ? override.used : (data.usage[d.usageKey] ?? 0)}
                limit={numericLimit(data.effective_limits[d.limitKey])}
                caption={override?.caption?.(data)}
                loading={override?.loading}
              />
            )
          })}
        </div>
      )}
    </SectionCard>
  )
}

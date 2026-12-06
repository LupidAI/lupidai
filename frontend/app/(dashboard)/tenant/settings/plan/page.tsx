"use client"

/**
 * Plan & usage settings sub-page (UX-60).
 *
 * One card: the plan (tier) in its header, then every usage count against
 * its limit. Each count has exactly one source:
 *   - agents, API keys, MCP servers → `GET /api/v1/tenant/quota`
 *     (the earlier second "Usage rollup" derived an agent count from the
 *     project count, which disagreed with the quota count; it is gone);
 *   - team members → the tenant overview's Team card source (W6P-T2): the
 *     identity-provider directory (`/api/auth/users`, query key
 *     `["dashboard-users"]`), falling back to Lupid's operator records
 *     (`["tenant","operators"]`) when the directory is unreachable, and
 *     "Unavailable" when neither has anyone. The quota endpoint's `operators`
 *     count reads a different table and disagreed with the overview;
 *   - workspaces, projects → `api.workspaces.list` (the quota endpoint does
 *     not carry them).
 *
 * The footer describes the tenant's actual audit lifecycle from
 * `GET /retention/status` (searchable N days → archived M → deleted), the
 * same numbers the Retention page shows. The tier's `audit_retention_days`
 * has no operational effect today (the compliance profile sets the windows),
 * so it is only shown, labelled as the plan's allowance, when the lifecycle
 * can't be loaded.
 *
 * Plan *changes* are a v1.5 billing follow-up — this surface is read-only.
 * Metered events live on the Billing page; the two cross-link.
 */

import Link from "next/link"
import { useQuery } from "@tanstack/react-query"
import { ArrowRight } from "lucide-react"

import { api } from "@/lib/api"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import type { OperatorsResponse, RetentionStatus, TenantQuota } from "@/lib/types"
import { apiFetch } from "@/lib/utils"
import { ACCESS_DENIED_LOCAL } from "@/components/access-denied-boundary"
import { PageHeader } from "@/components/page-header"
import { Button } from "@/components/ui/button"
import {
  TenantQuotaCard,
  formatRetentionDays,
  type ExtraQuotaDimension,
  type QuotaUsageOverride,
} from "@/components/tenant/tenant-quota-card"
import type { TeamUser } from "@/components/tenant/operators-table"

const BILLING_HREF = "/tenant/billing"
const RETENTION_HREF = "/tenant/settings/retention"

/**
 * Same formatting as the Retention page's stages ("365 days", "7 years"), so
 * the two pages print identical windows.
 */
function fmtDays(days: number): string {
  if (days > 365 && days % 365 === 0) return `${days / 365} years`
  return days === 1 ? "1 day" : `${days.toLocaleString("en-US")} days`
}

function limitLine(q: TenantQuota): string {
  const max = q.effective_limits.max_operators
  return typeof max === "number" ? `of ${max.toLocaleString("en-US")}` : "Unlimited"
}

/**
 * Team members, counted exactly like the tenant overview's Team card
 * (`OperatorsTable`): active people in the identity-provider directory; when
 * that can't be read, active people in Lupid's records; with neither,
 * unavailable (never a misleading 0).
 */
function useTeamMembersOverride(): QuotaUsageOverride {
  const usersQ = useQuery({
    queryKey: ["dashboard-users"],
    queryFn: async () => {
      const json = await apiFetch<{ users: TeamUser[] }>("/api/auth/users")
      return json.users
    },
    staleTime: 30_000,
    retry: false,
  })
  const recordsQ = useQuery<OperatorsResponse>({
    queryKey: ["tenant", "operators"],
    queryFn: () => api.tenant.operators.list(),
    staleTime: 30_000,
    retry: false,
    meta: { accessDenied: ACCESS_DENIED_LOCAL },
    enabled: usersQ.isError,
  })

  if (usersQ.data) {
    return { used: usersQ.data.filter((u) => u.is_active ?? true).length }
  }
  if (usersQ.isLoading || (usersQ.isError && recordsQ.isLoading)) {
    return { used: null, loading: true }
  }
  const records = recordsQ.data?.operators ?? []
  if (records.length > 0) {
    return {
      used: records.filter((op) => op.is_active).length,
      caption: (q) => (
        <span data-testid="tenant-plan-team-source">
          {limitLine(q)} · from Lupid&apos;s records (identity provider unreachable)
        </span>
      ),
    }
  }
  return {
    used: null,
    caption: () => (
      <span data-testid="tenant-plan-team-source">Unavailable — can&apos;t reach the identity provider</span>
    ),
  }
}

function LifecycleLine({ quota }: { quota: TenantQuota | undefined }) {
  const { data, isLoading } = useQuery<RetentionStatus>({
    queryKey: ["retention", "status"],
    queryFn: () => api.retention.status(),
    staleTime: 60_000,
    retry: false,
    meta: { accessDenied: ACCESS_DENIED_LOCAL },
  })
  const link = (
    <Link
      href={RETENTION_HREF}
      className="font-medium text-primary hover:underline"
      data-testid="tenant-plan-retention-link"
    >
      Audit retention
    </Link>
  )
  if (isLoading) return null
  if (data) {
    const total = data.effective_hot_days + data.effective_cold_days
    return (
      <p className="text-meta text-fg-secondary" data-testid="tenant-quota-retention">
        Audit events stay searchable for {fmtDays(data.effective_hot_days)}, are then archived
        for {fmtDays(data.effective_cold_days)}, and are deleted after {fmtDays(total)}. Your
        compliance profile sets these windows — see {link}.
      </p>
    )
  }
  const allowance = quota?.effective_limits.audit_retention_days
  return (
    <p className="text-meta text-fg-secondary" data-testid="tenant-quota-retention">
      {typeof allowance === "number"
        ? `This plan allows up to ${formatRetentionDays(allowance)} of audit history. `
        : null}
      Your compliance profile sets how long events stay searchable and archived — see {link}.
    </p>
  )
}

export default function TenantSettingsPlanPage() {
  // Workspace + project counts are snapshots computed from the workspaces
  // list (`/tenant/usage` is a time-series over usage events and 400s
  // without `from`/`to`). Agents are NOT derived here — the quota endpoint
  // is the one agent count.
  const { data, isLoading, error } = useQuery({
    queryKey: ["tenant", "workspace-project-counts"],
    queryFn: async () => {
      const ws = await api.workspaces.list({ include: "all" })
      const workspaces = ws.workspaces ?? []
      return {
        workspace_count: workspaces.length,
        project_count: workspaces.reduce((s, w) => s + (w.project_count ?? 0), 0),
      }
    },
    staleTime: 60_000,
  })

  const extra: ExtraQuotaDimension[] = [
    {
      slug: "workspaces",
      label: "Workspaces",
      used: error ? null : (data?.workspace_count ?? null),
      limitFrom: "max_workspaces",
      loading: isLoading,
      testId: "tenant-plan-usage-workspace_count",
    },
    {
      slug: "projects",
      label: "Projects",
      used: error ? null : (data?.project_count ?? null),
      limit: null,
      caption: (q) => {
        const per = q.effective_limits.max_projects_per_workspace
        return typeof per === "number"
          ? `Up to ${per.toLocaleString("en-US")} per workspace`
          : "Unlimited"
      },
      loading: isLoading,
      testId: "tenant-plan-usage-project_count",
    },
  ]

  const teamMembers = useTeamMembersOverride()
  // Shares the card's cache entry; only read here for the fallback footer.
  const quotaQ = useQuery<TenantQuota>({
    queryKey: ["tenant", "quota"],
    queryFn: () => api.tenantQuota.get(),
    staleTime: 60_000,
    retry: false,
  })

  return (
    <div className="flex flex-col gap-6" data-testid="tenant-settings-plan">
      <PageHeader
        icon={ENTITY_ICONS.billing}
        eyebrow="Tenant admin"
        title="Plan & usage"
        description="Your plan, its limits, and what this tenant uses today."
        secondaryActions={
          <Button
            variant="outline"
            size="sm"
            nativeButton={false}
            render={<Link href={BILLING_HREF} />}
            data-testid="tenant-plan-billing-link"
          >
            Metered events
            <ArrowRight className="size-3.5" aria-hidden />
          </Button>
        }
        testId="tenant-plan-header"
      />

      {error && (
        <p className="text-body text-destructive" data-testid="tenant-plan-usage-error">
          Unable to load workspace and project counts.
        </p>
      )}

      <TenantQuotaCard
        extraDimensions={extra}
        usageOverrides={{ operators: teamMembers }}
        footer={<LifecycleLine quota={quotaQ.data} />}
      />
    </div>
  )
}

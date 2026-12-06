"use client"
/**
 * Per-customer drilldown route.
 *
 * URL: `/workspaces/[ws]/projects/[p]/agent/customers/[scope_value]`.
 * `scope_value` is URL-encoded (operator-curated values can contain `/`,
 * spaces, unicode). We resolve the agent's `scoping_dimension` via the
 * live schema and use it as the forced predicate `dim_<scoping_dim>=<value>`
 * across all the sub-tabs (sessions, audit, alerts, tool usage).
 *
 * UX-53 (W5-T7): the header leads with the customer's name and a lock chip
 * in the dimension's human label ("Account: Acme Corp") instead of the raw
 * `dim_x = v` predicate; the raw value sits in a copy chip. The four
 * per-customer controls (classification, posture, DLP, policy) moved out
 * of the header into an "Overrides" card that shows, per setting, this
 * customer's value next to the inherited default, with the existing
 * popovers as the Edit buttons.
 *
 * The "forced predicate" rides on top of the operator's chip filter via
 * the `forcedFilters` prop on `<EventExplorer>` (audit sub-tab) and via
 * local `buildChipPredicate`-shaped chips for the sessions + alerts
 * sub-tabs (which don't yet have extracted shell components).
 *
 * Tool-usage sub-tab is backed by `CustomerToolUsageList` — a live
 * `useQuery` over `api.audit.customerTools` (per-tool aggregation with the
 * forced dim predicate pushed down to ClickHouse).
 */
import { useEffect, useMemo, useState, type ReactNode } from "react"
import { useQuery } from "@tanstack/react-query"
import Link from "next/link"
import { ArrowLeft, FileCog, Lock } from "lucide-react"

import { EventExplorer } from "@/components/events/event-explorer"
import { type Chip as DimensionChip } from "@/components/audit/dimension-filter"
import { useProjectContext } from "@/contexts/project-context"
import { useWorkspaceContext } from "@/contexts/workspace-context"
import { useProjectBasePath } from "@/lib/project-path"
import { useEffectiveActions } from "@/hooks/use-effective-actions"
import {
  displayNameOf,
  readMetaString,
  customerDimensionLabel,
} from "@/components/agent/customers-tab"
import { CustomerClassifyControl } from "@/components/agent/customer-classify-control"
import { CustomerPostureControl } from "@/components/agent/customer-posture-control"
import { DlpConfigControl } from "@/components/agent/dlp-config-control"
import { McpScopeAllowlistPanel } from "@/components/agent/mcp-scope-allowlist-panel"
import { useAuth } from "@/hooks/use-auth"
import { TierChip } from "@/components/users/tier-chip"
import { PageHeader } from "@/components/page-header"
import { SectionCard } from "@/components/section-card"
import { EmptyState } from "@/components/empty-state"
import { CopyValueButton } from "@/components/ui/key-value-list"
import { StatusBadge } from "@/components/ui/status-badge"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { Button } from "@/components/ui/button"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import { describeRequired } from "@/components/access-denied-panel"
import { sentenceCase } from "@/lib/humanize"

import { api } from "@/lib/api"
import type {
  Agent,
  Alert,
  AgentUser,
  ScopeEntry,
} from "@/lib/types"
import { fmtDateTime, fmtRelative } from "@/lib/format"
import { cn } from "@/lib/utils"

type SubTab = "users" | "sessions" | "audit" | "alerts" | "tools" | "mcp"
const VALID_SUB_TABS: readonly SubTab[] = [
  "users",
  "sessions",
  "audit",
  "alerts",
  "tools",
  "mcp",
] as const

interface PageParams {
  ws: string
  p: string
  scope_value: string
}

export default function CustomerDrilldownPage({
  params,
}: {
  params: Promise<PageParams>
}): React.JSX.Element | null {
  // Resolve the route params via useEffect/useState to keep the page
  // testable without a Suspense wrapper — matches the pattern used by
  // `alerts/[firing_id]/page.tsx`.
  const [resolved, setResolved] = useState<PageParams | null>(null)
  useEffect(() => {
    let cancelled = false
    params.then((p) => {
      if (!cancelled) setResolved(p)
    })
    return () => {
      cancelled = true
    }
  }, [params])
  if (!resolved) return null
  // URL params arrive URL-encoded — decode for display + downstream
  // predicate value comparison (the backend stores the raw form).
  return <CustomerDrilldownInner rawScopeValue={resolved.scope_value} />
}

function CustomerDrilldownInner({
  rawScopeValue,
}: {
  rawScopeValue: string
}): React.JSX.Element {
  const scopeValue = useMemo(() => {
    try {
      return decodeURIComponent(rawScopeValue)
    } catch {
      return rawScopeValue
    }
  }, [rawScopeValue])

  const { project } = useProjectContext()
  const { workspace } = useWorkspaceContext()
  const base = useProjectBasePath()
  const agentId = project.agent_id ?? ""

  // RBAC gate — same `ProjectScopesRead` check the tab strip uses. If an
  // operator deep-links to this URL without the action, render the
  // access-denied state instead of the drilldown. Defence-in-depth: the
  // backend already 403s on /scopes; this just avoids a confusing empty page.
  const { actions: effectiveActions, isLoading: actionsLoading } =
    useEffectiveActions({ kind: "project", id: project.project_id })
  const canReadScopes = effectiveActions?.has("ProjectScopesRead") ?? false

  // Resolve the agent's scoping dimension. 404 (no schema declared) →
  // we render an explanatory banner instead of crashing.
  const schemaQ = useQuery({
    queryKey: ["schema", "dimensions", "agent", agentId || null],
    queryFn: () => api.agents.schema(agentId),
    enabled: !!agentId,
    retry: false,
    staleTime: 5 * 60_000,
  })
  const scopingDimension: string | undefined =
    schemaQ.data?.scoping_dimension ??
    schemaQ.data?.definition?.scoping_dimension ??
    undefined

  // Tenant identity-model labels ("Merchant" / "Merchants"); same key as the
  // agent page's Customers tab so the cache is shared.
  const identityQ = useQuery({
    queryKey: ["agents", agentId, "identity-model"],
    queryFn: () => api.agents.identityModel(agentId),
    enabled: !!agentId,
    staleTime: 30_000,
    retry: false,
  })
  const singularLabel =
    identityQ.data?.label?.trim() ||
    (scopingDimension ? customerDimensionLabel(scopingDimension) : "") ||
    "Customer"
  const pluralLabel = identityQ.data?.label_plural?.trim() || "Customers"

  // Locate the scope_index row to render the header (display_name,
  // first/last seen, event_count). Empty result means the populator
  // hasn't seen this value yet OR an operator deep-linked a typo —
  // either way we degrade to a minimal header.
  const scopeListQ = useQuery({
    queryKey: ["agents", agentId, "scopes", scopingDimension ?? null],
    queryFn: () =>
      api.agents.scopes(agentId, scopingDimension ?? "", { limit: 500 }),
    enabled: !!agentId && !!scopingDimension,
    retry: false,
    staleTime: 60_000,
  })
  const scopeEntry: ScopeEntry | undefined = useMemo(() => {
    return scopeListQ.data?.entries.find((e) => e.value === scopeValue)
  }, [scopeListQ.data, scopeValue])

  // Forced chip — page-level predicate that locks the drilldown to the
  // customer's slice of the agent's data. Empty until the schema
  // resolves; when empty the predicate is a no-op (operator sees
  // unfiltered data, which the schema-loading skeleton below hides).
  const forcedChips = useMemo<DimensionChip[]>(() => {
    if (!scopingDimension) return []
    return [
      {
        kind: "bound",
        key: `dim_${scopingDimension}`,
        values: [scopeValue],
      },
    ]
  }, [scopingDimension, scopeValue])

  const [activeSubTab, setActiveSubTab] = useState<SubTab>("sessions")

  const displayName = scopeEntry
    ? displayNameOf(scopeEntry)
    : scopeValue
  const ownerEmail = readMetaString(scopeEntry?.metadata, "owner_email")

  const customersHref = `${base}/agent?tab=customers`

  if (!actionsLoading && !canReadScopes) {
    return (
      <div
        className="space-y-4"
        data-testid="customer-drilldown-access-denied"
      >
        <Link
          href={customersHref}
          className="inline-flex items-center gap-1.5 text-meta text-fg-secondary hover:text-foreground"
        >
          <ArrowLeft className="size-3.5" aria-hidden />
          Back
        </Link>
        <div className="rounded-lg border border-border">
          <EmptyState
            icon={Lock}
            tone="locked"
            variant="panel"
            title={`You can't view ${singularLabel.toLowerCase()} details for this project`}
            description={`${describeRequired("ProjectScopesRead") ?? "This needs permission to read customer details."} Ask a project admin to grant it.`}
          />
        </div>
      </div>
    )
  }

  return (
    <div
      className="space-y-5"
      data-testid="customer-drilldown-page"
    >
      <div>
        <Link
          href={customersHref}
          data-testid="customer-drilldown-back"
          className="inline-flex items-center gap-1.5 text-meta text-fg-secondary hover:text-foreground"
        >
          <ArrowLeft className="size-3.5" aria-hidden />
          Back to {pluralLabel}
        </Link>
      </div>

      <div data-testid="customer-drilldown-header" className="space-y-4">
        <PageHeader
          icon={ENTITY_ICONS.end_user}
          testId="customer-drilldown-page-header"
          title={<span data-testid="customer-drilldown-name">{displayName}</span>}
          status={
            scopingDimension ? (
              <span
                className="inline-flex items-center gap-1 rounded-full border border-border bg-surface-2 px-2 py-0.5 text-meta font-medium text-fg-secondary"
                data-testid="customer-drilldown-locked-chip"
                title={`Every tab on this page shows only this ${singularLabel.toLowerCase()}'s data`}
              >
                <Lock className="size-3" aria-hidden />
                {singularLabel}: {displayName}
              </span>
            ) : undefined
          }
          meta={
            <>
              <span
                className="inline-flex items-center gap-1 rounded-md border border-border bg-surface-2 pl-2 pr-0.5"
                data-testid="customer-drilldown-scope-value"
              >
                <code className="font-mono text-meta text-fg-secondary">{scopeValue}</code>
                <CopyValueButton
                  value={scopeValue}
                  label={`Copy ${singularLabel.toLowerCase()} ID`}
                  className="size-5"
                  testId="customer-drilldown-scope-value-copy"
                />
              </span>
              {ownerEmail && (
                <span>
                  Owner <span className="text-foreground">{ownerEmail}</span>
                </span>
              )}
            </>
          }
        />

        <div className="grid grid-cols-3 gap-4 border-t border-border pt-3">
          <Stat
            label="First seen"
            value={
              scopeEntry?.first_seen_at
                ? fmtDateTime(scopeEntry.first_seen_at)
                : "—"
            }
            data-testid="customer-drilldown-first-seen"
          />
          <Stat
            label="Last seen"
            value={
              scopeEntry?.last_seen_at
                ? fmtRelative(scopeEntry.last_seen_at)
                : "—"
            }
            data-testid="customer-drilldown-last-seen"
          />
          <Stat
            label="Events"
            value={
              scopeEntry
                ? scopeEntry.event_count.toLocaleString()
                : "—"
            }
            data-testid="customer-drilldown-event-count"
          />
        </div>
      </div>

      {scopingDimension && agentId && (
        <CustomerOverridesCard
          tenantId={project.tenant_id}
          workspaceId={workspace.workspace_id}
          projectId={project.project_id}
          agentId={agentId}
          dimension={scopingDimension}
          scopeValue={scopeValue}
          scopeEntry={scopeEntry}
          singularLabel={singularLabel}
          policiesHref={`${base}/policies?customer_id=${encodeURIComponent(scopeValue)}`}
        />
      )}

      {/* Sub-tab strip */}
      <div
        role="tablist"
        className="flex gap-6 border-b border-border"
        data-testid="customer-drilldown-tabs"
      >
        {(
          [
            { key: "users", label: "Users" },
            { key: "sessions", label: "Sessions" },
            { key: "audit", label: "Activity" },
            { key: "alerts", label: "Alerts" },
            { key: "tools", label: "Tool usage" },
            { key: "mcp", label: "MCP" },
          ] as const
        ).map((tab) => (
          <button
            key={tab.key}
            role="tab"
            aria-selected={activeSubTab === tab.key}
            onClick={() => setActiveSubTab(tab.key)}
            data-testid={`customer-drilldown-tab-${tab.key}`}
            className={cn(
              "py-2 -mb-px text-body font-medium border-b-2 transition-colors",
              activeSubTab === tab.key
                ? "border-foreground text-foreground"
                : "border-transparent text-fg-secondary hover:text-foreground hover:border-border",
            )}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {!scopingDimension && schemaQ.isSuccess && (
        <div
          role="alert"
          data-testid="customer-drilldown-no-schema"
          className="rounded-md border border-status-warn-border bg-status-warn-bg p-4 text-meta text-foreground"
        >
          This agent&apos;s identity schema doesn&apos;t mark any field as the
          customer key, so this page can&apos;t be limited to one{" "}
          {singularLabel.toLowerCase()}. Install a schema with{" "}
          <code className="font-mono">scoping: true</code> on that field.
        </div>
      )}

      {activeSubTab === "users" && (
        <CustomerUsersPanel
          workspaceId={workspace.workspace_id}
          projectId={project.project_id}
          agentId={agentId}
          customerId={scopeValue}
          userDetailBase={`${base}/users`}
        />
      )}

      {activeSubTab === "sessions" && (
        <CustomerSessionsList
          workspaceId={workspace.workspace_id}
          projectId={project.project_id}
          agentId={agentId}
          forcedChips={forcedChips}
        />
      )}

      {activeSubTab === "audit" && (
        <EventExplorer
          scope={{ kind: "project", workspaceId: workspace.workspace_id, projectId: project.project_id }}
          forcedFilters={{
            ...(agentId ? { agents: [agentId] } : {}),
            ...(scopingDimension ? { dims: { [scopingDimension]: scopeValue } } : {}),
          }}
          title="Customer activity"
          testId="customer-events"
        />
      )}

      {activeSubTab === "alerts" && (
        <CustomerAlertsList
          workspaceId={workspace.workspace_id}
          projectId={project.project_id}
          forcedChips={forcedChips}
        />
      )}

      {activeSubTab === "tools" && (
        <CustomerToolUsageList
          workspaceId={workspace.workspace_id}
          projectId={project.project_id}
          agentId={agentId}
          forcedChips={forcedChips}
        />
      )}

      {activeSubTab === "mcp" && agentId && (
        // US-8 / R5 — per-scope MCP allowlist, locked to THIS customer's scope.
        // The drilldown is customer-based, so the scope dimension is fixed to
        // `customer` and the value to this drilldown's scope value.
        <McpScopeAllowlistPanel
          wsId={workspace.workspace_id}
          pId={project.project_id}
          agentId={agentId}
          initialScopeDimension="customer"
          initialScopeValue={scopeValue}
          lockScope
        />
      )}
    </div>
  )
}

function Stat({
  label,
  value,
  ...rest
}: {
  label: string
  value: string
  "data-testid"?: string
}) {
  return (
    <div {...rest}>
      <span className="block text-meta text-fg-secondary mb-0.5">
        {label}
      </span>
      <span className="block text-body text-foreground tabular-nums">
        {value}
      </span>
    </div>
  )
}

// ─── Overrides card ───────────────────────────────────────────────────────
//
// UX-53 — one card for the per-customer settings that override the agent's
// defaults. Each row shows THIS customer's value next to the inherited
// default and hosts the existing edit control (popover) for it:
//
//   Classification → CustomerClassifyControl   (operator+)
//   Posture        → CustomerPostureControl    (admin)
//   DLP            → DlpConfigControl          (admin)
//   Policy         → link to the Policies page, pre-scoped to this customer
//
// The reads use the same query keys as the controls so they share a cache
// and the "This customer" column updates as soon as a control saves.

const POSTURE_LABEL: Record<string, string> = {
  observe: "Observe (never blocks)",
  enforce: "Enforce (blocks)",
}

/** The class chip label for an unclassified entry ("Unattributed", …). */
function classLabel(entry: ScopeEntry | undefined): string {
  return sentenceCase(entry?.class ?? "unattributed")
}

function CustomerOverridesCard({
  tenantId,
  workspaceId,
  projectId,
  agentId,
  dimension,
  scopeValue,
  scopeEntry,
  singularLabel,
  policiesHref,
}: {
  tenantId: string
  workspaceId: string
  projectId: string
  agentId: string
  dimension: string
  scopeValue: string
  scopeEntry: ScopeEntry | undefined
  singularLabel: string
  policiesHref: string
}): React.JSX.Element {
  const { isAdmin, isOperator } = useAuth()
  const lowerLabel = singularLabel.toLowerCase()

  // Agent record — the agent-wide posture is the inherited default. Same
  // key the agent page / project home use.
  const agentQ = useQuery<Agent>({
    queryKey: ["agents", workspaceId, projectId, agentId],
    queryFn: () => api.agents.get(workspaceId, projectId, agentId),
    staleTime: 30_000,
    retry: false,
  })
  // Same key + fetcher as CustomerPostureControl.
  const postureQ = useQuery({
    queryKey: ["agents", agentId, "customer-posture"],
    queryFn: () => api.agents.customerPosture(agentId),
    enabled: isAdmin,
    staleTime: 60_000,
    retry: false,
  })
  // Same keys + fetchers as DlpConfigControl (scoped and agent-level).
  const dlpScopeQ = useQuery({
    queryKey: ["agents", agentId, "dlp", "scope", scopeValue],
    queryFn: () => api.agents.dlpScope(agentId, scopeValue),
    enabled: isAdmin,
    staleTime: 60_000,
    retry: false,
  })
  const dlpAgentQ = useQuery({
    queryKey: ["agents", agentId, "dlp"],
    queryFn: () => api.agents.dlp(agentId),
    enabled: isAdmin,
    staleTime: 60_000,
    retry: false,
  })

  const adminOnly = "Visible to admins"

  // Classification
  const resolved = scopeEntry?.metadata?.resolved === true
  const tier = readMetaString(scopeEntry?.metadata, "customer_tier")
  const classificationCurrent =
    resolved && tier ? sentenceCase(tier) : "Not classified"
  // Without an operator classification the tier comes from traffic; once
  // classified, the traffic-derived class is no longer visible, so say so
  // without guessing it.
  const classificationDefault = resolved
    ? "From traffic"
    : `From traffic: ${tier ? sentenceCase(tier) : classLabel(scopeEntry)}`

  // Posture
  const postureRow = postureQ.data?.find((r) => r.scope_value === scopeValue)
  const postureCurrent = !isAdmin
    ? adminOnly
    : postureQ.isLoading
      ? "…"
      : postureRow
        ? (POSTURE_LABEL[postureRow.posture] ?? sentenceCase(postureRow.posture))
        : "Inherits"
  const agentPosture = agentQ.data?.governance_posture
  const postureDefault = agentQ.isLoading
    ? "…"
    : agentPosture
      ? `Agent: ${POSTURE_LABEL[agentPosture] ?? sentenceCase(agentPosture)}`
      : "Project default"

  // DLP
  const dlpCurrent = !isAdmin
    ? adminOnly
    : dlpScopeQ.isLoading
      ? "…"
      : dlpScopeQ.data?.config
        ? "Custom rules (stricter)"
        : "Inherits"
  const dlpDefault = !isAdmin
    ? adminOnly
    : dlpAgentQ.isLoading
      ? "…"
      : dlpAgentQ.data?.config
        ? "Agent rules"
        : "Built-in defaults"

  const needs = (role: string) => (
    <span className="text-meta text-fg-tertiary">{role} role required</span>
  )

  const rows: Array<{
    key: string
    label: string
    current: string
    inherited: string
    overridden: boolean
    edit: ReactNode
  }> = [
    {
      key: "classification",
      label: "Classification",
      current: classificationCurrent,
      inherited: classificationDefault,
      overridden: resolved,
      edit: isOperator ? (
        // Seeds from `scopeEntry` when the populator has already seen the
        // value; otherwise from a minimal stub so the operator can
        // pre-classify a value they deep-linked.
        <CustomerClassifyControl
          tenantId={tenantId}
          agentId={agentId}
          dimension={dimension}
          entry={
            scopeEntry ?? {
              value: scopeValue,
              first_seen_at: "",
              last_seen_at: "",
              event_count: 0,
              metadata: {},
            }
          }
          invalidateKeys={[["agents", agentId, "scopes", dimension]]}
          size="sm"
        />
      ) : (
        needs("Operator")
      ),
    },
    {
      key: "posture",
      label: "Posture",
      current: postureCurrent,
      inherited: postureDefault,
      overridden: !!postureRow,
      // Admin-gated inside the control (the backend requires Admin on the PUT).
      edit: isAdmin ? (
        <CustomerPostureControl agentId={agentId} scopeValue={scopeValue} size="sm" />
      ) : (
        needs("Admin")
      ),
    },
    {
      key: "dlp",
      label: "Data loss prevention",
      current: dlpCurrent,
      inherited: dlpDefault,
      overridden: !!dlpScopeQ.data?.config,
      // Per-customer DLP can only TIGHTEN the agent default server-side.
      edit: isAdmin ? (
        <DlpConfigControl agentId={agentId} scopeValue={scopeValue} isAdmin={isAdmin} size="sm" />
      ) : (
        needs("Admin")
      ),
    },
    {
      key: "policy",
      label: "Policy",
      current: "Set in Policies",
      inherited: "Agent policy",
      overridden: false,
      // The customer-policy authoring surface IS the Policies/revision flow
      // (the backend already handles `customer_policies[]`), so we route
      // there with the customer as a forward-compat pre-scope hint.
      edit: (
        <Button
          variant="outline"
          size="sm"
          render={<Link href={policiesHref} />}
          nativeButton={false}
          data-testid="customer-add-policy-link"
        >
          <FileCog aria-hidden />
          Add customer policy
        </Button>
      ),
    },
  ]

  return (
    <SectionCard
      title="Overrides"
      icon={ENTITY_ICONS.governance}
      description={`Settings for this ${lowerLabel} that replace the agent's defaults.`}
      info={`Each row shows this ${lowerLabel}'s own setting next to the default it would otherwise inherit from the agent. Per-${lowerLabel} DLP can only make the agent's rules stricter.`}
      testId="customer-drilldown-overrides"
    >
      <Table density="compact">
        <TableHeader>
          <TableRow>
            <TableHead>Setting</TableHead>
            <TableHead>This {lowerLabel}</TableHead>
            <TableHead>Inherited default</TableHead>
            <TableHead className="text-right">
              <span className="sr-only">Edit</span>
            </TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((r) => (
            <TableRow key={r.key} data-testid={`customer-override-${r.key}`}>
              <TableCell className="text-body font-medium text-foreground">
                {r.label}
              </TableCell>
              <TableCell
                className={cn(
                  "text-body",
                  r.overridden ? "text-foreground" : "text-fg-secondary",
                )}
                data-testid={`customer-override-${r.key}-current`}
              >
                {r.current}
              </TableCell>
              <TableCell
                className="text-body text-fg-tertiary"
                data-testid={`customer-override-${r.key}-inherited`}
              >
                {r.inherited}
              </TableCell>
              <TableCell className="text-right">
                <div className="inline-flex justify-end">{r.edit}</div>
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </SectionCard>
  )
}


// ─── Users sub-tab ────────────────────────────────────────────────────────
//
// B5 — the customer→users→sessions chain. Lists the canonical end-users seen
// under THIS customer via `api.agents.users(…, { customer_id })` (the B2
// `?customer_id=` filter). Each row links to the existing user-detail route,
// which already renders the user's sessions (old + active) — that completes
// customer → user → session.

function CustomerUsersPanel({
  workspaceId,
  projectId,
  agentId,
  customerId,
  userDetailBase,
}: {
  workspaceId: string
  projectId: string
  agentId: string
  customerId: string
  /** `/workspaces/{ws}/projects/{p}/users` — rows link to `${base}/{id}`. */
  userDetailBase: string
}): React.JSX.Element {
  const usersQ = useQuery({
    queryKey: ["agents", agentId, "users", { customer_id: customerId }],
    queryFn: () =>
      api.agents.users(workspaceId, projectId, agentId, {
        customer_id: customerId,
        limit: 200,
      }),
    refetchInterval: 30_000,
    enabled: !!agentId,
  })

  if (usersQ.isLoading) {
    return (
      <div className="space-y-2" data-testid="customer-users-loading">
        {Array.from({ length: 3 }).map((_, i) => (
          <div
            key={i}
            className="h-10 bg-muted/20 animate-pulse rounded-none"
          />
        ))}
      </div>
    )
  }

  if (usersQ.isError) {
    return (
      <p
        role="alert"
        data-testid="customer-users-error"
        className="rounded-md border border-rose-500/30 bg-rose-500/10 p-3 text-meta text-rose-700 dark:text-rose-300"
      >
        Failed to load users:{" "}
        {usersQ.error instanceof Error ? usersQ.error.message : "unknown error"}
      </p>
    )
  }

  const users: AgentUser[] = usersQ.data?.users ?? []

  if (users.length === 0) {
    return (
      <p
        data-testid="customer-users-empty"
        className="rounded-lg border border-dashed border-border bg-card p-6 text-center text-xs text-fg-secondary"
      >
        No users seen for this customer yet.
      </p>
    )
  }

  return (
    <div
      data-testid="customer-users-table"
      className="rounded-none border border-border overflow-hidden"
    >
      <table className="w-full">
        <thead>
          <tr className="bg-muted/30 border-b border-border">
            <th className="text-meta font-medium text-fg-secondary h-9 px-3 text-left">
              User
            </th>
            <th className="text-meta font-medium text-fg-secondary h-9 px-3 text-left">
              Tier
            </th>
            <th className="text-meta font-medium text-fg-secondary h-9 px-3 text-right">
              Sessions
            </th>
            <th className="text-meta font-medium text-fg-secondary h-9 px-3 text-right">
              Requests
            </th>
            <th className="text-meta font-medium text-fg-secondary h-9 px-3 text-left">
              Last seen
            </th>
          </tr>
        </thead>
        <tbody>
          {users.map((u) => (
            <tr
              key={u.agent_user_id}
              data-testid={`customer-user-row-${u.agent_user_id}`}
              className="border-b border-border/30 hover:bg-muted/20"
            >
              <td className="px-3 py-2.5">
                <Link
                  href={`${userDetailBase}/${u.agent_user_id}`}
                  data-testid={`customer-user-link-${u.agent_user_id}`}
                  className="text-body text-fg-secondary hover:text-foreground hover:underline"
                >
                  {u.display_name ?? u.canonical_user_id}
                </Link>
              </td>
              <td className="px-3 py-2.5">
                <TierChip tier={u.tier} source={u.tier_source} />
              </td>
              <td className="px-3 py-2.5 text-right font-mono text-xs tabular-nums">
                {u.total_sessions.toLocaleString()}
              </td>
              <td className="px-3 py-2.5 text-right font-mono text-xs tabular-nums">
                {u.total_requests.toLocaleString()}
              </td>
              <td className="px-3 py-2.5">
                <span
                  className="text-xs text-fg-secondary tabular-nums"
                  title={fmtDateTime(u.last_seen_at)}
                >
                  {fmtRelative(u.last_seen_at)}
                </span>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

// ─── Sessions sub-tab ─────────────────────────────────────────────────────
//
// Δ-SESSIONS — backed by `api.audit.customerSessions`, a single
// ClickHouse aggregation over `audit_events` grouped by `session_id`
// with the dim filter pushed down. No client-side post-filter; the
// backend returns only matching sessions.

function CustomerSessionsList({
  workspaceId,
  projectId,
  agentId,
  forcedChips,
}: {
  workspaceId: string
  projectId: string
  agentId: string
  forcedChips: DimensionChip[]
}): React.JSX.Element {
  // Convert the bound chip to the `dim[<k>]=<v>` map the new endpoint
  // accepts. The chip key is `dim_<scoping_dimension>`; strip the
  // leading `dim_` for the wire contract — matches the same
  // normalisation `audit-shell.tsx::dimParams` does.
  const dimParams = useMemo<Record<string, string>>(() => {
    const out: Record<string, string> = {}
    for (const chip of forcedChips) {
      if (chip.kind !== "bound") continue
      const rawKey = chip.key.startsWith("dim_") ? chip.key.slice(4) : chip.key
      const value = chip.values.find((v) => v !== "")
      if (!rawKey || value === undefined) continue
      out[rawKey] = value
    }
    return out
  }, [forcedChips])

  const dimKey = useMemo(
    () =>
      Object.keys(dimParams)
        .sort()
        .map((k) => `${k}=${dimParams[k]}`)
        .join("&"),
    [dimParams],
  )

  const sessionsQ = useQuery({
    queryKey: ["project", projectId, "customer-sessions", agentId, dimKey],
    queryFn: () =>
      api.audit.customerSessions(workspaceId, projectId, {
        agent_id: agentId,
        limit: 100,
        dim: dimParams,
      }),
    refetchInterval: 30_000,
    enabled: !!agentId && Object.keys(dimParams).length > 0,
  })

  if (sessionsQ.isLoading) {
    return (
      <div className="space-y-2" data-testid="customer-sessions-loading">
        {Array.from({ length: 3 }).map((_, i) => (
          <div
            key={i}
            className="h-10 bg-muted/20 animate-pulse rounded-none"
          />
        ))}
      </div>
    )
  }

  if (sessionsQ.isError) {
    return (
      <p
        role="alert"
        data-testid="customer-sessions-error"
        className="rounded-md border border-rose-500/30 bg-rose-500/10 p-3 text-meta text-rose-700 dark:text-rose-300"
      >
        Failed to load sessions:{" "}
        {sessionsQ.error instanceof Error ? sessionsQ.error.message : "unknown error"}
      </p>
    )
  }

  const sessions = sessionsQ.data?.sessions ?? []

  if (sessions.length === 0) {
    return (
      <p
        data-testid="customer-sessions-empty"
        className="rounded-lg border border-dashed border-border bg-card p-6 text-center text-xs text-fg-secondary"
      >
        No sessions for this customer yet.
      </p>
    )
  }

  return (
    <div
      data-testid="customer-sessions-table"
      className="rounded-none border border-border overflow-hidden"
    >
      <table className="w-full">
        <thead>
          <tr className="bg-muted/30 border-b border-border">
            <th className="text-meta font-medium text-fg-secondary h-9 px-3 text-left">
              Session
            </th>
            <th className="text-meta font-medium text-fg-secondary h-9 px-3 text-left">
              Tools
            </th>
            <th className="text-meta font-medium text-fg-secondary h-9 px-3 text-right">
              Events
            </th>
            <th className="text-meta font-medium text-fg-secondary h-9 px-3 text-right">
              Denied
            </th>
            <th className="text-meta font-medium text-fg-secondary h-9 px-3 text-left">
              First seen
            </th>
            <th className="text-meta font-medium text-fg-secondary h-9 px-3 text-left">
              Last seen
            </th>
          </tr>
        </thead>
        <tbody>
          {sessions.map((s) => {
            const denyRate = s.event_count > 0 ? s.denied_count / s.event_count : 0
            return (
              <tr
                key={s.session_id}
                data-testid={`customer-session-row-${s.session_id}`}
                className="border-b border-border/30 hover:bg-muted/20"
              >
                <td className="px-3 py-2.5 font-mono text-xs">
                  {s.session_id.slice(0, 16)}…
                </td>
                <td className="px-3 py-2.5">
                  <div className="flex flex-wrap gap-1 max-w-md">
                    {s.tools.slice(0, 4).map((t) => (
                      <span
                        key={t}
                        className="inline-flex items-center rounded-md border border-border bg-muted/30 px-1.5 py-0 text-meta font-mono"
                      >
                        {t}
                      </span>
                    ))}
                    {s.tools.length > 4 && (
                      <span className="text-meta text-fg-secondary">
                        +{s.tools.length - 4} more
                      </span>
                    )}
                  </div>
                </td>
                <td className="px-3 py-2.5 text-right font-mono text-xs tabular-nums">
                  {s.event_count.toLocaleString()}
                </td>
                <td className="px-3 py-2.5 text-right">
                  {s.denied_count > 0 ? (
                    <span
                      data-testid={`customer-session-denied-${s.session_id}`}
                      className={cn(
                        "inline-flex items-center rounded-md px-1.5 py-0 text-meta font-mono",
                        denyRate >= 0.34
                          ? "border border-rose-500/40 bg-rose-500/10 text-rose-700 dark:text-rose-300"
                          : "border border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300",
                      )}
                    >
                      {s.denied_count} ({(denyRate * 100).toFixed(0)}%)
                    </span>
                  ) : (
                    <span className="text-meta text-fg-tertiary">0</span>
                  )}
                </td>
                <td className="px-3 py-2.5">
                  <span
                    className="text-xs text-fg-secondary tabular-nums"
                    title={fmtDateTime(s.first_seen_at)}
                  >
                    {fmtRelative(s.first_seen_at)}
                  </span>
                </td>
                <td className="px-3 py-2.5">
                  <span
                    className="text-xs text-fg-secondary tabular-nums"
                    title={fmtDateTime(s.last_seen_at)}
                  >
                    {fmtRelative(s.last_seen_at)}
                  </span>
                </td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

// ─── Alerts sub-tab ───────────────────────────────────────────────────────

function CustomerAlertsList({
  workspaceId,
  projectId,
  forcedChips,
}: {
  workspaceId: string
  projectId: string
  forcedChips: DimensionChip[]
}): React.JSX.Element {
  // Δ-ALERTS — push the forced chip down to the alerts list route as
  // `dim[<key>]=<value>`. The backend extracts `(detail::jsonb)->>'dim_<key>'`
  // for the WHERE predicate (the alerts table is on Postgres; alert.detail
  // is the JSON payload the alerter writes). Same key-shape normalisation
  // as `audit-shell.tsx::dimParams` so a chip keyed `dim_customer_id`
  // becomes `dim[customer_id]=...` on the wire.
  const dimParams = useMemo<Record<string, string>>(() => {
    const out: Record<string, string> = {}
    for (const chip of forcedChips) {
      if (chip.kind !== "bound") continue
      const rawKey = chip.key.startsWith("dim_") ? chip.key.slice(4) : chip.key
      const value = chip.values.find((v) => v !== "")
      if (!rawKey || value === undefined) continue
      out[rawKey] = value
    }
    return out
  }, [forcedChips])

  const dimKey = useMemo(
    () =>
      Object.keys(dimParams)
        .sort()
        .map((k) => `${k}=${dimParams[k]}`)
        .join("&"),
    [dimParams],
  )

  const alertsQ = useQuery({
    queryKey: ["project", projectId, "alerts", "customer", dimKey],
    queryFn: () =>
      api.alerts.list(workspaceId, projectId, { limit: 100, dim: dimParams }),
    refetchInterval: 30_000,
    // Server-side filter requires at least one dim binding — without
    // it we'd fetch unscoped project alerts and bleed them into the
    // customer drill-in. Stay disabled until the schema resolves.
    enabled: Object.keys(dimParams).length > 0,
  })

  // No client-side predicate: the backend has already narrowed.
  const filtered: Alert[] = alertsQ.data?.alerts ?? []

  if (alertsQ.isLoading) {
    return (
      <div className="space-y-2" data-testid="customer-alerts-loading">
        {Array.from({ length: 3 }).map((_, i) => (
          <div
            key={i}
            className="h-10 bg-muted/20 animate-pulse rounded-none"
          />
        ))}
      </div>
    )
  }

  if (filtered.length === 0) {
    return (
      <p
        data-testid="customer-alerts-empty"
        className="rounded-lg border border-dashed border-border bg-card p-6 text-center text-xs text-fg-secondary"
      >
        No alerts for this customer.
      </p>
    )
  }

  return (
    <div
      data-testid="customer-alerts-table"
      className="rounded-none border border-border overflow-hidden"
    >
      <table className="w-full">
        <thead>
          <tr className="bg-muted/30 border-b border-border">
            <th className="text-meta font-medium text-fg-secondary h-9 px-3 text-left">
              Title
            </th>
            <th className="text-meta font-medium text-fg-secondary h-9 px-3 text-left">
              Severity
            </th>
            <th className="text-meta font-medium text-fg-secondary h-9 px-3 text-left">
              When
            </th>
          </tr>
        </thead>
        <tbody>
          {filtered.slice(0, 50).map((a) => (
            <tr
              key={a.alert_id}
              data-testid={`customer-alert-row-${a.alert_id}`}
              className="border-b border-border/30"
            >
              <td className="px-3 py-2.5">
                <span className="text-xs text-fg-secondary">{a.title}</span>
              </td>
              <td className="px-3 py-2.5">
                <StatusBadge domain="severity" value={a.severity} />
              </td>
              <td className="px-3 py-2.5">
                <span
                  className="text-xs text-fg-secondary tabular-nums"
                  title={fmtDateTime(a.ts)}
                >
                  {fmtRelative(a.ts)}
                </span>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

// ─── Tool Usage sub-tab ────────────────────────────────────────────────────
//
// Δ-TOOLS — per-tool aggregation. Same dim-pushdown pattern as the
// Sessions list (single ClickHouse round-trip, no client-side post-filter).

function CustomerToolUsageList({
  workspaceId,
  projectId,
  agentId,
  forcedChips,
}: {
  workspaceId: string
  projectId: string
  agentId: string
  forcedChips: DimensionChip[]
}): React.JSX.Element {
  const dimParams = useMemo<Record<string, string>>(() => {
    const out: Record<string, string> = {}
    for (const chip of forcedChips) {
      if (chip.kind !== "bound") continue
      const rawKey = chip.key.startsWith("dim_") ? chip.key.slice(4) : chip.key
      const value = chip.values.find((v) => v !== "")
      if (!rawKey || value === undefined) continue
      out[rawKey] = value
    }
    return out
  }, [forcedChips])

  const dimKey = useMemo(
    () =>
      Object.keys(dimParams)
        .sort()
        .map((k) => `${k}=${dimParams[k]}`)
        .join("&"),
    [dimParams],
  )

  const toolsQ = useQuery({
    queryKey: ["project", projectId, "customer-tools", agentId, dimKey],
    queryFn: () =>
      api.audit.customerTools(workspaceId, projectId, {
        agent_id: agentId,
        limit: 100,
        dim: dimParams,
      }),
    refetchInterval: 30_000,
    enabled: !!agentId && Object.keys(dimParams).length > 0,
  })

  if (toolsQ.isLoading) {
    return (
      <div className="space-y-2" data-testid="customer-tools-loading">
        {Array.from({ length: 3 }).map((_, i) => (
          <div
            key={i}
            className="h-10 bg-muted/20 animate-pulse rounded-none"
          />
        ))}
      </div>
    )
  }

  if (toolsQ.isError) {
    return (
      <p
        role="alert"
        data-testid="customer-tools-error"
        className="rounded-md border border-rose-500/30 bg-rose-500/10 p-3 text-meta text-rose-700 dark:text-rose-300"
      >
        Failed to load tool usage:{" "}
        {toolsQ.error instanceof Error ? toolsQ.error.message : "unknown error"}
      </p>
    )
  }

  const tools = toolsQ.data?.tools ?? []
  // Pre-compute the totals strip — operators expect a "26 events across
  // 4 tools, 11 denied" summary above the table.
  const totalEvents = tools.reduce((acc, t) => acc + t.event_count, 0)
  const totalDenied = tools.reduce((acc, t) => acc + t.denied_count, 0)
  const maxEvents = tools.reduce((acc, t) => Math.max(acc, t.event_count), 0)

  if (tools.length === 0) {
    return (
      <p
        data-testid="customer-tools-empty"
        className="rounded-lg border border-dashed border-border bg-card p-6 text-center text-xs text-fg-secondary"
      >
        This customer has no tool calls on record yet.
      </p>
    )
  }

  return (
    <div className="space-y-3" data-testid="customer-tools-panel">
      <div
        data-testid="customer-tools-summary"
        className="flex items-baseline gap-3 text-meta text-fg-secondary"
      >
        <span>
          <span className="tabular-nums font-medium text-foreground">
            {tools.length}
          </span>{" "}
          {tools.length === 1 ? "tool" : "tools"} used
        </span>
        <span className="text-fg-tertiary">·</span>
        <span>
          <span className="tabular-nums font-medium text-foreground">
            {totalEvents.toLocaleString()}
          </span>{" "}
          total calls
        </span>
        <span className="text-fg-tertiary">·</span>
        <span>
          <span
            className={cn(
              "tabular-nums font-medium",
              totalDenied > 0
                ? "text-rose-700 dark:text-rose-300"
                : "text-foreground",
            )}
          >
            {totalDenied.toLocaleString()}
          </span>{" "}
          denied
        </span>
      </div>

      <div className="rounded-none border border-border overflow-hidden">
        <table className="w-full">
          <thead>
            <tr className="bg-muted/30 border-b border-border">
              <th className="text-meta font-medium text-fg-secondary h-9 px-3 text-left">
                Tool
              </th>
              <th className="text-meta font-medium text-fg-secondary h-9 px-3 text-right">
                Calls
              </th>
              <th className="text-meta font-medium text-fg-secondary h-9 px-3 text-right">
                Denied
              </th>
              <th className="text-meta font-medium text-fg-secondary h-9 px-3 text-right">
                Sessions
              </th>
              <th className="text-meta font-medium text-fg-secondary h-9 px-3 text-left">
                Last seen
              </th>
            </tr>
          </thead>
          <tbody>
            {tools.map((t) => {
              const denyRate = t.event_count > 0 ? t.denied_count / t.event_count : 0
              const sharePct = maxEvents > 0 ? (t.event_count / maxEvents) * 100 : 0
              return (
                <tr
                  key={t.tool}
                  data-testid={`customer-tool-row-${t.tool}`}
                  className="border-b border-border/30 hover:bg-muted/20"
                >
                  <td className="px-3 py-2.5">
                    <div className="flex flex-col gap-1">
                      <span className="text-body font-mono">{t.tool}</span>
                      {/* Inline bar — the operator's "which tool dominates"
                         eyeball heuristic. Width is share of the busiest
                         tool, not absolute volume, so it reads in any
                         tenant size. */}
                      <span
                        aria-hidden
                        className="block h-0.5 bg-muted/30 rounded"
                      >
                        <span
                          className="block h-full bg-foreground/40 rounded"
                          style={{ width: `${sharePct}%` }}
                        />
                      </span>
                    </div>
                  </td>
                  <td className="px-3 py-2.5 text-right font-mono text-xs tabular-nums">
                    {t.event_count.toLocaleString()}
                  </td>
                  <td className="px-3 py-2.5 text-right">
                    {t.denied_count > 0 ? (
                      <span
                        data-testid={`customer-tool-denied-${t.tool}`}
                        className={cn(
                          "inline-flex items-center rounded-md px-1.5 py-0 text-meta font-mono",
                          denyRate >= 0.34
                            ? "border border-rose-500/40 bg-rose-500/10 text-rose-700 dark:text-rose-300"
                            : "border border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300",
                        )}
                      >
                        {t.denied_count} ({(denyRate * 100).toFixed(0)}%)
                      </span>
                    ) : (
                      <span className="text-meta text-fg-tertiary">0</span>
                    )}
                  </td>
                  <td className="px-3 py-2.5 text-right font-mono text-xs tabular-nums">
                    {t.distinct_sessions.toLocaleString()}
                  </td>
                  <td className="px-3 py-2.5">
                    <span
                      className="text-xs text-fg-secondary tabular-nums"
                      title={fmtDateTime(t.last_seen_at)}
                    >
                      {fmtRelative(t.last_seen_at)}
                    </span>
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    </div>
  )
}

/** Exported for tests that need to enumerate the sub-tab keys. */
export const __TEST_SUB_TABS = VALID_SUB_TABS

"use client"

/**
 * Tenant Billing — metered events over the last 30 days (F-59, C3-FIX-9,
 * UX-60).
 *
 * Usage events are collected and queryable today via
 * `GET /api/v1/tenant/usage?from&to&group_by` (exposed as
 * `api.tenant.usage()` → `TenantUsageResponse`). This page renders the
 * REAL time-series rollup over a default 30-day window. The rollup keys are
 * event types (`audit.event`, `project.created`, …); they are shown with
 * human labels ("Audit events", "Projects created"), the raw key in a
 * tooltip.
 *
 * Honest framing: spend & invoicing (turning these usage events into
 * dollar amounts / invoices) is a genuine v1.5 follow-up. We render the
 * usage data that IS real and clearly label invoicing as forthcoming —
 * we do NOT fabricate prices, spend, or invoices.
 *
 * Plan limits live on Settings › Plan & usage; the two pages cross-link.
 *
 * F-61 guard: `/tenant/usage` 400s without `from`/`to`, so we always send
 * both.
 */

import { useMemo } from "react"
import Link from "next/link"
import { useQuery } from "@tanstack/react-query"
import { Activity, ArrowRight, CreditCard } from "lucide-react"

import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { Skeleton } from "@/components/ui/skeleton"
import { Button } from "@/components/ui/button"
import { Chip } from "@/components/chip"
import { EmptyState } from "@/components/empty-state"
import { ErrorState } from "@/components/error-state"
import { PageHeader } from "@/components/page-header"
import { SectionCard } from "@/components/section-card"
import { api } from "@/lib/api"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import { humanizeEventType } from "@/lib/humanize"
import { fmtRelative } from "@/lib/format"
import type { TenantUsageRollupEntry } from "@/lib/types"

// Default reporting window: trailing 30 days. Computed once at module
// scope so the query key stays stable across renders (avoids refetch
// loops; see frontend/CLAUDE.md §Common Pitfalls §3).
const WINDOW_DAYS = 30
const WINDOW = (() => {
  const to = new Date()
  const from = new Date(to.getTime() - WINDOW_DAYS * 24 * 60 * 60 * 1000)
  return { from: from.toISOString(), to: to.toISOString() }
})()

const PLAN_HREF = "/tenant/settings/plan"

/**
 * Plural, human labels for the metered event types. Anything unlisted falls
 * back to `humanizeEventType` (sentence case, glossary-safe).
 */
const METERED_EVENT_LABELS: Record<string, string> = {
  "audit.event": "Audit events",
  "project.created": "Projects created",
  "project.deleted": "Projects deleted",
  "workspace.created": "Workspaces created",
  "workspace.deleted": "Workspaces deleted",
  "agent.registered": "Agents registered",
  "agent.created": "Agents created",
  "device.enrolled": "Devices enrolled",
  "api_key.created": "API keys created",
  "hitl.request": "Approval requests",
  "llm.request": "Model requests",
  "mcp.call": "MCP tool calls",
}

function meteredEventLabel(key: string): string {
  const k = key.trim().toLowerCase()
  return METERED_EVENT_LABELS[k] ?? humanizeEventType(key)
}

function formatTimestamp(ts: string | null): string {
  if (!ts) return "—"
  const d = new Date(ts)
  if (Number.isNaN(d.getTime())) return "—"
  return d.toLocaleString()
}

function formatRangeLabel(from: string, to: string): string {
  const fmt = (iso: string) => {
    const d = new Date(iso)
    return Number.isNaN(d.getTime()) ? iso : d.toLocaleDateString()
  }
  return `${fmt(from)} – ${fmt(to)}`
}

export default function TenantBillingPage() {
  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ["tenant", "usage", { from: WINDOW.from, to: WINDOW.to, group_by: "addon" }],
    queryFn: () =>
      api.tenant.usage({ from: WINDOW.from, to: WINDOW.to, group_by: "addon" }),
    staleTime: 60_000,
  })

  const rollup: TenantUsageRollupEntry[] = useMemo(() => data?.rollup ?? [], [data])
  const totalEvents = useMemo(
    () => rollup.reduce((sum, r) => sum + (r.events ?? 0), 0),
    [rollup],
  )

  return (
    <div className="flex flex-col gap-6" data-testid="tenant-billing">
      <PageHeader
        icon={ENTITY_ICONS.billing}
        eyebrow="Tenant admin"
        title="Billing"
        description={`Metered events for this tenant over the last ${WINDOW_DAYS} days. Your plan and its limits are on Plan & usage.`}
        secondaryActions={
          <Button
            variant="outline"
            size="sm"
            nativeButton={false}
            render={<Link href={PLAN_HREF} />}
            data-testid="tenant-billing-plan-link"
          >
            Plan &amp; usage
            <ArrowRight className="size-3.5" aria-hidden />
          </Button>
        }
        testId="tenant-billing-header"
      />

      <SectionCard
        testId="tenant-billing-usage-card"
        icon={Activity}
        title={`Metered events (${WINDOW_DAYS} days)`}
        description={
          <span data-testid="tenant-billing-window">
            {formatRangeLabel(WINDOW.from, WINDOW.to)}
          </span>
        }
        meta={
          !isLoading && !error && rollup.length > 0 ? (
            <Chip tone="neutral" data-testid="tenant-billing-total-events">
              {totalEvents.toLocaleString()} events
            </Chip>
          ) : undefined
        }
      >
        {error ? (
          <div data-testid="tenant-billing-usage-error">
            <ErrorState
              title="Unable to load metered events"
              description="The usage summary didn't load. Nothing has changed — try again."
              onRetry={() => void refetch()}
            />
          </div>
        ) : isLoading ? (
          <div className="space-y-2" data-testid="tenant-billing-usage-loading">
            <Skeleton className="h-9 w-full" />
            <Skeleton className="h-9 w-full" />
            <Skeleton className="h-9 w-full" />
          </div>
        ) : rollup.length === 0 ? (
          <div data-testid="tenant-billing-usage-empty">
            <EmptyState
              variant="inline"
              icon={Activity}
              title="No metered events in this window yet"
              description="Events appear here as agents run and projects are created."
            />
          </div>
        ) : (
          <Table data-testid="tenant-billing-usage-table">
            <TableHeader>
              <TableRow>
                <TableHead>Event type</TableHead>
                <TableHead className="text-right">Events</TableHead>
                <TableHead>First seen</TableHead>
                <TableHead>Last seen</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rollup.map((entry) => (
                <TableRow
                  key={entry.key}
                  data-testid={`tenant-billing-usage-row-${entry.key}`}
                >
                  <TableCell className="font-medium" title={entry.key}>
                    {meteredEventLabel(entry.key)}
                  </TableCell>
                  <TableCell className="text-right tabular-nums">
                    {(entry.events ?? 0).toLocaleString()}
                  </TableCell>
                  <TableCell className="text-fg-secondary" title={formatTimestamp(entry.first_seen)}>
                    {entry.first_seen ? fmtRelative(entry.first_seen) : "—"}
                  </TableCell>
                  <TableCell className="text-fg-secondary" title={formatTimestamp(entry.last_seen)}>
                    {entry.last_seen ? fmtRelative(entry.last_seen) : "—"}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </SectionCard>

      <SectionCard
        testId="tenant-billing-invoicing-card"
        icon={CreditCard}
        title="Spend & invoicing"
        meta={
          <Chip tone="neutral" data-testid="tenant-billing-invoicing-badge">
            Planned for v1.5
          </Chip>
        }
        description="The metered events above are real. Turning them into prices and invoices comes later, so no amounts are shown here yet."
      />
    </div>
  )
}

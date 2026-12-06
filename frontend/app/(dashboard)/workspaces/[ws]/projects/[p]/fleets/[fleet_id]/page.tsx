"use client"
/**
 * Fleet detail page.
 *
 * Route: `/workspaces/[ws]/projects/[p]/fleets/[fleet_id]`.
 *
 * Composition (UX overhaul W3-T8, plan §6):
 *   - `PageHeader` with the fleet name as the h1, a pencil button that opens
 *     the existing `<FleetRenameForm>` inline under the header, the fleet's
 *     "Open activity" link and the created-at meta. The old inline breadcrumb
 *     is gone — the shell's top bar owns the crumbs.
 *   - A `StatGrid` of two `StatTile`s: devices (neutral) and degraded (warn
 *     when non-zero).
 *   - `device_count === 0` → an `EmptyState` ("No devices in this fleet yet")
 *     with an "Enroll device" action that opens `<EnrollDeviceSheet>`. The
 *     risk lede and trend chart are withheld: an empty fleet has no posture
 *     and must not read as green.
 *   - Otherwise the risk-driven `<ObservabilityPage scope="fleet" />` and a
 *     device list (one row per fleet device, linking to the device detail
 *     page; capped at the backend's `FLEET_DEVICE_LIST_LIMIT` of 200).
 *
 * Cedar gate: `ProjectDevicesRead` — same as the device detail page —
 * with `fallback="hide"` so denied operators don't see the empty shell
 * flash. The rename form renders disabled without `ProjectDevicesWrite`.
 */
import { useEffect, useState } from "react"
import { useQuery } from "@tanstack/react-query"
import Link from "next/link"
import { Laptop, Pencil, TriangleAlert } from "lucide-react"

import { api } from "@/lib/api"
import { ActionGate } from "@/components/action-gate"
import { EmptyState } from "@/components/empty-state"
import { EnrollDeviceSheet } from "@/components/enroll-device-sheet"
import { EntityLink } from "@/components/entity-link"
import { ErrorState } from "@/components/error-state"
import { ObservabilityPage } from "@/components/observability/page/observability-page"
import { PageHeader } from "@/components/page-header"
import { PageSkeleton } from "@/components/page-skeleton"
import { SectionCard } from "@/components/section-card"
import { StatGrid } from "@/components/dashboard/stat-grid"
import { Button } from "@/components/ui/button"
import { StatTile } from "@/components/ui/stat-tile"
import { useProjectContext } from "@/contexts/project-context"
import { useWorkspaceContext } from "@/contexts/workspace-context"
import { useEffectiveActions } from "@/hooks/use-effective-actions"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import { fmtRelative } from "@/lib/format"
import { formatLastSeen } from "@/lib/humanize"
import type { FleetDetail } from "@/lib/types"

import { FleetRenameForm } from "./fleet-rename-form"

export const FLEET_DETAIL_REFETCH_MS = 30_000

interface PageParams {
  ws: string
  p: string
  fleet_id: string
}

export default function FleetDetailPage({
  params,
}: {
  params: Promise<PageParams>
}) {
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

  return (
    <ActionGate
      action="ProjectDevicesRead"
      scope={{ kind: "project", id: resolved.p }}
      fallback="hide"
    >
      <FleetDetailInner
        workspaceId={resolved.ws}
        projectId={resolved.p}
        fleetId={resolved.fleet_id}
      />
    </ActionGate>
  )
}

function FleetDetailInner({
  workspaceId,
  projectId,
  fleetId,
}: {
  workspaceId: string
  projectId: string
  fleetId: string
}) {
  const { workspace } = useWorkspaceContext()
  const { project } = useProjectContext()
  const { actions } = useEffectiveActions({ kind: "project", id: projectId })
  const canRename = actions?.has("ProjectDevicesWrite") ?? false
  const [renaming, setRenaming] = useState(false)
  const [enrollOpen, setEnrollOpen] = useState(false)

  const fleetQ = useQuery<FleetDetail>({
    queryKey: ["fleet", workspaceId, projectId, fleetId],
    queryFn: () => api.fleets.get(workspaceId, projectId, fleetId),
    refetchInterval: FLEET_DETAIL_REFETCH_MS,
    staleTime: FLEET_DETAIL_REFETCH_MS / 2,
  })

  if (fleetQ.isLoading) {
    return (
      <div data-testid="fleet-detail-loading">
        <PageSkeleton variant="page" />
      </div>
    )
  }

  if (fleetQ.isError || !fleetQ.data) {
    return (
      <div data-testid="fleet-detail-error">
        <ErrorState
          title="Couldn't load this fleet"
          description="The fleet may have been deleted, or the request failed. Try again."
          onRetry={() => fleetQ.refetch()}
        />
      </div>
    )
  }

  const fleet = fleetQ.data
  const projectBase = `/workspaces/${encodeURIComponent(
    workspace.slug,
  )}/projects/${encodeURIComponent(projectId)}`
  // Point at the project Overview directly. The old `/activity` route was a
  // pure redirect shim to Overview (it never rendered a fleet-scoped view —
  // `fleet_id` was ignored), so linking through it only added a round-trip.
  const activityHref = `/workspaces/${encodeURIComponent(
    workspaceId,
  )}/projects/${encodeURIComponent(projectId)}`
  const devicesHref = `${projectBase}/devices`
  const isEmpty = fleet.device_count === 0

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        icon={ENTITY_ICONS.fleet}
        eyebrow="Fleet"
        title={
          <span data-testid="fleet-detail-name" className="min-w-0 truncate">
            {fleet.name}
          </span>
        }
        status={
          <Button
            type="button"
            variant="ghost"
            size="icon"
            aria-label={renaming ? "Close rename" : "Rename fleet"}
            aria-expanded={renaming}
            aria-controls="fleet-rename-panel"
            data-testid="fleet-rename-toggle"
            className="size-7 text-fg-tertiary hover:text-foreground"
            onClick={() => setRenaming((v) => !v)}
          >
            <Pencil className="size-4" aria-hidden />
          </Button>
        }
        description="A group of enrolled devices that share engine and policy settings."
        meta={
          <span data-testid="fleet-detail-created">
            Created {fmtRelative(fleet.created_at)}
          </span>
        }
        secondaryActions={
          <Button
            variant="outline"
            render={<Link href={activityHref} data-testid="fleet-activity-link" />}
          >
            Open activity
          </Button>
        }
        testId="fleet-detail-header"
      />

      {renaming && (
        <div
          id="fleet-rename-panel"
          data-testid="fleet-rename-panel"
          className="rounded-lg border border-border bg-card p-4 shadow-card"
        >
          <FleetRenameForm
            workspaceId={workspaceId}
            projectId={projectId}
            fleetId={fleetId}
            currentName={fleet.name}
            disabled={!canRename}
            onDone={() => setRenaming(false)}
            onCancel={() => setRenaming(false)}
          />
        </div>
      )}

      <StatGrid testId="fleet-detail-stats">
        <StatTile
          label="Devices"
          value={fleet.device_count}
          icon={Laptop}
          intent="neutral"
          href={devicesHref}
          testId="fleet-detail-device-count"
        />
        <StatTile
          label="Degraded"
          value={fleet.degraded_count}
          icon={TriangleAlert}
          intent="auto"
          positiveIntent="warn"
          caption={
            fleet.degraded_count > 0
              ? "Offline, silent or behind on policy"
              : undefined
          }
          testId="fleet-detail-degraded-count"
        />
      </StatGrid>

      {isEmpty ? (
        <EmptyState
          icon={Laptop}
          title="No devices in this fleet yet"
          description="Enroll a device, then move it into this fleet from the Devices page. Posture and activity appear once a device reports in."
          primaryAction={{
            label: "Enroll device",
            onClick: () => setEnrollOpen(true),
            testId: "fleet-empty-enroll",
          }}
          secondaryAction={{ label: "Go to Devices", href: devicesHref }}
          variant="page"
          testId="fleet-detail-empty"
        />
      ) : (
        <>
          <ObservabilityPage
            scope="fleet"
            workspaceId={workspaceId}
            projectId={projectId}
            fleetId={fleetId}
            eventsScope={{
              kind: "project",
              workspaceId: workspace.workspace_id,
              projectId: project.project_id,
            }}
          />

          <SectionCard
            title="Devices"
            icon={Laptop}
            titleAs="h2"
            meta={
              fleet.devices.length < fleet.device_count
                ? `Showing ${fleet.devices.length} of ${fleet.device_count}`
                : undefined
            }
            actions={
              <Button variant="ghost" size="sm" render={<Link href={devicesHref} />}>
                All devices
              </Button>
            }
            testId="fleet-detail-devices"
          >
            <ul className="divide-y divide-border">
              {fleet.devices.map((d) => (
                <li
                  key={d.device_id}
                  data-testid="fleet-device-row"
                  data-device-id={d.device_id}
                  className="flex items-center justify-between gap-4 py-2"
                >
                  <EntityLink
                    kind="device"
                    id={d.device_id}
                    href={`${projectBase}/devices/${encodeURIComponent(d.device_id)}`}
                    copyable
                  />
                  <span className="shrink-0 text-meta text-fg-secondary">
                    Last heartbeat {formatLastSeen(d.last_heartbeat_at).toLowerCase()}
                  </span>
                </li>
              ))}
            </ul>
          </SectionCard>
        </>
      )}

      <EnrollDeviceSheet
        open={enrollOpen}
        onOpenChange={setEnrollOpen}
        mode="sheet"
        projectId={projectId}
        workspaceId={workspaceId}
        onDeviceEnrolled={() => fleetQ.refetch()}
      />
    </div>
  )
}

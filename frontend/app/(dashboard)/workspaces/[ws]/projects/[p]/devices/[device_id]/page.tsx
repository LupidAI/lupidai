"use client"
/**
 * Device detail page — EV-FE-DEVICE-DETAIL (A.6), restyled in the UX
 * overhaul (W3-T8).
 *
 * Route: `/workspaces/[ws]/projects/[p]/devices/[device_id]`.
 *
 * Composition:
 *   - `<DeviceDetailHeader>` — `PageHeader` (hostname, state badge, copyable
 *     UUID, Actions ⋯ with Move to fleet) plus a `KeyValueList` of details.
 *     Polls `GET /devices/:id` every 30s.
 *   - `<DeviceHealthBanner>` — ONE reconciled status line from heartbeat,
 *     policy fetch and the last DEVICE-ORIGINATED event (UX-23). Withheld
 *     when healthy.
 *   - A "Needs attention" callout counting `endpoint_identity_unresolved`
 *     events on this device in the last 7 days (events, not distinct
 *     processes), deep-linking to the project's event explorer filtered
 *     to this device and event type.
 *   - `<DevicePolicyCard>` — the Cedar policy the device enforces.
 *   - `<EventExplorer>` (R12c) forced to this device.
 *
 * Cedar gate: `ProjectDevicesRead`. `fallback="hide"` per the alert-detail
 * page convention so denied operators don't see the empty shell flash.
 * `ProjectDevicesWrite` (from `useEffectiveActions`) gates the Actions menu.
 */
import { useEffect, useState } from "react"
import { useQuery } from "@tanstack/react-query"
import Link from "next/link"
import { ArrowRight, TriangleAlert } from "lucide-react"

import { api } from "@/lib/api"
import { ActionGate } from "@/components/action-gate"
import { DeviceDetailHeader } from "@/components/devices/device-detail-header"
import {
  DeviceHealthBanner,
  lastDeviceOriginatedEventAt,
} from "@/components/devices/device-health-banner"
import { DevicePolicyCard } from "@/components/devices/device-policy-card"
import { ErrorState } from "@/components/error-state"
import { EventExplorer } from "@/components/events/event-explorer"
import { PageSkeleton } from "@/components/page-skeleton"
import { useProjectContext } from "@/contexts/project-context"
import { useWorkspaceContext } from "@/contexts/workspace-context"
import { useEffectiveActions } from "@/hooks/use-effective-actions"
import { EMPTY_FILTERS, buildEventsQuery, type EventsScope } from "@/lib/events"
import type { Device } from "@/lib/types"

export const DEVICE_HEADER_REFETCH_MS = 30_000

/** Event type the endpoint plane emits for a process it could not identify. */
export const UNIDENTIFIED_EVENT_TYPE = "endpoint_identity_unresolved"

/**
 * Page size of the newest-device-event probe. Central-generated lifecycle
 * rows (`device_silent` etc.) are skipped client-side, so one row is not
 * enough; five covers a silence → recovery → silence run without paying
 * for a real page.
 */
export const LAST_EVENT_PROBE_LIMIT = 5

interface PageParams {
  ws: string
  p: string
  device_id: string
}

export default function DeviceDetailPage({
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
      <DeviceDetailInner
        workspaceId={resolved.ws}
        projectId={resolved.p}
        deviceId={resolved.device_id}
      />
    </ActionGate>
  )
}

function DeviceDetailInner({
  workspaceId,
  projectId,
  deviceId,
}: {
  workspaceId: string
  projectId: string
  deviceId: string
}) {
  const { workspace } = useWorkspaceContext()
  const { project } = useProjectContext()
  const effective = useEffectiveActions({ kind: "project", id: projectId })
  const canWrite = effective?.actions?.has("ProjectDevicesWrite") ?? false

  const deviceQ = useQuery<Device>({
    queryKey: ["device", workspaceId, projectId, deviceId],
    queryFn: () => api.devices.get(deviceId),
    refetchInterval: DEVICE_HEADER_REFETCH_MS,
    // 30s polling cadence; treat data as fresh for half that so a
    // tab-foreground refetch isn't redundant with the most recent
    // background tick.
    staleTime: DEVICE_HEADER_REFETCH_MS / 2,
  })

  const eventsScope: EventsScope = {
    kind: "project",
    workspaceId: workspace.workspace_id,
    projectId: project.project_id,
  }

  // `endpoint_identity_unresolved` events for this device in the last 7
  // days. The backend emits one such event per affected source event
  // (`routes/endpoint_logs.rs`), so `total` counts EVENTS, not distinct
  // processes — the callout copy says so. One cheap request (limit=1);
  // only the server-side `total` is read.
  const unidentifiedQ = useQuery({
    queryKey: ["device", workspaceId, projectId, deviceId, "unidentified-count"],
    queryFn: () =>
      api.events.list(
        eventsScope,
        buildEventsQuery(
          { ...EMPTY_FILTERS, eventTypes: [UNIDENTIFIED_EVENT_TYPE], devices: [deviceId], range: "7d" },
          { limit: 1 },
        ),
      ),
    enabled: deviceQ.isSuccess,
    refetchInterval: DEVICE_HEADER_REFETCH_MS,
    staleTime: DEVICE_HEADER_REFETCH_MS / 2,
    retry: false,
  })
  const unidentifiedCount = unidentifiedQ.data?.total ?? 0

  // Newest event the DEVICE ITSELF sent (UX-23, W3P-T6). `health.last_segment_at`
  // only covers shield audit segments; the banner folds in this timestamp so
  // it never says "no traffic" above a feed that lists events.
  //
  // Only device-originated events count: the probe is pinned to the
  // endpoint plane (so sdk-plane `policy_updated` / `api_key_minted` rows
  // central writes about the device are out), and central's own
  // device-lifecycle signals that also land on the endpoint plane
  // (`device_silent`, `device_recovered`, …) are skipped client-side —
  // timing a "no heartbeat" alert as "traffic" was exactly the UX-23
  // contradiction. A small page (`LAST_EVENT_PROBE_LIMIT`) is fetched and
  // the first device-originated event wins; only its `ts` is read.
  // `range: "all"` so an older last event still counts as known.
  const lastEventQ = useQuery({
    queryKey: ["device", workspaceId, projectId, deviceId, "last-event"],
    queryFn: () =>
      api.events.list(
        eventsScope,
        buildEventsQuery(
          { ...EMPTY_FILTERS, planes: ["endpoint"], devices: [deviceId], range: "all" },
          { limit: LAST_EVENT_PROBE_LIMIT },
        ),
      ),
    enabled: deviceQ.isSuccess,
    refetchInterval: DEVICE_HEADER_REFETCH_MS,
    staleTime: DEVICE_HEADER_REFETCH_MS / 2,
    retry: false,
  })
  const lastEventAt = lastDeviceOriginatedEventAt(lastEventQ.data?.events)

  if (deviceQ.isLoading) {
    return (
      <div data-testid="device-detail-loading">
        <PageSkeleton variant="page" />
      </div>
    )
  }

  if (deviceQ.isError || !deviceQ.data) {
    return (
      <div data-testid="device-detail-error">
        <ErrorState
          title="Couldn't load this device"
          description="The device may have been removed, or the request failed. Try again."
          onRetry={() => deviceQ.refetch()}
        />
      </div>
    )
  }

  const device = deviceQ.data
  // Task A7 — composite Shield health is inlined on `GET /devices/:id`
  // (see A4), so we read it off the existing device query rather than
  // firing a second `/devices/:id/health` request. When absent (older
  // payloads) the banner is withheld.
  const health = device.health
  // Route-param workspace id, NOT `workspace.slug`: slug URLs resolve to
  // "Access denied" on the audit page (W3P-T6), and this matches the
  // "Open Policies" link in `DevicePolicyCard`.
  const projectBase = `/workspaces/${encodeURIComponent(
    workspaceId,
  )}/projects/${encodeURIComponent(projectId)}`
  const reviewHref = `${projectBase}/audit?${new URLSearchParams({
    event_type: UNIDENTIFIED_EVENT_TYPE,
    device_id: deviceId,
  }).toString()}`

  return (
    <div className="flex flex-col gap-6">
      <DeviceDetailHeader
        device={device}
        workspaceId={workspaceId}
        projectId={projectId}
        canWrite={canWrite}
      />
      {health && (
        <DeviceHealthBanner
          health={health}
          enforcement={device.enforcement}
          lastEventAt={lastEventAt}
          reenrollHref={`${projectBase}/devices`}
        />
      )}
      {unidentifiedCount > 0 && (
        <div
          role="status"
          data-testid="device-unidentified-callout"
          className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-status-warn-border bg-status-warn-bg p-3 text-body text-foreground"
        >
          <span className="inline-flex items-center gap-2">
            <TriangleAlert className="size-4 shrink-0 text-status-warn-fg" aria-hidden />
            <span>
              <span className="font-medium">Needs attention:</span>{" "}
              <span data-testid="device-unidentified-count" className="tabular-nums">
                {unidentifiedCount}
              </span>{" "}
              {unidentifiedCount === 1
                ? "event from an unidentified agent process"
                : "events from unidentified agent processes"}{" "}
              in the last 7 days.
            </span>
          </span>
          <Link
            href={reviewHref}
            data-testid="device-unidentified-review"
            className="inline-flex items-center gap-1 font-medium text-foreground underline underline-offset-[3px] decoration-border hover:decoration-foreground"
          >
            Review
            <ArrowRight className="size-3.5" aria-hidden />
          </Link>
        </div>
      )}
      {/* D-1: the policy the device enforces (its device agent's live Cedar
          revision) and whether it fetched it — not the legacy tool policy. */}
      <DevicePolicyCard
        enforcement={device.enforcement}
        workspaceId={workspaceId}
        projectId={projectId}
      />
      {/* R12c (#4 items 7/11): the shared explorer, forced to this device —
          every plane, paged, live, absolute timestamps. */}
      <EventExplorer
        scope={eventsScope}
        forcedFilters={{ devices: [deviceId] }}
        title="Device activity"
        testId="device-events"
      />
    </div>
  )
}

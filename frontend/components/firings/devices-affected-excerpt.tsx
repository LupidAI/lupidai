"use client"
/**
 * DevicesAffectedExcerpt — top-N devices contributing to a firing.
 *
 * Phase 4.5 Task 4.5.1 (additive). Pulls activity rows for the firing's
 * `contributing_event_ids` (capped at 200, mirroring the server-side
 * cap) and groups them by `device_id`. Sorted by per-device event
 * count descending; truncated at top-5 with a `+N more` tail.
 *
 * No real-time polling — single fetch on mount keyed on the firing's
 * event ID set. The wider posture surfaces poll separately.
 */
import { useMemo } from "react"
import { useQuery } from "@tanstack/react-query"

import { api } from "@/lib/api"
import type {
  ActivityResponse,
  ActivityRow,
  ProjectFiringDetail,
} from "@/lib/types"

export interface DevicesAffectedExcerptProps {
  firing: ProjectFiringDetail
  workspaceId: string
  projectId: string
}

const EVENT_ID_CAP = 200
const TOP_N = 5

interface DeviceTally {
  deviceId: string
  count: number
  lastSeen: string
}

function tallyDevices(rows: ActivityRow[]): DeviceTally[] {
  const map = new Map<string, DeviceTally>()
  for (const r of rows) {
    if (!r.device_id) continue
    const existing = map.get(r.device_id)
    if (existing) {
      existing.count += 1
      if (r.ts > existing.lastSeen) existing.lastSeen = r.ts
    } else {
      map.set(r.device_id, {
        deviceId: r.device_id,
        count: 1,
        lastSeen: r.ts,
      })
    }
  }
  return Array.from(map.values()).sort((a, b) => b.count - a.count)
}

export function DevicesAffectedExcerpt({
  firing,
  workspaceId,
  projectId,
}: DevicesAffectedExcerptProps) {
  const eventIds = useMemo(
    () => (firing.contributing_event_ids ?? []).slice(0, EVENT_ID_CAP),
    [firing.contributing_event_ids],
  )

  const {
    data,
    isLoading,
    isError,
  } = useQuery<ActivityResponse>({
    queryKey: [
      "firing-devices-affected",
      workspaceId,
      projectId,
      firing.alert_id,
      eventIds,
    ],
    queryFn: () =>
      api.activity.list(
        { kind: "project", workspaceId, projectId },
        { event_id_in: eventIds, limit: EVENT_ID_CAP },
      ),
    enabled: eventIds.length > 0,
    // No polling — the firing's `contributing_event_ids` set is frozen
    // for the lifetime of the firing detail page.
    refetchInterval: false,
    staleTime: Infinity,
  })

  if (eventIds.length === 0) {
    return (
      <section
        data-testid="devices-affected"
        className="flex h-full flex-col rounded-md border border-border bg-card px-4 py-3"
      >
        <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
          Devices affected
        </h3>
        <p
          data-testid="devices-affected-empty"
          className="mt-2 text-sm text-muted-foreground"
        >
          No contributing events for this firing.
        </p>
      </section>
    )
  }

  const tallies = tallyDevices(data?.events ?? [])
  const top = tallies.slice(0, TOP_N)
  const overflow = Math.max(0, tallies.length - TOP_N)

  return (
    <section
      data-testid="devices-affected"
      className="flex h-full flex-col rounded-md border border-border bg-card px-4 py-3"
    >
      <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
        Devices affected
      </h3>

      {isLoading && (
        <p
          data-testid="devices-affected-loading"
          className="mt-2 text-sm text-muted-foreground"
        >
          Loading devices…
        </p>
      )}

      {isError && (
        <p
          data-testid="devices-affected-error"
          className="mt-2 text-sm text-red-600 dark:text-red-400"
        >
          Failed to load devices.
        </p>
      )}

      {!isLoading && !isError && top.length === 0 && (
        <p
          data-testid="devices-affected-empty"
          className="mt-2 text-sm text-muted-foreground"
        >
          No devices observed for this firing&apos;s events.
        </p>
      )}

      {!isLoading && !isError && top.length > 0 && (
        <ul className="mt-2 flex flex-col gap-1.5 text-sm">
          {top.map((t) => (
            <li
              key={t.deviceId}
              data-testid={`devices-affected-row-${t.deviceId}`}
              data-device-id={t.deviceId}
              className="flex items-center justify-between gap-3"
            >
              <span
                className="truncate font-mono text-xs text-foreground"
                title={t.deviceId}
              >
                {t.deviceId}
              </span>
              <span
                className="tabular-nums text-xs text-muted-foreground"
                title="Events from this device in the firing"
              >
                {t.count} events
              </span>
            </li>
          ))}
        </ul>
      )}

      {overflow > 0 && (
        <p
          data-testid="devices-affected-overflow"
          className="mt-2 text-xs text-muted-foreground"
        >
          +{overflow} more
        </p>
      )}
    </section>
  )
}

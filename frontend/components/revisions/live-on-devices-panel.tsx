/**
 * Task I — "Live on device" indicator for an applied CedarPolicy revision.
 *
 * Source: `Revision.live_on_devices` (detail endpoint). The endpoint does not
 * report the Cedar policy it enforces; central records the policy hash it
 * SERVED on each device bundle pull, and `fetched` means that hash equals
 * this revision's policy (a policy-decision sidecar pulling the same agent's
 * bundle also counts). The note from the server is shown verbatim.
 *
 * Polls the revision detail every ~10 s until every device has it or two
 * minutes have passed since the revision went live; then shows
 * "Not confirmed yet — check the device".
 *
 * R-3: posture revisions carry the signal too (keyed on the posture the
 * served bundle carried). A live revision the server sends no signal for
 * shows "Device fetch: unknown" instead of no panel at all.
 */
"use client"

import { useEffect, useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { CheckCircle2, Clock, HelpCircle, MonitorSmartphone } from "lucide-react"

import { api } from "@/lib/api"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { fmtRelative } from "@/lib/format"
import type { DeviceLive, Revision } from "@/lib/types"

export const LIVE_POLL_MS = 10_000
export const LIVE_CONFIRM_WINDOW_MS = 120_000

function allApplied(devices: DeviceLive[] | undefined): boolean {
  return !!devices && devices.length > 0 && devices.every((d) => d.fetched)
}

const LIVE_STATES = new Set(["applied", "live", "rolling_out"])

/** R-3: show the panel when the server sent a device signal, or when the
 *  revision is in effect (then "unknown" beats saying nothing). */
export function shouldShowLiveOnDevices(rev: Revision): boolean {
  return rev.live_on_devices !== undefined || rev.is_live || LIVE_STATES.has(rev.state)
}

export function LiveOnDevicesPanel({
  wsId,
  projectId,
  revisionId,
  rev,
}: {
  wsId: string
  projectId: string
  revisionId: string
  rev: Revision
}) {
  const [mountedAt] = useState(() => Date.now())
  const appliedAt = Date.parse(rev.state_changed_at)
  const deadline = Math.max(
    Number.isNaN(appliedAt) ? mountedAt : appliedAt + LIVE_CONFIRM_WINDOW_MS,
    mountedAt + LIVE_POLL_MS,
  )
  const [now, setNow] = useState(() => Date.now())
  const expired = now >= deadline

  // Shares the detail query cache; only this observer polls.
  const tracked = rev.live_on_devices !== undefined
  const q = useQuery<Revision>({
    queryKey: ["revision", wsId, projectId, revisionId],
    queryFn: () => api.revisions.get(wsId, projectId, revisionId),
    initialData: rev,
    // Nothing to wait for when the server sends no device signal.
    enabled: tracked,
    refetchInterval: (query) =>
      allApplied(query.state.data?.live_on_devices) || Date.now() >= deadline
        ? false
        : LIVE_POLL_MS,
  })

  const done = allApplied(q.data?.live_on_devices)
  useEffect(() => {
    if (done || expired) return
    const t = setTimeout(() => setNow(Date.now()), Math.max(0, deadline - Date.now()))
    return () => clearTimeout(t)
  }, [deadline, done, expired])

  const devices = q.data?.live_on_devices ?? rev.live_on_devices ?? []
  const note = q.data?.live_on_devices_note ?? rev.live_on_devices_note

  return (
    <Card data-testid="live-on-devices-panel" className="bg-card">
      <CardHeader className="pb-3">
        <CardTitle className="text-sm font-medium flex items-center gap-2">
          <MonitorSmartphone className="size-4" />
          Live on device
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-3">
        {!tracked ? (
          <p
            className="flex items-start gap-2 text-xs text-muted-foreground"
            data-testid="live-on-devices-unknown"
          >
            <HelpCircle className="size-3.5 mt-0.5 shrink-0" />
            <span>
              Device fetch: unknown. Lupid does not track device pickup for
              this kind of change; check the device&apos;s page for the policy
              it last fetched.
            </span>
          </p>
        ) : devices.length === 0 ? (
          <p className="text-xs text-muted-foreground" data-testid="live-on-devices-none">
            No endpoint device is bound to this agent.
          </p>
        ) : (
          <ul className="space-y-2">
            {devices.map((d) => (
              <li
                key={d.device_id}
                data-testid={`live-device-${d.device_id}`}
                className="flex items-start gap-2 text-xs"
              >
                {d.fetched ? (
                  <CheckCircle2 className="size-3.5 mt-0.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
                ) : (
                  <Clock className="size-3.5 mt-0.5 text-amber-600 dark:text-amber-400 shrink-0" />
                )}
                <div className="min-w-0 space-y-0.5">
                  <div className="font-medium text-foreground">
                    {d.hostname ?? d.device_id.slice(0, 12)}
                  </div>
                  <div data-testid={`live-device-status-${d.device_id}`} className="text-muted-foreground">
                    {d.fetched
                      ? "Fetched — the device fetched this change."
                      : expired
                        ? "Not confirmed yet — check the device."
                        : "Waiting for the device to fetch the new policy…"}
                  </div>
                  <div className="text-meta text-fg-secondary">
                    <span title={d.bundle_fetched_at ?? undefined}>
                      {d.bundle_fetched_at
                        ? `last policy fetch ${fmtRelative(d.bundle_fetched_at)}`
                        : "no policy fetch recorded"}
                    </span>
                    {d.last_seen && (
                      <span title={d.last_seen}>{` · last heartbeat ${fmtRelative(d.last_seen)}`}</span>
                    )}
                  </div>
                </div>
              </li>
            ))}
          </ul>
        )}
        {note && <p className="text-meta text-fg-secondary">{note}</p>}
      </CardContent>
    </Card>
  )
}

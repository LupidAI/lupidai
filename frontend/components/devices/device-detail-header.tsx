"use client"
/**
 * DeviceDetailHeader.
 *
 * The device page's `PageHeader` (UX overhaul W3-T8, plan §6):
 *   - hostname as the h1 (device id as the fallback), the device icon
 *   - a `StatusBadge` (domain `device_state`) resolved from the same
 *     snapshot logic `<DeviceStateChip>` uses (`resolveDeviceState`)
 *   - the UUID as a mono value with a copy button in the meta row
 *   - an Actions ⋯ menu with "Move to fleet…" (the one device action the
 *     API has today, `api.devices.setFleet`), confirmed through
 *     `ConfirmActionDialog`. "Revoke device" has no API call yet and is
 *     deferred — it is not rendered.
 *   - a `KeyValueList` of details: last heartbeat, platform, engine
 *     version, fleet, enrolled. The legacy tool-policy `policy_version` is
 *     not shown (D-1): the device enforces its device agent's Cedar policy,
 *     shown by `<DevicePolicyCard>` with the live revision.
 *
 * Notes:
 *   1. Fleet membership comes from the joined `fleet_name` (VG-16).
 *   2. `policy_applied_at` IS serialised by `GET /devices/:id`
 *      (`device.rs:633`) but is `null` until the device reports back
 *      (N20). We pass it through; the state logic treats `null` + a
 *      reported `policy_version` as "has policy" rather than "stale".
 *   3. Workspace `latest_version` for the `drift` state is sourced from the
 *      workspace-posture query via the shared TanStack key
 *      `["workspace", wsId, "posture"]`, matching
 *      `projects[].project_id === projectId`.
 */
import * as React from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Boxes } from "lucide-react"
import { toast } from "sonner"

import { api } from "@/lib/api"
import { ConfirmActionDialog } from "@/components/confirm-action-dialog"
import {
  resolveDeviceState,
  type DeviceSnapshot,
} from "@/components/devices/device-state-chip"
import { PageHeader } from "@/components/page-header"
import { CopyValueButton, KeyValueList } from "@/components/ui/key-value-list"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { StatusBadge } from "@/components/ui/status-badge"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import { fmtDateTime } from "@/lib/format"
import { formatLastSeen } from "@/lib/humanize"
import type { Device, Fleet, WorkspacePosture } from "@/lib/types"

export interface DeviceDetailHeaderProps {
  device: Device
  /**
   * Route-derived workspace id; required so the header can read the
   * shared posture query for the drift baseline. Comes from the
   * parent page's resolved `params.ws`.
   */
  workspaceId: string
  /**
   * Route-derived project id; used to pick `projects[].latest_version`
   * out of the workspace-posture response. Comes from the parent
   * page's resolved `params.p`.
   */
  projectId: string
  /**
   * Whether the operator holds `ProjectDevicesWrite`. Gates the Actions
   * menu (Move to fleet). Defaults to false — read-only header.
   */
  canWrite?: boolean
}

/**
 * Polling cadence for the posture query when read from the device
 * detail header. Matches the posture dashboard's `POLL_INTERVAL_MS` so
 * we share the same TanStack cache entry — no extra round-trips when
 * both the posture dashboard and the device detail page are open.
 */
export const DEVICE_HEADER_POSTURE_REFETCH_MS = 30_000

/** Sentinel for "no fleet" in the move dialog's select. */
const NO_FLEET = "__none__"

function deviceToSnapshot(
  device: Device,
  workspaceLatestVersion: string | null,
): DeviceSnapshot {
  return {
    lastHeartbeatAt: device.last_heartbeat_at,
    policyVersion: device.policy_version || null,
    // N20: pass the real value (null until the device reports back).
    policyAppliedAt: device.policy_applied_at ?? null,
    launcherVersion: device.launcher_version ?? null,
    workspaceLatestVersion,
    status: device.status,
  }
}

function engineVersionText(device: Device): string | null {
  const version = device.engine_version || device.launcher_version || null
  if (!version) return null
  return [
    version,
    device.engine_build_id ? `(build ${device.engine_build_id.slice(0, 12)})` : null,
    device.engine_below_minimum
      ? `— below minimum ${device.engine_min_version}`
      : device.engine_update_available
        ? `— update available: ${device.engine_target_version}`
        : null,
  ]
    .filter(Boolean)
    .join(" ")
}

export function DeviceDetailHeader({
  device,
  workspaceId,
  projectId,
  canWrite = false,
}: DeviceDetailHeaderProps): React.JSX.Element {
  const qc = useQueryClient()

  // Shared posture cache entry — same query key the posture dashboard
  // uses (`components/observability/posture-dashboard.tsx`). `retry: false`
  // matches the dashboard: a Cedar-denied posture read must not spin, and a
  // transient failure degrades the state to online/silent/stale.
  const postureQ = useQuery<WorkspacePosture>({
    queryKey: ["workspace", workspaceId, "posture"],
    queryFn: () => api.workspaces.getPosture(workspaceId),
    enabled: typeof workspaceId === "string" && workspaceId.length > 0,
    refetchInterval: DEVICE_HEADER_POSTURE_REFETCH_MS,
    staleTime: DEVICE_HEADER_POSTURE_REFETCH_MS / 2,
    retry: false,
  })
  const workspaceLatestVersion =
    postureQ.data?.projects.find((p) => p.project_id === projectId)
      ?.latest_version ?? null

  const snapshot = deviceToSnapshot(device, workspaceLatestVersion)
  const state = resolveDeviceState(snapshot, new Date())
  const displayName = device.machine_hostname || device.device_id

  // ── Move to fleet ───────────────────────────────────────────────────────
  const [moveOpen, setMoveOpen] = React.useState(false)
  const [targetFleet, setTargetFleet] = React.useState<string>(NO_FLEET)
  const currentFleetId = device.fleet_id ?? null

  const fleetsQ = useQuery<Fleet[]>({
    queryKey: ["fleets", workspaceId, projectId],
    queryFn: () => api.fleets.list(workspaceId, projectId),
    enabled: canWrite && moveOpen,
    staleTime: 30_000,
  })
  const fleets = fleetsQ.data ?? []

  const moveMutation = useMutation({
    mutationFn: (fleetId: string | null) => api.devices.setFleet(device.device_id, fleetId),
    onSuccess: async (_data, fleetId) => {
      const target =
        fleetId === null ? "no fleet" : (fleets.find((f) => f.id === fleetId)?.name ?? "the fleet")
      toast.success(`Moved ${displayName} to ${target}`)
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["device", workspaceId, projectId, device.device_id] }),
        qc.invalidateQueries({ queryKey: ["devices"] }),
        qc.invalidateQueries({ queryKey: ["fleets"] }),
      ])
    },
  })

  const openMove = () => {
    setTargetFleet(currentFleetId ?? NO_FLEET)
    setMoveOpen(true)
  }
  const targetChanged = (targetFleet === NO_FLEET ? null : targetFleet) !== currentFleetId
  const targetName =
    targetFleet === NO_FLEET
      ? "no fleet (individual)"
      : (fleets.find((f) => f.id === targetFleet)?.name ?? "the selected fleet")

  const engineText = engineVersionText(device)

  return (
    <>
      <PageHeader
        icon={ENTITY_ICONS.device}
        eyebrow="Device"
        title={<span className="min-w-0 truncate">{displayName}</span>}
        status={
          <StatusBadge
            domain="device_state"
            value={state}
            data-state={state}
            testId="device-state-chip"
          />
        }
        description={
          device.fleet_name
            ? `In fleet ${device.fleet_name}. Governed by the project's Cedar shell rules.`
            : "Not in a fleet. Governed by the project's Cedar shell rules."
        }
        meta={
          <span className="inline-flex min-w-0 items-center gap-1">
            <span className="text-fg-tertiary">ID</span>
            <code
              data-testid="device-detail-header-id"
              className="min-w-0 truncate font-mono text-meta normal-case tracking-normal text-fg-secondary"
              title={device.device_id}
            >
              {device.device_id}
            </code>
            <CopyValueButton
              value={device.device_id}
              label="Copy device ID"
              testId="device-detail-header-copy-id"
            />
          </span>
        }
        overflowActions={
          canWrite
            ? [
                {
                  label: "Move to fleet…",
                  icon: Boxes,
                  onSelect: openMove,
                  testId: "device-action-move-fleet",
                },
              ]
            : undefined
        }
        overflowLabel="Device actions"
        testId="device-detail-header"
      />

      <section
        aria-label="Device details"
        data-testid="device-detail-facts"
        className="rounded-lg border border-border bg-card p-4 shadow-card"
      >
        <KeyValueList
          layout="stacked"
          columns={3}
          items={[
            {
              label: "Last heartbeat",
              testId: "device-detail-header-heartbeat",
              value: formatLastSeen(device.last_heartbeat_at),
            },
            {
              label: "Platform",
              testId: "device-detail-header-platform",
              value: device.platform || null,
            },
            {
              label: "Engine version",
              testId: "device-detail-header-launcher",
              value: engineText,
              mono: true,
            },
            {
              label: "Fleet",
              testId: "device-detail-header-fleet",
              value: device.fleet_name || "Not in a fleet",
            },
            {
              label: "Enrolled",
              testId: "device-detail-header-enrolled",
              value: device.enrolled_at ? fmtDateTime(device.enrolled_at) : null,
            },
          ]}
        />
      </section>

      <ConfirmActionDialog
        open={moveOpen}
        onOpenChange={(o) => {
          setMoveOpen(o)
          if (!o) moveMutation.reset()
        }}
        title="Move device to a fleet"
        tone="warning"
        applies="now"
        confirmLabel="Move device"
        pending={moveMutation.isPending}
        testId="device-move-fleet-dialog"
        consequence={
          <div className="space-y-3">
            <p>
              {displayName} will take the engine and policy settings of {targetName}.
              Its history and enrollment stay as they are.
            </p>
            <Select
              value={targetFleet}
              onValueChange={(v) => setTargetFleet(v ?? NO_FLEET)}
              items={[
                { value: NO_FLEET, label: "No fleet (individual)" },
                ...fleets.map((f) => ({
                  value: f.id,
                  label: f.id === currentFleetId ? `${f.name} (current)` : f.name,
                })),
              ]}
            >
              <SelectTrigger
                aria-label="Target fleet"
                data-testid="device-move-fleet-select"
                className="w-full"
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value={NO_FLEET}>No fleet (individual)</SelectItem>
                {fleets.map((f) => (
                  <SelectItem key={f.id} value={f.id} data-testid={`device-move-fleet-option-${f.id}`}>
                    {f.name}
                    {f.id === currentFleetId ? " (current)" : ""}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            {fleetsQ.isLoading && (
              <p className="text-meta text-fg-tertiary">Loading fleets…</p>
            )}
            {!fleetsQ.isLoading && fleets.length === 0 && (
              <p className="text-meta text-fg-tertiary">
                This project has no fleets yet. You can still remove the device from its fleet.
              </p>
            )}
            {!targetChanged && (
              <p className="text-meta text-fg-tertiary">Pick a different fleet to move the device.</p>
            )}
          </div>
        }
        onConfirm={async () => {
          if (!targetChanged) {
            throw new Error("Pick a different fleet first. Nothing was changed.")
          }
          await moveMutation.mutateAsync(targetFleet === NO_FLEET ? null : targetFleet)
        }}
      />
    </>
  )
}

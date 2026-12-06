"use client"

/**
 * VG-16 — per-device "Move to fleet" control.
 *
 * A small dropdown, rendered in the device row's action cell, that lets an
 * operator move the device into any fleet in the project (populated from
 * `api.fleets.list`) or clear it back to "Individual" via
 * `api.devices.setFleet(deviceId, null)`.
 *
 * Data flow:
 *   - The mutation calls `api.devices.setFleet` → `PATCH /devices/:id`.
 *   - On success we invalidate the project devices + fleets query keys so
 *     the (polling) `<DevicesList>` refetches and the device visibly moves
 *     to its new section.
 *   - On error (e.g. 404 for a foreign-project fleet, or 403 for a scoped
 *     operator) we surface the backend message as a toast.
 *
 * Pure-ish: takes the `device` + the project `fleets` as props so the
 * grouped/flat list stays presentational; the only side effects are the
 * mutation + toast. Guarded by `data-testid` hooks for Playwright.
 */

import { useMutation, useQueryClient } from "@tanstack/react-query"
import { ChevronsUpDown, Loader2 } from "lucide-react"
import { toast } from "sonner"

import { api } from "@/lib/api"
import type { Device, Fleet } from "@/lib/types"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"

export interface DeviceFleetControlProps {
  device: Device
  /** Fleets available in the project (from `api.fleets.list`). */
  fleets: Fleet[]
}

export function DeviceFleetControl({
  device,
  fleets,
}: DeviceFleetControlProps): React.JSX.Element {
  const qc = useQueryClient()

  const mutation = useMutation({
    mutationFn: (fleetId: string | null) =>
      api.devices.setFleet(device.device_id, fleetId),
    onSuccess: (_data, fleetId) => {
      const target =
        fleetId === null
          ? "Individual"
          : fleets.find((f) => f.id === fleetId)?.name ?? "fleet"
      toast.success(`Moved ${deviceLabel(device)} to ${target}`)
      // The devices/fleets lists poll on their own, but invalidate so the
      // move reflects immediately rather than on the next poll tick.
      qc.invalidateQueries({ queryKey: ["devices"] })
      qc.invalidateQueries({ queryKey: ["fleets"] })
    },
    onError: (err: unknown) => {
      const message =
        err instanceof Error ? err.message : "Failed to move device"
      toast.error(message)
    },
  })

  const currentFleetId = device.fleet_id ?? null

  return (
    <DropdownMenu>
      <DropdownMenuTrigger
        data-testid={`device-fleet-control-${device.device_id}`}
        disabled={mutation.isPending}
        className="inline-flex items-center gap-1 h-7 rounded-md border border-border px-2 text-body text-muted-foreground hover:text-foreground hover:bg-muted/40 focus:outline-none focus:ring-1 focus:ring-ring disabled:opacity-50"
      >
        {mutation.isPending ? (
          <Loader2 className="size-3 animate-spin" aria-hidden />
        ) : (
          <ChevronsUpDown className="size-3" aria-hidden />
        )}
        <span className="truncate max-w-28">
          {device.fleet_name ?? "Move to fleet"}
        </span>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-48">
        <DropdownMenuLabel>Move to fleet</DropdownMenuLabel>
        <DropdownMenuSeparator />
        {fleets.length === 0 ? (
          <DropdownMenuItem disabled>No fleets in this project</DropdownMenuItem>
        ) : (
          fleets.map((f) => (
            <DropdownMenuItem
              key={f.id}
              data-testid={`device-fleet-option-${device.device_id}-${f.id}`}
              disabled={f.id === currentFleetId || mutation.isPending}
              onSelect={() => mutation.mutate(f.id)}
            >
              <span className="truncate">{f.name}</span>
            </DropdownMenuItem>
          ))
        )}
        <DropdownMenuSeparator />
        <DropdownMenuItem
          data-testid={`device-fleet-remove-${device.device_id}`}
          disabled={currentFleetId === null || mutation.isPending}
          onSelect={() => mutation.mutate(null)}
        >
          Remove from fleet
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

function deviceLabel(d: Device): string {
  return d.machine_hostname || `${d.device_id.slice(0, 12)}…`
}

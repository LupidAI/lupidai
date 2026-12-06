"use client"

/**
 * R09/R10 (issues #9, #10) — a device's engine version with its upgrade
 * state. The version is what the engine reports in every heartbeat
 * (`engine_version`; falls back to the enrol-time `launcher_version` for
 * devices that have not heartbeated on a newer central). The flags are
 * computed server-side against the effective fleet→project policy.
 */

import { Chip } from "@/components/chip"
import type { Device } from "@/lib/types"

export function engineVersionOf(device: Device): string | null {
  return device.engine_version || device.launcher_version || null
}

export function EngineVersion({ device }: { device: Device }) {
  const version = engineVersionOf(device)
  const build = device.engine_build_id ? device.engine_build_id.slice(0, 12) : null
  return (
    <span
      className="inline-flex flex-wrap items-center gap-1.5"
      data-testid={`engine-version-${device.device_id}`}
    >
      <span
        className="font-mono tabular-nums"
        title={build ? `build ${build}${device.engine_platform ? ` · ${device.engine_platform}` : ""}` : undefined}
      >
        {version ?? "—"}
      </span>
      {device.engine_below_minimum ? (
        <Chip
          tone="danger"
          className="py-px text-meta"
          data-testid={`engine-below-min-${device.device_id}`}
        >
          Below minimum {device.engine_min_version}
        </Chip>
      ) : device.engine_update_available ? (
        <Chip
          tone="warn"
          className="py-px text-meta"
          data-testid={`engine-update-${device.device_id}`}
        >
          Update to {device.engine_target_version}
        </Chip>
      ) : null}
    </span>
  )
}

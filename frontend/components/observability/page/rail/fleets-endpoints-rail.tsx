"use client";
/**
 * FleetsEndpointsRail — Task 1.8.
 *
 * Vertical rail listing fleets and individual (un-fleeted) devices. Each
 * fleet header shows "📦 <name> (<count>)"; orphan devices land under an
 * "Individual (<count>)" header. Each device row carries a small status dot
 * coloured by shield_health:
 *   - denied / host_offline      → red
 *   - shield_quiet / shield_broken → yellow
 *   - everything else            → green
 *
 * Clicking a device button emits `onEndpointClick(id)`; clicking a fleet
 * header emits `onFleetClick(id)`.
 *
 * W6P-T5 (principle 7, names not ids): `name` is the device's hostname as
 * resolved by the caller (fallback: a short id). The row never shows a raw
 * UUID as its label; the full id rides along as the button's tooltip. Dot
 * colours come from the status registry (`lib/status.ts`) and each dot
 * carries a text label for assistive tech.
 */

import { useMemo } from "react";

import { INTENT_STYLES, type Intent } from "@/lib/status";
import { cn } from "@/lib/utils";

// ─── Types ────────────────────────────────────────────────────────────────────

interface Device {
  id: string;
  name: string;
  shield_health: string;
}

interface Fleet {
  id: string;
  name: string;
  device_ids: string[];
}

interface Props {
  data: { fleets: Fleet[]; devices_health: Device[] };
  onEndpointClick: (id: string) => void;
  onFleetClick: (id: string) => void;
}

// ─── Component ────────────────────────────────────────────────────────────────

export function FleetsEndpointsRail({
  data,
  onEndpointClick,
  onFleetClick,
}: Props) {
  const { fleetGroups, individuals } = useMemo(() => {
    const inFleet = new Set<string>();
    const fleetGroups = data.fleets.map((f) => {
      const devices = f.device_ids
        .map((id) => data.devices_health.find((d) => d.id === id))
        .filter((d): d is Device => !!d);
      devices.forEach((d) => inFleet.add(d.id));
      return { fleet: f, devices };
    });
    const individuals = data.devices_health.filter((d) => !inFleet.has(d.id));
    return { fleetGroups, individuals };
  }, [data]);

  return (
    <div className="flex flex-col gap-3 p-2 text-xs">
      {fleetGroups.map((g) => (
        <div key={g.fleet.id}>
          <button
            type="button"
            className="w-full text-left font-semibold py-0.5"
            onClick={() => onFleetClick(g.fleet.id)}
            data-testid={`rail-fleet-${g.fleet.id}`}
          >
            📦 {g.fleet.name} ({g.devices.length})
          </button>
          <ul className="pl-3 space-y-0.5">
            {g.devices.map((d) => (
              <li key={d.id}>
                <DeviceButton device={d} onClick={onEndpointClick} />
              </li>
            ))}
          </ul>
        </div>
      ))}
      {individuals.length > 0 && (
        <div>
          <div className="font-semibold py-0.5">
            Individual ({individuals.length})
          </div>
          <ul className="pl-3 space-y-0.5">
            {individuals.map((d) => (
              <li key={d.id}>
                <DeviceButton device={d} onClick={onEndpointClick} />
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

// ─── Device row ───────────────────────────────────────────────────────────────

function DeviceButton({
  device,
  onClick,
}: {
  device: Device;
  onClick: (id: string) => void;
}) {
  const health = healthStatus(device.shield_health);
  return (
    <button
      type="button"
      className="flex w-full min-w-0 items-center gap-1.5 text-left hover:underline"
      onClick={() => onClick(device.id)}
      title={device.name === device.id ? device.id : `${device.name} · ${device.id}`}
      data-testid={`rail-endpoint-${device.id}`}
    >
      <Dot intent={health.intent} label={health.label} />
      <span className="min-w-0 truncate">{device.name}</span>
    </button>
  );
}

// ─── Dot ──────────────────────────────────────────────────────────────────────

/** Rail health → status intent + plain label. */
export function healthStatus(health: string): { intent: Intent; label: string } {
  switch (health) {
    case "denied":
      return { intent: "danger", label: "Blocked" };
    case "host_offline":
      return { intent: "danger", label: "Offline" };
    case "shield_quiet":
      return { intent: "warn", label: "Silent" };
    case "shield_broken":
      return { intent: "warn", label: "Degraded" };
    default:
      return { intent: "ok", label: "Healthy" };
  }
}

function Dot({ intent, label }: { intent: Intent; label: string }) {
  return (
    <span
      role="img"
      aria-label={label}
      data-intent={intent}
      className={cn("inline-block size-2 shrink-0 rounded-full", INTENT_STYLES[intent].dot)}
    />
  );
}

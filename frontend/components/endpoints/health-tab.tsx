"use client";
/**
 * Device health band (UX-40, W3-T7).
 *
 * Five StatTiles — Active / Silent / Offline / Policy out of date /
 * Outdated engine — derived client-side from the project-scoped device
 * list. Each tile explains its state (tooltip + caption) and links to the
 * Devices page filtered by `?state=` so the number is always drillable
 * (Principle 1: signal before text).
 *
 * The band is a pure component: the Devices page already owns the device
 * query, so it passes the rows in. `useProjectDevices` is the shared query
 * (same key as `<DevicesList>`) for callers that only need the counts —
 * e.g. the endpoint project home's "Devices healthy / total" tile.
 *
 * Counts are derived client-side; acceptable while fleets are O(100s). The
 * scale-out path is a `/projects/:id/posture` rollup endpoint.
 */
import { useMemo } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  Activity,
  CloudOff,
  RefreshCw,
  VolumeX,
  WifiOff,
  type LucideIcon,
} from "lucide-react";

import { api } from "@/lib/api";
import {
  resolveDeviceState,
  type DeviceSnapshot,
  type DeviceState,
} from "@/components/devices/device-state-chip";
import { StatGrid } from "@/components/dashboard/stat-grid";
import { StatTile, type StatIntent } from "@/components/ui/stat-tile";
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from "@/components/ui/tooltip";
import type { Device } from "@/lib/types";
import { cn } from "@/lib/utils";

// ─── Shared query ───────────────────────────────────────────────────────────

/** Shared query key with `<DevicesList>` so React Query dedupes. */
export const PROJECT_DEVICES_KEY = (projectId: string) =>
  ["devices", "list", "project", projectId] as const;

/** The project-scoped device list (30s refetch), shared across the page. */
export function useProjectDevices(workspaceId: string, projectId: string) {
  return useQuery({
    queryKey: PROJECT_DEVICES_KEY(projectId),
    queryFn: () =>
      api.devices.list({ workspace_id: workspaceId, project_id: projectId }),
    refetchInterval: 30_000,
    staleTime: 15_000,
  });
}

// ─── State derivation ───────────────────────────────────────────────────────

export function deviceToSnapshot(d: Device): DeviceSnapshot {
  return {
    lastHeartbeatAt: d.last_heartbeat_at,
    policyVersion: d.policy_version || null,
    // N20: the list endpoint omits `policy_applied_at`; the resolver treats
    // absent + a reported `policy_version` as "has policy".
    policyAppliedAt: d.policy_applied_at ?? null,
    launcherVersion: d.launcher_version ?? null,
    workspaceLatestVersion: null,
    status: d.status,
  };
}

/** Server-computed engine flags win over the heuristic drift check. */
export function resolveListDeviceState(d: Device, now: Date): DeviceState {
  const state = resolveDeviceState(deviceToSnapshot(d), now);
  if (
    state === "online" &&
    (d.engine_below_minimum || d.engine_update_available)
  ) {
    return "drift";
  }
  return state;
}

export type DeviceStateCounts = Record<DeviceState, number>;

export function countDeviceStates(
  devices: Device[],
  now: Date,
): DeviceStateCounts {
  const acc: DeviceStateCounts = {
    online: 0,
    offline: 0,
    silent: 0,
    stale: 0,
    drift: 0,
  };
  for (const d of devices) acc[resolveListDeviceState(d, now)] += 1;
  return acc;
}

// ─── `?state=` URL filter ──────────────────────────────────────────────────

/** Canonical `?state=` value per state (the `lib/status.ts` device_state keys). */
export const DEVICE_STATE_PARAM: Record<DeviceState, string> = {
  online: "active",
  silent: "silent",
  offline: "offline",
  stale: "stale_policy",
  drift: "version_drift",
};

const PARAM_ALIASES: Record<string, DeviceState> = {
  active: "online",
  online: "online",
  healthy: "online",
  silent: "silent",
  offline: "offline",
  disconnected: "offline",
  stale: "stale",
  stale_policy: "stale",
  drift: "drift",
  version_drift: "drift",
  outdated_engine: "drift",
};

/** Parse a `?state=` value (accepts the status-registry aliases); null when unknown. */
export function parseDeviceStateParam(
  raw: string | null | undefined,
): DeviceState | null {
  if (!raw) return null;
  return PARAM_ALIASES[raw.trim().toLowerCase()] ?? null;
}

// ─── Band ───────────────────────────────────────────────────────────────────

interface StateMeta {
  label: string;
  icon: LucideIcon;
  /** Intent for a non-zero count. */
  intent: StatIntent;
  /** One line under the number. */
  caption: string;
  /** Full explanation (tooltip). */
  help: string;
  testId: string;
}

export const DEVICE_STATE_META: Record<DeviceState, StateMeta> = {
  online: {
    label: "Active",
    icon: Activity,
    intent: "ok",
    caption: "Heartbeat in the last 30 min",
    help: "Active: the device sent a heartbeat within the last 30 minutes and has a policy.",
    testId: "endpoints-stat-active",
  },
  silent: {
    label: "Silent",
    icon: VolumeX,
    intent: "warn",
    caption: "No heartbeat for 30 min",
    help: "Silent: no heartbeat for more than 30 minutes (or never). The device may be asleep or the shield daemon may have stopped.",
    testId: "endpoints-stat-silent",
  },
  offline: {
    label: "Offline",
    icon: WifiOff,
    intent: "danger",
    caption: "No heartbeat for 24 h",
    help: "Offline: no heartbeat for more than 24 hours, or the device reported itself disconnected.",
    testId: "endpoints-stat-offline",
  },
  stale: {
    label: "Policy out of date",
    icon: RefreshCw,
    intent: "warn",
    caption: "Policy not applied in 24 h",
    help: "Policy out of date: the device is reachable but has not applied a policy in the last 24 hours (or reports none).",
    testId: "endpoints-stat-stale",
  },
  drift: {
    label: "Outdated engine",
    icon: CloudOff,
    intent: "warn",
    caption: "Engine behind the target",
    help: "Outdated engine: the device runs an engine older than the project's target or minimum version.",
    testId: "endpoints-stat-drift",
  },
};

/** Tiles in display order: healthy first, then the attention states. */
export const DEVICE_STATE_ORDER: readonly DeviceState[] = [
  "online",
  "silent",
  "offline",
  "stale",
  "drift",
];

export interface DeviceHealthBandProps {
  devices: Device[];
  /** Testability hook — defaults to `new Date()`. */
  now?: Date;
  /** The state currently filtering the list, if any. */
  active?: DeviceState | null;
  /**
   * Builds the tile link for a state. Called with `null` for the active
   * tile so clicking it again clears the filter. Omit to render plain tiles.
   */
  hrefFor?: (state: DeviceState | null) => string;
  loading?: boolean;
  className?: string;
}

export function DeviceHealthBand({
  devices,
  now,
  active = null,
  hrefFor,
  loading = false,
  className,
}: DeviceHealthBandProps): React.JSX.Element {
  const evalNow = now ?? new Date();
  const counts = useMemo(
    () => countDeviceStates(devices, evalNow),
    // `evalNow` is intentionally excluded: tests pass a fixed Date and the
    // parent re-renders on devices change.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [devices],
  );

  return (
    <TooltipProvider>
      {/* `data-total` is read by tests + e2e as the band's device count. */}
      <div
        data-testid="endpoints-stat-band"
        data-total={devices.length}
        className={className}
      >
        <StatGrid testId="endpoints-stat-grid" className="md:grid-cols-5">
          {DEVICE_STATE_ORDER.map((state) => {
            const meta = DEVICE_STATE_META[state];
            const isActive = active === state;
            const href = hrefFor ? hrefFor(isActive ? null : state) : undefined;
            return (
              <Tooltip key={state}>
                <TooltipTrigger
                  render={
                    <div
                      className={cn(
                        "min-w-0 rounded-lg",
                        isActive &&
                          "ring-2 ring-ring ring-offset-2 ring-offset-background",
                      )}
                      data-testid={`${meta.testId}-wrap`}
                      data-active={isActive || undefined}
                    />
                  }
                >
                  <StatTile
                    label={meta.label}
                    value={counts[state]}
                    icon={meta.icon}
                    intent="auto"
                    positiveIntent={meta.intent}
                    caption={
                      isActive ? "Filtering · click to clear" : meta.caption
                    }
                    href={href}
                    loading={loading}
                    testId={meta.testId}
                    className="h-full"
                  />
                </TooltipTrigger>
                <TooltipContent>{meta.help}</TooltipContent>
              </Tooltip>
            );
          })}
        </StatGrid>
      </div>
    </TooltipProvider>
  );
}

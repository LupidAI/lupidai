import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

/**
 * Pure-presentational chip surfacing the *current* state of a device.
 *
 * Derives one of five states from a `DeviceSnapshot` the caller already has,
 * in priority order: offline > silent > stale > drift > online.
 *
 * - `online`  — heartbeat within 5 minutes.
 * - `offline` — the server marked the device `disconnected`, or its last
 *               heartbeat is more than 24 hours old (D-4).
 * - `silent`  — no heartbeat, or heartbeat older than 30 minutes.
 * - `stale`  — heartbeat fresh but the device hasn't applied policy in 24h
 *              (or has never applied one). N20: `policyAppliedAt` is only
 *              populated by the backend once a device reports back
 *              (`devices.policy_applied_at`, device.rs TODO) — when it is
 *              absent but the device DOES report a `policyVersion`, the
 *              device evidently has a policy and is NOT stale. Only a
 *              device with neither an applied-at nor a policy version is.
 * - `drift`  — heartbeat + policy fresh, but the launcher is ≥ 2 minor
 *              versions behind the workspace's newest launcher.
 *
 * Used by the devices list row, the Posture dashboard project cards, and
 * the device detail header. Has no data dependencies of its own — the
 * caller passes in everything needed.
 */
export interface DeviceSnapshot {
  lastHeartbeatAt: string | null;
  policyVersion: string | null;
  policyAppliedAt: string | null;
  launcherVersion: string | null;
  workspaceLatestVersion: string | null;
  /** Server-side device status (`active` / `disconnected` / …), when known. */
  status?: string | null;
}

export interface DeviceStateChipProps {
  snapshot: DeviceSnapshot;
  /** Testability hook. Defaults to `new Date()`. */
  now?: Date;
}

export type DeviceState = "online" | "offline" | "silent" | "stale" | "drift";

const HEARTBEAT_FRESH_MS = 5 * 60 * 1000;
const HEARTBEAT_SILENT_MS = 30 * 60 * 1000;
/** D-4: past this a device is reported as offline, not merely silent. */
export const HEARTBEAT_OFFLINE_MS = 24 * 60 * 60 * 1000;
const POLICY_STALE_MS = 24 * 60 * 60 * 1000;
const DRIFT_MINOR_THRESHOLD = 2;

const SEMVER_RE = /^v?(\d+)\.(\d+)/;

interface MinorVersion {
  major: number;
  minor: number;
}

function parseMinor(version: string | null): MinorVersion | null {
  if (!version) return null;
  const match = SEMVER_RE.exec(version);
  if (!match) return null;
  return { major: Number(match[1]), minor: Number(match[2]) };
}

function minorDistance(launcher: MinorVersion, latest: MinorVersion): number {
  if (launcher.major !== latest.major) {
    // Different majors: treat as a large drift (always >= threshold).
    return Number.POSITIVE_INFINITY;
  }
  return latest.minor - launcher.minor;
}

function parseTimestamp(iso: string | null): number | null {
  if (!iso) return null;
  const ms = Date.parse(iso);
  return Number.isNaN(ms) ? null : ms;
}

export function resolveDeviceState(
  snapshot: DeviceSnapshot,
  now: Date,
): DeviceState {
  const nowMs = now.getTime();
  const heartbeatMs = parseTimestamp(snapshot.lastHeartbeatAt);
  const heartbeatAge =
    heartbeatMs === null ? Number.POSITIVE_INFINITY : nowMs - heartbeatMs;

  // offline — highest priority: the server says so, or the device has been
  // quiet for more than a day.
  if (
    snapshot.status === "disconnected" ||
    (heartbeatMs !== null && heartbeatAge > HEARTBEAT_OFFLINE_MS)
  ) {
    return "offline";
  }

  // silent — no heartbeat yet, or none for 30+ minutes.
  if (heartbeatMs === null || heartbeatAge > HEARTBEAT_SILENT_MS) {
    return "silent";
  }

  // stale — heartbeat fresh enough to evaluate, but policy is stale/missing.
  // N20: a missing `policyAppliedAt` is NOT stale by itself when the device
  // reports a policy version — the detail/list endpoints return
  // `policy_applied_at: null` for every device today (device.rs:1024 TODO),
  // which used to flag a device heartbeating "just now" as STALE.
  const policyMs = parseTimestamp(snapshot.policyAppliedAt);
  const hasPolicyVersion = Boolean(snapshot.policyVersion?.trim());
  if (policyMs === null) {
    if (!hasPolicyVersion) return "stale";
  } else if (nowMs - policyMs > POLICY_STALE_MS) {
    return "stale";
  }

  // drift — only checked when heartbeat + policy are both fresh.
  const launcher = parseMinor(snapshot.launcherVersion);
  const latest = parseMinor(snapshot.workspaceLatestVersion);
  if (launcher && latest && minorDistance(launcher, latest) >= DRIFT_MINOR_THRESHOLD) {
    return "drift";
  }

  // Heartbeat within the 5-minute fresh window: clearly online.
  if (heartbeatAge <= HEARTBEAT_FRESH_MS) {
    return "online";
  }

  // Heartbeat in the 5-30 minute window with fresh policy and no drift:
  // treat as online (closest match; silent is reserved for > 30 min).
  return "online";
}

const STATE_CLASSES: Record<DeviceState, string> = {
  online:
    "bg-teal-500/15 text-teal-600 dark:text-teal-400 border-teal-500/30",
  offline:
    "bg-zinc-500/15 text-zinc-600 dark:text-zinc-400 border-zinc-500/30",
  silent:
    "bg-orange-500/15 text-orange-600 dark:text-orange-400 border-orange-500/30",
  stale:
    "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30",
  drift:
    "bg-yellow-500/15 text-yellow-700 dark:text-yellow-400 border-yellow-500/30",
};

const STATE_LABELS: Record<DeviceState, string> = {
  online: "ONLINE",
  offline: "OFFLINE",
  silent: "SILENT",
  stale: "STALE",
  drift: "DRIFT",
};

const STATE_TOOLTIPS: Record<DeviceState, string> = {
  online: "Device is online — heartbeat within 5 minutes",
  offline: "Device is offline — no heartbeat for more than 24 hours",
  silent: "Device hasn't sent a heartbeat in 30+ minutes",
  stale: "Device hasn't applied a policy in 24+ hours (or reports none)",
  drift: "Device is running a launcher version that's 2+ minor versions behind",
};

export function DeviceStateChip(props: DeviceStateChipProps): React.JSX.Element {
  const now = props.now ?? new Date();
  const state = resolveDeviceState(props.snapshot, now);

  return (
    <Badge
      variant="outline"
      className={cn(STATE_CLASSES[state])}
      data-testid="device-state-chip"
      data-state={state}
      title={STATE_TOOLTIPS[state]}
    >
      {STATE_LABELS[state]}
    </Badge>
  );
}

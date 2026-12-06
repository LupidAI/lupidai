"use client";

/**
 * Project devices page body (UX-40, W3-T7).
 *
 * Order on the page — signal before text:
 *   1. `<PageHeader>` ("Devices", count; primary "Enroll device", secondary
 *      "Engine settings").
 *   2. `<DeviceHealthBand>` — Active / Silent / Offline / Policy out of
 *      date / Outdated engine. Clicking a tile sets `?state=` and filters
 *      the list below; clicking it again clears the filter.
 *   3. `<EngineSettingsSummary>` — one line ("Engine 2.1.1 · Auto-upgrade
 *      off · Manage") opening the engine-settings `Sheet`.
 *   4. The list, grouped by fleet (`<DevicesGroupedList>`); unfleeted
 *      devices render flat.
 *
 * Behaviour:
 *   - Project-scoped query + 30s auto-refresh (`useProjectDevices`, shared
 *     key with the health band and the endpoint project home).
 *   - `<EndpointCoveragePanel mode="strip">` shares the query key with
 *     `useProjectEndpointEvents` so React Query dedupes.
 *   - `?enroll=1` (the "Enroll device" task action) opens the enroll sheet;
 *     the open state is derived from the param so it also works when the
 *     param changes in place (command palette while already on /devices).
 *   - Each row: StatusBadge `device_state`, hostname link, engine, coverage,
 *     last seen (`formatLastSeen` of the newest signal we have), fleet.
 *   - Sort = state priority (silent → stale → drift → online → offline)
 *     THEN last-seen DESC.
 *   - `data-testid="devices-list"` on the list container and
 *     `device-row-{device_id}` per row.
 */

import { useCallback, useMemo, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, Settings2, X } from "lucide-react";

import { api } from "@/lib/api";
import { EmptyState } from "@/components/empty-state";
import { ErrorState } from "@/components/error-state";
import { PageHeader } from "@/components/page-header";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { StatusBadge } from "@/components/ui/status-badge";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { EnrollDeviceSheet } from "@/components/enroll-device-sheet";
import { EndpointCoveragePanel } from "@/components/endpoint-coverage-panel";
import { DeviceCoverageBadge } from "@/components/device-coverage-badge";
import type { DeviceState } from "@/components/devices/device-state-chip";
import { DevicesGroupedList } from "@/components/devices/devices-grouped-list";
import { DeviceFleetControl } from "@/components/devices/device-fleet-control";
import { DiscoveredAgents } from "@/components/devices/discovered-agents";
import { EngineVersion } from "@/components/devices/engine-version";
import {
  EnginePolicySheet,
  EngineSettingsSummary,
} from "@/components/devices/engine-policy-card";
import {
  DEVICE_STATE_META,
  DEVICE_STATE_PARAM,
  DeviceHealthBand,
  parseDeviceStateParam,
  resolveListDeviceState,
  useProjectDevices,
} from "@/components/endpoints/health-tab";
import { ENTITY_ICONS } from "@/lib/entity-icons";
import { coverageByDevice, type DeviceCoverage } from "@/lib/endpoint-coverage";
import { useProjectEndpointEvents } from "@/lib/hooks/use-project-endpoint-events";
import { formatLastSeen } from "@/lib/humanize";
import type { Device, Fleet } from "@/lib/types";

interface DevicesListProps {
  workspaceId: string;
  projectId: string;
}

const PROJECT_FLEETS_KEY = (workspaceId: string, projectId: string) =>
  ["fleets", workspaceId, projectId] as const;

/** Status-registry value for a derived device state (`online` → "Active"). */
const STATE_BADGE_VALUE: Record<DeviceState, string> = {
  online: "active",
  silent: "silent",
  offline: "offline",
  stale: "stale_policy",
  drift: "version_drift",
};

export function DevicesList({ workspaceId, projectId }: DevicesListProps) {
  const qc = useQueryClient();
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();

  const stateFilter = useMemo(
    () => parseDeviceStateParam(searchParams.get("state")),
    [searchParams],
  );
  // `?enroll=1` is the "Enroll device" task action (nav config + command
  // palette). The param can change WITHOUT a remount (the user is already
  // on /devices and picks the action), so the open state is DERIVED from
  // the current search params rather than read once into state. Closing
  // the sheet clears both the local flag and the param.
  const enrollParam = searchParams.get("enroll") === "1";
  const [sheetOpen, setSheetOpen] = useState(false);
  const enrollOpen = sheetOpen || enrollParam;
  const [engineOpen, setEngineOpen] = useState(false);

  const devicesQ = useProjectDevices(workspaceId, projectId);

  // List fleets so `<DevicesGroupedList>` can render a collapsible section
  // per fleet. Key convention `["fleets", ws, p]` so create/rename
  // mutations can invalidate it.
  const fleetsQ = useQuery({
    queryKey: PROJECT_FLEETS_KEY(workspaceId, projectId),
    queryFn: () => api.fleets.list(workspaceId, projectId),
    refetchInterval: 30_000,
    staleTime: 15_000,
  });

  const devices = useMemo(() => devicesQ.data?.devices ?? [], [devicesQ.data]);
  const fleets = fleetsQ.data ?? [];

  const filtered = useMemo(() => {
    if (!stateFilter) return devices;
    const now = new Date();
    return devices.filter(
      (d) => resolveListDeviceState(d, now) === stateFilter,
    );
  }, [devices, stateFilter]);

  // Single project-scoped events fetch shared with the strip-mode
  // coverage panel (React Query dedupes via queryKey). Derive
  // `coverageByDevice` ONCE and index by device_id.
  const { data: events } = useProjectEndpointEvents({ workspaceId, projectId });
  const coverageIndex = useMemo<Map<string, DeviceCoverage>>(() => {
    const idx = new Map<string, DeviceCoverage>();
    for (const b of coverageByDevice(events ?? [])) idx.set(b.device_id, b);
    return idx;
  }, [events]);

  const hrefForState = useCallback(
    (state: DeviceState | null) => {
      const params = new URLSearchParams(searchParams.toString());
      params.delete("enroll");
      if (state) params.set("state", DEVICE_STATE_PARAM[state]);
      else params.delete("state");
      const qs = params.toString();
      return qs ? `${pathname}?${qs}` : pathname;
    },
    [pathname, searchParams],
  );

  const clearFilter = () =>
    router.replace(hrefForState(null), { scroll: false });

  const closeEnroll = (open: boolean) => {
    setSheetOpen(open);
    if (!open && enrollParam) {
      const params = new URLSearchParams(searchParams.toString());
      params.delete("enroll");
      const qs = params.toString();
      router.replace(qs ? `${pathname}?${qs}` : pathname, { scroll: false });
    }
  };

  const count = devicesQ.data?.total ?? devices.length;

  return (
    <section
      className="flex flex-col gap-4"
      data-testid="project-devices-page"
      data-project-id={projectId}
      data-state-filter={stateFilter ?? undefined}
    >
      <PageHeader
        icon={ENTITY_ICONS.device}
        title="Devices"
        meta={
          devicesQ.isLoading ? (
            <Skeleton className="h-4 w-16" />
          ) : (
            <span className="tabular-nums" data-testid="devices-count">
              {count} {count === 1 ? "device" : "devices"}
            </span>
          )
        }
        description="Laptops and VMs whose AI traffic is governed by this project."
        primaryAction={
          <Button
            onClick={() => setSheetOpen(true)}
            data-testid="enrol-device-cta"
          >
            <Plus data-icon="inline-start" aria-hidden />
            Enroll device
          </Button>
        }
        secondaryActions={
          <Button
            variant="outline"
            onClick={() => setEngineOpen(true)}
            data-testid="engine-settings-cta"
          >
            <Settings2 data-icon="inline-start" aria-hidden />
            Engine settings
          </Button>
        }
        testId="devices-page-header"
      />

      <DeviceHealthBand
        devices={devices}
        active={stateFilter}
        hrefFor={hrefForState}
        loading={devicesQ.isLoading}
      />

      <EngineSettingsSummary
        workspaceId={workspaceId}
        projectId={projectId}
        onManage={() => setEngineOpen(true)}
      />

      <EndpointCoveragePanel
        workspaceId={workspaceId}
        projectId={projectId}
        mode="strip"
      />

      {stateFilter && !devicesQ.isLoading && (
        <div
          className="flex flex-wrap items-center gap-2 text-meta text-fg-secondary"
          data-testid="devices-state-filter"
        >
          <span>
            Showing {filtered.length} of {devices.length}:
          </span>
          <StatusBadge
            domain="device_state"
            value={STATE_BADGE_VALUE[stateFilter]}
          />
          <Button
            variant="ghost"
            size="xs"
            onClick={clearFilter}
            data-testid="devices-state-filter-clear"
          >
            <X data-icon="inline-start" aria-hidden />
            Clear filter
          </Button>
        </div>
      )}

      {devicesQ.isLoading ? (
        <DevicesListSkeleton />
      ) : devicesQ.isError ? (
        <ErrorState onRetry={() => devicesQ.refetch()} />
      ) : devices.length === 0 ? (
        <EmptyState
          icon={ENTITY_ICONS.device}
          title="No devices enrolled yet"
          description="Enroll a device to mint a one-time token and bring your first laptop or VM under this project's policy."
          primaryAction={{
            label: "Enroll device",
            icon: Plus,
            onClick: () => setSheetOpen(true),
            testId: "devices-empty-enroll",
          }}
        />
      ) : filtered.length === 0 ? (
        // §2 principle 3: green means healthy only. No silent/offline/
        // stale/drift devices IS healthy → success; no ACTIVE devices is
        // not → neutral.
        <EmptyState
          icon={DEVICE_STATE_META[stateFilter ?? "online"].icon}
          tone={stateFilter === "online" ? "neutral" : "success"}
          variant="panel"
          title={`No ${DEVICE_STATE_META[stateFilter ?? "online"].label.toLowerCase()} devices`}
          description="Nothing in this state right now."
          primaryAction={{ label: "Show all devices", onClick: clearFilter }}
          testId="devices-filter-empty"
        />
      ) : (
        // Grouped layout. When no fleets exist (or no device has a
        // `fleet_id`) the grouped component degrades to a flat list.
        // `allDevices` is the UNFILTERED list so a fleet that merely has
        // no device in the current `?state=` is not reported as empty.
        <DevicesGroupedList
          workspaceId={workspaceId}
          projectId={projectId}
          devices={filtered}
          allDevices={devices}
          filterLabel={
            stateFilter ? DEVICE_STATE_META[stateFilter].label : undefined
          }
          fleets={fleets}
          coverageIndex={coverageIndex}
        />
      )}

      {/* R56 — discovered endpoint agents on this project's devices. */}
      <DiscoveredAgents
        workspaceId={workspaceId}
        projectId={projectId}
        devices={devices}
      />

      <EnrollDeviceSheet
        open={enrollOpen}
        onOpenChange={closeEnroll}
        mode="sheet"
        projectId={projectId}
        workspaceId={workspaceId}
        onDeviceEnrolled={() => {
          qc.invalidateQueries({
            queryKey: ["devices", "list", "project", projectId],
          });
        }}
      />

      <EnginePolicySheet
        open={engineOpen}
        onOpenChange={setEngineOpen}
        workspaceId={workspaceId}
        projectId={projectId}
        fleets={fleets}
      />
    </section>
  );
}

// ─── Last seen ──────────────────────────────────────────────────────────────

function parseMs(iso: string | null | undefined): number | null {
  if (!iso) return null;
  const ms = Date.parse(iso);
  return Number.isNaN(ms) ? null : ms;
}

/**
 * The newest signal we have from a device: heartbeat, policy fetch, engine
 * report or last observed traffic — whichever fields the row carries.
 * `null` when the device has never reported anything.
 */
export function lastSeenAt(d: Device): string | null {
  const candidates = [
    d.last_heartbeat_at,
    d.policy_applied_at,
    d.engine_reported_at,
    d.health?.last_heartbeat_at,
    d.health?.last_segment_at,
  ];
  let best: { iso: string; ms: number } | null = null;
  for (const iso of candidates) {
    const ms = parseMs(iso);
    if (ms === null) continue;
    if (!best || ms > best.ms) best = { iso: iso as string, ms };
  }
  return best?.iso ?? null;
}

// ─── Flat sectioned list ───────────────────────────────────────────────────

interface DevicesFlatListProps {
  workspaceId: string;
  projectId: string;
  devices: Device[];
  coverageIndex: Map<string, DeviceCoverage>;
  /**
   * Fleets in the project (from `api.fleets.list`), used to populate the
   * per-row "Move to fleet" control (VG-16). Defaults to `[]` when the
   * caller has no fleet context — the control still renders and offers
   * "Remove from fleet".
   */
  fleets?: Fleet[];
  /** Testability hook — passed through to state resolution. */
  now?: Date;
}

/** State sort priority — most urgent first: silent (no contact) → stale
 *  (no policy) → drift (lagging) → online (healthy). */
const STATE_PRIORITY: Record<DeviceState, number> = {
  silent: 0,
  stale: 1,
  drift: 2,
  online: 3,
  // D-4: a disconnected device needs no attention ahead of the live ones.
  offline: 4,
};

function lastSeenMs(d: Device): number {
  return parseMs(lastSeenAt(d)) ?? Number.NEGATIVE_INFINITY;
}

/** Sort by (state priority ASC, then last seen DESC). Stable on equal keys. */
export function sortDevicesForFleet(devices: Device[], now: Date): Device[] {
  return devices
    .map((d, i) => ({
      d,
      i,
      state: resolveListDeviceState(d, now),
      seen: lastSeenMs(d),
    }))
    .sort((a, b) => {
      const pa = STATE_PRIORITY[a.state];
      const pb = STATE_PRIORITY[b.state];
      if (pa !== pb) return pa - pb;
      if (a.seen !== b.seen) return b.seen - a.seen;
      return a.i - b.i; // stable
    })
    .map(({ d }) => d);
}

const COLUMNS = [
  "State",
  "Hostname",
  "Engine",
  "Coverage",
  "Last seen",
  "Fleet",
] as const;

export function DevicesFlatList({
  workspaceId,
  projectId,
  devices,
  coverageIndex,
  fleets = [],
  now,
}: DevicesFlatListProps): React.JSX.Element {
  const evalNow = now ?? new Date();
  const sorted = useMemo(
    () => sortDevicesForFleet(devices, evalNow),
    // We intentionally exclude `evalNow` from deps when caller passes
    // `now` — tests provide a fixed Date; production calls don't pass it
    // and the parent re-renders on devices change.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [devices],
  );

  return (
    <div
      data-testid="devices-list"
      className="rounded-md border border-border overflow-hidden"
    >
      <Table density="compact">
        <TableHeader>
          <TableRow>
            {COLUMNS.map((c) => (
              <TableHead key={c}>{c}</TableHead>
            ))}
          </TableRow>
        </TableHeader>
        <TableBody>
          {sorted.map((d) => (
            <DeviceRow
              key={d.device_id}
              device={d}
              workspaceId={workspaceId}
              projectId={projectId}
              coverage={coverageIndex.get(d.device_id)}
              fleets={fleets}
              now={evalNow}
            />
          ))}
        </TableBody>
      </Table>
    </div>
  );
}

interface DeviceRowProps {
  device: Device;
  workspaceId: string;
  projectId: string;
  coverage: DeviceCoverage | undefined;
  fleets: Fleet[];
  now: Date;
}

function DeviceRow({
  device,
  workspaceId,
  projectId,
  coverage,
  fleets,
  now,
}: DeviceRowProps): React.JSX.Element {
  const href = `/workspaces/${encodeURIComponent(
    workspaceId,
  )}/projects/${encodeURIComponent(
    projectId,
  )}/devices/${encodeURIComponent(device.device_id)}`;
  const displayName =
    device.machine_hostname || `${device.device_id.slice(0, 12)}…`;
  const state = resolveListDeviceState(device, now);
  const meta = DEVICE_STATE_META[state];
  const seen = lastSeenAt(device);

  return (
    <TableRow
      data-testid={`device-row-${device.device_id}`}
      statusIntent={state === "online" ? undefined : meta.intent}
    >
      <TableCell>
        <StatusBadge
          domain="device_state"
          value={STATE_BADGE_VALUE[state]}
          title={meta.help}
          data-testid="device-state-chip"
          data-state={state}
        />
      </TableCell>
      <TableCell className="text-body">
        <Link
          href={href}
          data-testid={`device-row-${device.device_id}-link`}
          className="font-medium text-foreground underline underline-offset-2 decoration-foreground/30 hover:decoration-foreground focus:outline-none focus-visible:decoration-foreground"
        >
          {displayName}
        </Link>
      </TableCell>
      <TableCell className="text-meta text-fg-secondary">
        <EngineVersion device={device} />
      </TableCell>
      <TableCell data-testid={`device-row-${device.device_id}-coverage`}>
        <DeviceCoverageBadge coverage={coverage} />
      </TableCell>
      <TableCell
        className="text-meta text-fg-secondary tabular-nums"
        title={seen ?? undefined}
        data-testid={`device-row-${device.device_id}-last-seen`}
      >
        {formatLastSeen(seen)}
      </TableCell>
      <TableCell data-testid={`device-row-${device.device_id}-fleet`}>
        <DeviceFleetControl device={device} fleets={fleets} />
      </TableCell>
    </TableRow>
  );
}

function DevicesListSkeleton() {
  return (
    <div
      className="rounded-md border border-border overflow-hidden"
      data-testid="devices-list-skeleton"
    >
      <Table density="compact">
        <TableHeader>
          <TableRow>
            {COLUMNS.map((c) => (
              <TableHead key={c}>{c}</TableHead>
            ))}
          </TableRow>
        </TableHeader>
        <TableBody>
          {Array.from({ length: 3 }).map((_, i) => (
            <TableRow key={i}>
              {COLUMNS.map((c) => (
                <TableCell key={c}>
                  <Skeleton className="h-4 w-full" />
                </TableCell>
              ))}
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}

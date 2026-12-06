"use client";
/**
 * ObservabilityPage — Task 3.1.
 *
 * Composes the Phase 1 + 2 primitives into a single page shell:
 *   ┌─ FilterChipStrip (horizon + active filter chips) ─────────────────────────┐
 *   │ ┌─ 1fr column ──────────────────────────┐ ┌─ 320px column ───────────────┐ │
 *   │ │ TrendChart  (natural height)          │ │ ProjectsRail (workspace      │ │
 *   │ │ TimelineTabs (remaining height)       │ │ scope only)                  │ │
 *   │ │   ├─ IncidentsTab                     │ │ FleetsEndpointsRail          │ │
 *   │ │   ├─ SignalTab                        │ │                              │ │
 *   │ │   └─ AllEventsTab                     │ │                              │ │
 *   │ └───────────────────────────────────────┘ └──────────────────────────────┘ │
 *   └────────────────────────────────────────────────────────────────────────────┘
 *   + IncidentPanel / EndpointPanel Sheets (right-aligned, controlled by URL state)
 *
 * URL + localStorage state lives in `useObservabilityState()` (Task 1.1).
 *
 * Data:
 *   - `api.posture.series` for the chart, refresh cadence per horizon.
 *   - `api.workspaces.getPosture` for the rails (projects + fleets + devices).
 *   The incidents/signal/all tabs own their own queries.
 *
 * Plan-vs-shipped adaptations applied (see commit message for details):
 *   - `ProjectsRail` expects `{id, name, device_count, open_firing_count,
 *     severity_band}`; the wire shape is `ProjectHealthSummary` with
 *     `project_id`, `open_critical + open_warning`. Adapt in `toProjectRows`.
 *   - `FleetsEndpointsRail` expects `Device {id, name, shield_health}` and
 *     `Fleet {id, name, device_ids}`; the wire shape is `DeviceHealthRow`
 *     (no name/shield_health) and `FleetRollup` (no device_ids). Adapt in
 *     `toRailData` — names fall back to ids; shield_health is mapped from
 *     `posture_state`.
 *   - Plan's `TrendChart.onBandClick({kind, ts})` matches the shipped
 *     signature. We also wire `onRangeSelect` (Task 1.4b) to `setRange`.
 */

import { useMemo, useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { useQuery } from "@tanstack/react-query";

import { api } from "@/lib/api";
import type {
  DevicesResponse,
  DeviceHealthRow,
  FleetRollup,
  ProjectHealthSummary,
  WorkspacePosture,
} from "@/lib/types";

import { FilterChipStrip } from "./filter-chip-strip";
import { TrendChart } from "./trend-chart";
import { TimelineTabs } from "./timeline-tabs";
import { IncidentsTab, isIncidentGroupingEnabled } from "./incidents-tab";
import { SignalTab } from "./signal-tab";
import { EventExplorer } from "@/components/events/event-explorer";
import { horizonFilters, type EventsScope } from "@/lib/events";
import { DevicesRail } from "./rail/devices-rail";
import { FleetsEndpointsRail } from "./rail/fleets-endpoints-rail";
import { ProjectsRail, type ProjectRow } from "./rail/projects-rail";
import { WorkspacesRail } from "./rail/workspaces-rail";
import { deviceLabel } from "../worst-devices-list";
import { IncidentPanel } from "./panels/incident-panel";
import { EndpointPanel } from "./panels/endpoint-panel";
import { RiskHeader } from "./risk-header";
import { useObservabilityState, type Tab } from "./use-observability-state";

// ─── Props ────────────────────────────────────────────────────────────────────

interface Props {
  scope: "tenant" | "workspace" | "project" | "fleet";
  /** Required for `workspace` / `project` / `fleet` scopes. */
  workspaceId?: string;
  /** Required for `project` / `fleet` scopes. */
  projectId?: string;
  /** Required for `fleet` scope. */
  fleetId?: string;
  /**
   * R12c — where the "All events" tab reads the unified events API (UUID
   * ids; route params may be slugs). Absent → the tab renders nothing.
   */
  eventsScope?: EventsScope;
  /**
   * W3-T1 — embedded mode for the workspace Home: renders only the trend
   * chart and the incidents list (no chip strip, rails or risk header) at
   * a natural height instead of the full-viewport grid. Incident clicks
   * still open the incident sheet.
   */
  compact?: boolean;
}

// ─── Adapters: WorkspacePosture → rail props ─────────────────────────────────

function toProjectRows(
  projects: ProjectHealthSummary[] | undefined,
): ProjectRow[] {
  if (!projects) return [];
  return projects.map((p) => ({
    id: p.project_id,
    name: p.name,
    device_count: p.device_count ?? 0,
    open_firing_count: p.open_critical + p.open_warning,
    severity_band: p.severity_band ?? "ok",
  }));
}

interface RailDevice {
  id: string;
  name: string;
  shield_health: string;
}

interface RailFleet {
  id: string;
  name: string;
  device_ids: string[];
}

interface RailData {
  fleets: RailFleet[];
  devices_health: RailDevice[];
}

/**
 * `WorkspacePosture` ships `DeviceHealthRow` (no human-readable name,
 * `posture_state` rather than `shield_health`) and `FleetRollup` (no
 * `device_ids`). The rail wants `{id, name, shield_health}` /
 * `{id, name, device_ids}`. We bridge here so the page composition stays
 * type-safe and the rail's prop contract is not loosened.
 *
 * W6P-T5 — names, not ids: `hostnames` (device_id → machine hostname, from
 * the workspace device list) supplies the label; a device the list doesn't
 * know falls back to a short id, never the full UUID.
 *
 * Until the backend ships richer rollups, fleet→device membership is
 * empty, which means every device lands in the "Individual" section —
 * which is the correct fallback render for the current data shape.
 */
function toRailData(
  posture: WorkspacePosture | undefined,
  hostnames: ReadonlyMap<string, string> = new Map(),
): RailData {
  const devices_health: RailDevice[] = (posture?.devices_health ?? []).map(
    (d: DeviceHealthRow) => ({
      id: d.device_id,
      name: deviceLabel(d.device_id, hostnames),
      shield_health: postureStateToShieldHealth(d.posture_state),
    }),
  );
  const fleets: RailFleet[] = (posture?.fleets ?? []).map((f: FleetRollup) => ({
    id: f.fleet_id,
    name: f.name,
    device_ids: [],
  }));
  return { fleets, devices_health };
}

/** Hostname when known, else the first 8 characters of the id (shared with
 *  the worst-devices list). */
export { deviceLabel };

/**
 * W6P-T5 — the tab to open when the URL doesn't name one. Incident grouping
 * isn't available on every deployment; opening on its "not available yet"
 * line while the trend above shows decisions read as "nothing happened".
 * Without grouping, open on All events (or Signal when the page has no
 * events scope). An explicit `?tab=` always wins.
 */
export function defaultTab(
  tab: Tab,
  explicit: boolean,
  opts: { incidentsAvailable: boolean; hasEvents: boolean },
): Tab {
  if (explicit || tab !== "incidents" || opts.incidentsAvailable) return tab;
  return opts.hasEvents ? "all" : "signal";
}

function postureStateToShieldHealth(s: DeviceHealthRow["posture_state"]): string {
  switch (s) {
    case "healthy":
      return "ok";
    case "degraded":
      return "shield_broken";
    case "quiet":
      return "shield_quiet";
  }
}

// ─── Refresh cadence per horizon ─────────────────────────────────────────────

function refreshFor(since: string): number {
  switch (since) {
    case "1h":
      return 10_000;
    case "24h":
      return 30_000;
    case "7d":
      return 60_000;
    case "30d":
      return 300_000;
    default:
      return 30_000;
  }
}

// ─── Component ────────────────────────────────────────────────────────────────

export function ObservabilityPage({
  scope,
  workspaceId,
  projectId,
  fleetId,
  eventsScope,
  compact = false,
}: Props) {
  const {
    state,
    setSince,
    setRange,
    setTab,
    setTrend,
    addChip,
    removeChip,
    openPanel,
    closePanel,
  } = useObservabilityState();
  const router = useRouter();
  const searchParams = useSearchParams();

  // Live count for the "All events (N)" tab badge, reported up by
  // <AllEventsTab/> as it loads rows (was a hardcoded 0).
  const [allCount, setAllCount] = useState(0);

  // Project scope locks the activeProjectId to the URL capture; workspace
  // scope derives it from the optional `project` chip.
  const activeProjectId =
    scope === "project" ? projectId : (state.project ?? undefined);

  // Posture time-series for the chart. Workspace+ scopes only — tenant rolls
  // up via the risk endpoint and doesn't have a single workspaceId to query.
  const { data: series } = useQuery({
    queryKey: [
      "posture-series",
      workspaceId,
      activeProjectId,
      state.since,
      state.until,
      state.kind,
      state.fleet,
      state.endpoint,
    ],
    queryFn: () =>
      api.posture.series({
        workspaceId: workspaceId!,
        projectId: activeProjectId,
        since: state.since,
        until: state.until ?? undefined,
        fleet: state.fleet,
        endpoint: state.endpoint,
        kind: state.kind,
      }),
    enabled: !!workspaceId,
    refetchInterval: refreshFor(state.since),
    retry: false,
  });

  // Workspace posture rollup for the workspace + project rails. Skipped at
  // tenant / fleet scope where workspaceId is missing or the rail is a
  // different shape (WorkspacesRail / DevicesRail).
  const { data: posture } = useQuery({
    queryKey: ["posture", workspaceId],
    queryFn: () => api.workspaces.getPosture(workspaceId!),
    // Compact mode has no rails, so the rollup is not needed.
    enabled: !!workspaceId && !compact,
    refetchInterval: 30_000,
    retry: false,
  });

  // Phase 2 risk hero (Task 2.3 + 3.1). Handles all four scopes; the rails
  // below pick which child shape to render from `riskQ.data.children`.
  const riskQ = useQuery({
    queryKey: [
      "observability",
      "risk",
      scope,
      workspaceId ?? null,
      projectId ?? null,
      fleetId ?? null,
    ],
    queryFn: () => {
      if (scope === "tenant") {
        return api.observability.risk.tenant();
      }
      if (scope === "fleet" && workspaceId && projectId && fleetId) {
        return api.observability.risk.fleet(workspaceId, projectId, fleetId);
      }
      if (scope === "project" && workspaceId && projectId) {
        return api.observability.risk.project(workspaceId, projectId);
      }
      // workspace fallback — workspaceId is required here.
      return api.observability.risk.workspace(workspaceId!);
    },
    enabled:
      !compact &&
      (scope === "tenant" ||
      (scope === "workspace" && !!workspaceId) ||
      (scope === "project" && !!workspaceId && !!projectId) ||
      (scope === "fleet" && !!workspaceId && !!projectId && !!fleetId)),
    staleTime: 30_000,
    refetchInterval: 60_000,
    retry: false,
  });

  const projectRows = useMemo(
    () => toProjectRows(posture?.projects),
    [posture?.projects],
  );

  // W6P-T5 — device hostnames for the endpoints rail (the posture rollup
  // ships ids only). Same `GET /devices` the Devices page reads.
  const showsDeviceRail = !compact && (scope === "workspace" || scope === "project");
  const { data: deviceList } = useQuery<DevicesResponse>({
    queryKey: ["devices", "list", "workspace", workspaceId],
    queryFn: () => api.devices.list({ workspace_id: workspaceId! }),
    enabled: !!workspaceId && showsDeviceRail,
    staleTime: 60_000,
    retry: false,
  });
  const hostnames = useMemo(() => {
    const m = new Map<string, string>();
    for (const d of deviceList?.devices ?? []) {
      if (d.machine_hostname) m.set(d.device_id, d.machine_hostname);
    }
    return m;
  }, [deviceList]);

  const railData = useMemo(() => toRailData(posture, hostnames), [posture, hostnames]);

  const filters = {
    since: state.since,
    until: state.until,
    fleet: state.fleet,
    endpoint: state.endpoint,
    kind: state.kind,
  };

  // W6P-T5 — the Signal tab's count. Same query key + fetcher as
  // <SignalTab/>, so TanStack shares one request; the tab badge now counts
  // the denied / anomaly / approval events the trend chart plots instead of a
  // hard-coded 0.
  const signalProjectId = activeProjectId ?? null;
  const { data: signalData } = useQuery({
    queryKey: ["signal", workspaceId, signalProjectId, filters],
    queryFn: () =>
      api.signalEvents({
        workspace_id: workspaceId!,
        project_id: signalProjectId,
        since: filters.since,
        until: filters.until,
        fleet: filters.fleet,
        endpoint: filters.endpoint,
        kind: filters.kind,
      }),
    enabled: !!workspaceId && !compact && scope !== "tenant",
    refetchInterval: 30_000,
    retry: false,
  });
  const signalCount = signalData?.items?.length ?? 0;

  const activeTab = defaultTab(state.tab, !!searchParams?.get("tab"), {
    incidentsAvailable: isIncidentGroupingEnabled(),
    hasEvents: !!eventsScope,
  });

  if (compact) {
    // Compact mode renders no FilterChipStrip, so writing `kind` / `since` /
    // `until` into the Home URL would silently filter the trend with nothing
    // visible to clear it. Band clicks instead open the posture page, whose
    // full ObservabilityPage reads `kind` from the URL and shows it as a
    // removable chip.
    //
    // The brush is deliberately NOT wired to navigation here: Recharts fires
    // Brush onChange on every drag tick (not on release), so routing from it
    // would leave Home mid-drag; and the posture FilterChipStrip has no
    // since/until range chip, so an ISO range would be another hidden filter.
    // Without `onRangeSelect` the brush stays a local visual zoom.
    const postureHref = (params: Record<string, string>) => {
      const qs = new URLSearchParams(params).toString();
      return `/workspaces/${workspaceId}/posture${qs ? `?${qs}` : ""}`;
    };
    return (
      <div className="flex flex-col gap-3" data-testid="observability-compact">
        <div data-testid="observability-trend">
          <TrendChart
            buckets={series?.buckets ?? []}
            mode={state.trend}
            onModeChange={setTrend}
            onBandClick={({ kind }) => {
              if (kind && workspaceId) router.push(postureHref({ kind }));
            }}
          />
        </div>
        {/* Without incident grouping on this deployment the list would only
            say "Incident grouping isn't available yet." under the chart, a
            stray line on Home (issue #27). Render it only when it can list. */}
        {workspaceId && isIncidentGroupingEnabled() ? (
          <div className="max-h-[280px] overflow-y-auto" data-testid="observability-timeline">
            <IncidentsTab
              workspaceId={workspaceId}
              projectId={activeProjectId ?? null}
              filters={filters}
              onIncidentClick={(id) => openPanel({ kind: "firing", id })}
            />
          </div>
        ) : null}
        <IncidentPanel
          open={state.panel?.kind === "firing"}
          firingId={state.panel?.kind === "firing" ? state.panel.id : null}
          workspaceId={workspaceId ?? null}
          projectId={activeProjectId ?? null}
          onClose={closePanel}
        />
      </div>
    );
  }

  return (
    <div className="flex h-[calc(100vh-3rem)] flex-col">
      <FilterChipStrip
        state={state}
        onRemove={removeChip}
        onChangeSince={setSince}
      />
      <div className="grid flex-1 grid-cols-[1fr_320px] overflow-hidden">
        {/* ── Center column: risk band + trend (natural height) + timeline (rest) ───── */}
        <div className="flex min-h-0 flex-col overflow-y-auto border-r border-border">
          {riskQ.data?.self && (
            // W6-T9 — the risk lede is a band of this card, not a second
            // bordered card nested inside it: strip RiskHeader's own card
            // chrome (border, radius, shadow, padding) and give the band the
            // same 16px gutter as the chip strip and the trend below.
            <div
              className={[
                "shrink-0 border-b border-border px-4 py-3",
                "[&>[data-testid=risk-header]]:rounded-none [&>[data-testid=risk-header]]:border-0",
                "[&>[data-testid=risk-header]]:bg-transparent [&>[data-testid=risk-header]]:p-0",
                "[&>[data-testid=risk-header]]:shadow-none",
              ].join(" ")}
              data-testid="observability-risk"
            >
              <RiskHeader self={riskQ.data.self} />
              {/* W6P-T5 — say what the band measures, so "Healthy" next to a
                  chart full of denied decisions doesn't read as a contradiction. */}
              <p className="mt-1 text-meta text-fg-tertiary" data-testid="observability-risk-basis">
                Based on open alerts, anomalies, silent devices and waiting approvals. Denied
                decisions show in the chart and under Signal
                {signalCount > 0 ? ` (${signalCount.toLocaleString()})` : ""}.
              </p>
            </div>
          )}
          {/* W6-T9 — natural height, not a fixed 30% slice: the header,
              legend, plot and brush are ~260px tall, so a fixed slice let the
              brush spill over the tab strip below. Symmetric 12px side
              padding (plus the chart's own 8px margins) keeps the plot the
              same distance from both card edges. */}
          <div
            className="shrink-0 px-3 pt-3 pb-4"
            data-testid="observability-trend"
          >
            <TrendChart
              buckets={series?.buckets ?? []}
              mode={state.trend}
              onModeChange={setTrend}
              onBandClick={({ kind }) => {
                if (kind) addChip({ type: "kind", value: kind });
              }}
              onRangeSelect={({ since, until }) => setRange(since, until)}
            />
          </div>
          <div
            className="min-h-[240px] flex-1 overflow-hidden"
            data-testid="observability-timeline"
          >
            <TimelineTabs
              tab={activeTab}
              onTabChange={setTab}
              counts={{ incidents: 0, signal: signalCount, all: allCount }}
              scope={scope}
              riskSelf={riskQ.data?.self}
              workspaceId={workspaceId}
              projectId={projectId}
              fleetId={fleetId}
              incidentsContent={
                workspaceId ? (
                  <IncidentsTab
                    workspaceId={workspaceId}
                    projectId={activeProjectId ?? null}
                    filters={filters}
                    onIncidentClick={(id) => openPanel({ kind: "firing", id })}
                  />
                ) : null
              }
              signalContent={
                workspaceId ? (
                  <SignalTab
                    workspaceId={workspaceId}
                    projectId={activeProjectId ?? null}
                    filters={filters}
                    onEventClick={(_id, firingId) =>
                      firingId && openPanel({ kind: "firing", id: firingId })
                    }
                  />
                ) : null
              }
              allContent={
                eventsScope ? (
                  <EventExplorer
                    key={`${state.since}|${state.until ?? ""}`}
                    scope={eventsScope}
                    initialFilters={horizonFilters(state.since, state.until)}
                    forcedFilters={{
                      fleets: scope === "fleet" && fleetId ? [fleetId] : state.fleet,
                      devices: state.endpoint,
                    }}
                    title="All events"
                    onTotal={setAllCount}
                    testId="observability-all-events"
                  />
                ) : null
              }
            />

          </div>
        </div>

        {/* ── Right column: rails ─────────────────────────────────────── */}
        <aside
          className="flex flex-col overflow-y-auto"
          data-testid="observability-rail"
        >
          {scope === "tenant" && riskQ.data && (
            <WorkspacesRail items={riskQ.data.children} />
          )}
          {scope === "workspace" && (
            <ProjectsRail
              projects={projectRows}
              selectedId={state.project}
              onSelect={(id) => addChip({ type: "project", value: id })}
            />
          )}
          {(scope === "workspace" || scope === "project") && (
            <FleetsEndpointsRail
              data={railData}
              onEndpointClick={(id) => openPanel({ kind: "endpoint", id })}
              onFleetClick={(id) => addChip({ type: "fleet", value: id })}
            />
          )}
          {scope === "fleet" && riskQ.data && (
            <DevicesRail items={riskQ.data.children} />
          )}
        </aside>
      </div>

      {/* ── Floating right-panel sheets ────────────────────────────────── */}
      <IncidentPanel
        open={state.panel?.kind === "firing"}
        firingId={state.panel?.kind === "firing" ? state.panel.id : null}
        workspaceId={workspaceId ?? null}
        projectId={activeProjectId ?? null}
        onClose={closePanel}
      />
      <EndpointPanel
        open={state.panel?.kind === "endpoint"}
        endpointId={state.panel?.kind === "endpoint" ? state.panel.id : null}
        onClose={closePanel}
        onFilterToThis={(id) => {
          addChip({ type: "endpoint", value: id });
          closePanel();
        }}
      />
    </div>
  );
}

"use client";

/**
 * Workspace alerts — Overview view (UX overhaul W6-T7).
 *
 * Composes ScopeStrip + HeatmapPanel + TimelinePanel + a "Recent alerts"
 * card into the default landing for `/workspaces/:ws/alerts`.
 *
 * Rows use the shared `AlertListRow` (scope="workspace") — the same row the
 * project alerts page uses — so both scopes read the same way. The narrowing
 * helpers below are exported and reused by the Triage and All views.
 *
 * Data wiring:
 *   - `useWorkspaceRiskHierarchy(ws)` — the hierarchy tiles. Raw fetch: the
 *     typed `api.observability.risk.workspace` returns the older
 *     `{ self, children }` envelope, not the `{ workspace, projects, fleets }`
 *     shape ScopeStrip wants; the adapter accepts both. The workspace tile
 *     takes the workspace *name* from the layout's workspace context (the
 *     legacy envelope carries no name, so it used to show the raw id).
 *   - `useWorkspaceAlerts` — recent alerts, filtered by the toolbar severity.
 *   - `useAlertsHeatmap` + `useAlertsTimeline` — the visualisation pair.
 *
 * Heatmap cell click jumps the URL scope when y points at a concrete entity
 * (project for dim "a", device for dim "b"). The "__workspace__" row is
 * ignored, as is dim "c" (y is a timestamp bucket).
 */

import { useMemo } from "react";
import Link from "next/link";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowRight } from "lucide-react";

import { AlertListRow } from "@/components/alerts/alert-list-row";
import type { AlertsSeverityFilter } from "@/components/alerts/alerts-toolbar";
import { EmptyState } from "@/components/empty-state";
import { SectionCard } from "@/components/section-card";
import { Skeleton } from "@/components/ui/skeleton";
import { api } from "@/lib/api";
import { ENTITY_ICONS } from "@/lib/entity-icons";
import { INTENT_STYLES, normalizeSeverity } from "@/lib/status";
import { cn } from "@/lib/utils";

import { HeatmapPanel } from "./_components/HeatmapPanel";
import { firingHref } from "./_components/labels";
import { ScopeStrip, type ScopeStripData } from "./_components/ScopeStrip";
import { TimelinePanel } from "./_components/TimelinePanel";
import { useAlertsHeatmap } from "./_hooks/useAlertsHeatmap";
import { useWorkspaceAlertsStream } from "./_hooks/useAlertsStream";
import { useAlertsTimeline } from "./_hooks/useAlertsTimeline";
import type { AlertsUrlState } from "./_hooks/useAlertsUrlState";
import { useWorkspaceAlerts } from "./_hooks/useWorkspaceAlerts";

// ─── Risk hierarchy hook ──────────────────────────────────────────────────────

type ScopeBand = "low" | "medium" | "high" | "critical";

/** Backend `RiskBand` ("critical"/"high"/"medium"/"ok") → ScopeStrip band. */
function normaliseBand(raw: unknown): ScopeBand {
  if (raw === "critical" || raw === "high" || raw === "medium" || raw === "low") {
    return raw;
  }
  // Backend uses "ok" for the lowest band; ScopeStrip uses "low".
  return "low";
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" ? (value as Record<string, unknown>) : null;
}

function num(value: unknown, fallback = 0): number {
  return typeof value === "number" && Number.isFinite(value) ? value : fallback;
}

function str(value: unknown, fallback = ""): string {
  return typeof value === "string" ? value : fallback;
}

/**
 * Normalise either shape into ScopeStripData:
 *   1. The future shape: `{ workspace, projects, fleets }` (used by the
 *      Task 7.5 test fixture and the planned backend extension).
 *   2. The current shape: `{ self, children: [{ kind, ... }] }` —
 *      degrades to band-only tiles with zero-fill counts.
 */
function adaptRiskHierarchy(raw: unknown, ws: string): ScopeStripData {
  const rec = asRecord(raw);
  if (!rec) {
    return {
      workspace: { name: ws, risk_score: 0, band: "low", firings: null },
      projects: [],
      fleets: [],
    };
  }

  // Path 1: hierarchical shape (preferred).
  if (rec.workspace || rec.projects || rec.fleets) {
    const ws_tile = asRecord(rec.workspace);
    const projects_raw = Array.isArray(rec.projects) ? rec.projects : [];
    const fleets_raw = Array.isArray(rec.fleets) ? rec.fleets : [];
    return {
      workspace: {
        name: str(ws_tile?.name, ws),
        risk_score: num(ws_tile?.risk_score),
        band: normaliseBand(ws_tile?.band),
        firings: num(ws_tile?.firings),
        delta: typeof ws_tile?.delta === "number" ? ws_tile.delta : undefined,
      },
      projects: projects_raw.map((p) => {
        const pr = asRecord(p) ?? {};
        return {
          id: str(pr.id),
          name: str(pr.name, str(pr.id)),
          risk_score: num(pr.risk_score),
          band: normaliseBand(pr.band),
          firings: num(pr.firings),
          endpoints: num(pr.endpoints),
        };
      }),
      fleets: fleets_raw.map((f) => {
        const fl = asRecord(f) ?? {};
        return {
          id: str(fl.id),
          name: str(fl.name, str(fl.id)),
          risk_score: num(fl.risk_score),
          band: normaliseBand(fl.band),
          firings: num(fl.firings),
          healthy: num(fl.healthy),
          total: num(fl.total),
        };
      }),
    };
  }

  // Path 2: legacy `{ self, children }` envelope — band only.
  const self = asRecord(rec.self);
  const children = Array.isArray(rec.children) ? rec.children : [];
  const project_children = children
    .map((c) => asRecord(c))
    .filter((c): c is Record<string, unknown> => !!c && c.kind === "project");
  const fleet_children = children
    .map((c) => asRecord(c))
    .filter((c): c is Record<string, unknown> => !!c && c.kind === "fleet");

  return {
    workspace: {
      name: ws,
      risk_score: 0,
      band: normaliseBand(self?.band),
      // R95-3 — the legacy envelope carries no firing count; `null` (not 0)
      // so the tile never contradicts the "N active" list header. The view
      // fills it from the alerts list at workspace scope.
      firings: null,
    },
    projects: project_children.map((p) => ({
      id: str(p.id),
      name: str(p.name, str(p.id)),
      risk_score: 0,
      band: normaliseBand(p.band),
      firings: null,
      endpoints: 0,
    })),
    fleets: fleet_children.map((f) => ({
      id: str(f.id),
      name: str(f.name, str(f.id)),
      risk_score: 0,
      band: normaliseBand(f.band),
      firings: null,
      healthy: 0,
      total: 0,
    })),
  };
}

export function useWorkspaceRiskHierarchy(ws: string) {
  return useQuery<ScopeStripData>({
    queryKey: ["risk", "workspace-hierarchy", ws],
    queryFn: async () => {
      const res = await fetch(`/api/v1/workspaces/${encodeURIComponent(ws)}/risk`);
      if (!res.ok) {
        throw new Error(`risk hierarchy request failed (${res.status})`);
      }
      const body: unknown = await res.json();
      return adaptRiskHierarchy(body, ws);
    },
    staleTime: 30_000,
  });
}

// ─── Shared alert-row narrowing (used by Overview, Triage and All) ───────────

/** One workspace alert row, narrowed from the untyped list response. */
export interface WorkspaceAlertRow {
  alert_id: string;
  severity: string;
  title: string;
  rule_id: string;
  project_id: string;
  device_id: string;
  agent_id: string;
  alert_type: string;
  status: string;
  first_seen_at: string;
  last_seen_at: string;
  occurrence_count: number;
}

/**
 * Read the rows of a `GET /workspaces/:ws/alerts` body. The Rust handler
 * returns them under `items` (with `limit`/`next_cursor`); the BFF and older
 * drafts use `alerts`. Both are accepted so no view renders permanently
 * empty because it read the wrong key.
 */
export function narrowAlertRows(value: unknown): WorkspaceAlertRow[] {
  const rec = asRecord(value);
  if (!rec) return [];
  const raw = Array.isArray(rec.items)
    ? rec.items
    : Array.isArray(rec.alerts)
      ? rec.alerts
      : [];
  return raw
    .map((r) => asRecord(r))
    .filter((r): r is Record<string, unknown> => !!r)
    .map((r) => ({
      alert_id: str(r.alert_id),
      severity: str(r.severity),
      title: str(r.title),
      rule_id: str(r.rule_id),
      project_id: str(r.project_id),
      device_id: str(r.device_id),
      agent_id: str(r.agent_id),
      alert_type: str(r.alert_type),
      status: str(r.status),
      first_seen_at: str(r.first_seen_at),
      last_seen_at: str(r.last_seen_at),
      occurrence_count: num(r.occurrence_count, 1),
    }));
}

/** Toolbar severity filter, applied on the folded 5-level scale. */
export function matchesSeverity(
  row: { severity: string },
  filter: AlertsSeverityFilter,
): boolean {
  return filter === "all" || normalizeSeverity(row.severity) === filter;
}

/** Map a narrowed row onto the shared `AlertListRow` shape. */
export function toListRowAlert(r: WorkspaceAlertRow) {
  // Backends without a lifecycle column send legacy "firing" — that's open.
  const status = r.status && r.status !== "firing" ? r.status : "open";
  return {
    alert_id: r.alert_id,
    severity: r.severity,
    title: r.title || r.rule_id || "Untitled alert",
    status,
    alert_type: r.alert_type || undefined,
    agent_id: r.agent_id || null,
    device_id: r.device_id || null,
    project_id: r.project_id || null,
    first_seen_at: r.first_seen_at || null,
    last_seen_at: r.last_seen_at || null,
    occurrence_count: r.occurrence_count,
  };
}

/** project_id → name, shared by the heatmap axes and the row project column. */
export function useWorkspaceProjectNames(ws: string): Record<string, string> {
  const projectsQ = useQuery({
    queryKey: ["projects", ws, "alerts-heatmap-names"],
    queryFn: () => api.projects.list(ws),
    staleTime: 5 * 60_000,
    enabled: ws.length > 0,
  });
  return useMemo<Record<string, string>>(() => {
    const out: Record<string, string> = {};
    for (const p of projectsQ.data?.projects ?? []) {
      if (p.project_id && p.name) out[p.project_id] = p.name;
    }
    return out;
  }, [projectsQ.data]);
}

/** Row props shared by every workspace list (href, project name and link). */
export function workspaceRowLinks(
  ws: string,
  r: WorkspaceAlertRow,
  projectNames: Record<string, string>,
) {
  const w = encodeURIComponent(ws);
  return {
    href: firingHref(ws, r.alert_id, r.project_id || null),
    projectName: r.project_id ? (projectNames[r.project_id] ?? null) : null,
    projectHref: r.project_id
      ? `/workspaces/${w}/projects/${encodeURIComponent(r.project_id)}`
      : undefined,
  };
}

/** Skeleton rows while an alert list loads. */
export function AlertRowsSkeleton({ rows = 3 }: { rows?: number }) {
  return (
    <div className="divide-y divide-border/60" aria-busy="true">
      <span className="sr-only">Loading…</span>
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className="flex items-center gap-3 px-4 py-3">
          <Skeleton className="h-5 w-16" />
          <Skeleton className="h-4 flex-1" />
          <Skeleton className="h-4 w-14" />
        </div>
      ))}
    </div>
  );
}

// ─── Recent-alerts count ─────────────────────────────────────────────────────

/**
 * "Active" = open/investigating. The live route returns `{ alerts, total,
 * unacked_count }` (no `meta`), so prefer `meta.total_after_filter`, then
 * `unacked_count`, then count the open rows on the page.
 */
function activeAlertCount(value: unknown, rows: WorkspaceAlertRow[]): number {
  const rec = asRecord(value);
  const meta = asRecord(rec?.meta);
  if (typeof meta?.total_after_filter === "number") return meta.total_after_filter;
  if (typeof rec?.unacked_count === "number") return rec.unacked_count;
  return rows.filter(
    (a) => a.status === "" || a.status === "open" || a.status === "investigating" || a.status === "firing",
  ).length;
}

/**
 * RBAC redaction banner. The workspace alerts list carries a
 * `meta.filtered_by_rbac` boolean; once the RBAC chokepoint lands in the
 * workspace list query it flips to `true` when the caller can see only a
 * subset of projects.
 */
export function getFilteredByRbac(unknownData: unknown): boolean {
  const rec = asRecord(unknownData);
  const meta = asRecord(rec?.meta);
  return meta?.filtered_by_rbac === true;
}

export function FilteredByRbacBanner({ visible }: { visible: boolean }) {
  if (!visible) return null;
  const warn = INTENT_STYLES.warn;
  return (
    <div
      className={cn(
        "rounded-md border px-3 py-2 font-sans text-meta",
        warn.bg,
        warn.border,
        warn.fg,
      )}
      data-testid="rbac-redaction-banner"
    >
      Some alerts are hidden — you don&apos;t have access to every project in this workspace.
    </div>
  );
}

// ─── Heatmap data narrowing ──────────────────────────────────────────────────

interface HeatmapShape {
  dim: string;
  window: string;
  cells: Array<{ x: string; y: string; count: number }>;
  meta: {
    filtered_by_rbac: boolean;
    x_axis_total: number;
    y_axis_total: number;
  };
}

function narrowHeatmap(value: unknown): HeatmapShape | undefined {
  const rec = asRecord(value);
  if (!rec) return undefined;
  const cells_raw = Array.isArray(rec.cells) ? rec.cells : [];
  const cells = cells_raw
    .map((c) => asRecord(c))
    .filter((c): c is Record<string, unknown> => !!c)
    .map((c) => ({
      x: str(c.x),
      y: str(c.y),
      count: num(c.count),
    }));
  const meta = asRecord(rec.meta);
  return {
    dim: str(rec.dim),
    window: str(rec.window),
    cells,
    meta: {
      filtered_by_rbac: meta?.filtered_by_rbac === true,
      x_axis_total: num(meta?.x_axis_total),
      y_axis_total: num(meta?.y_axis_total),
    },
  };
}

// ─── Timeline data narrowing ─────────────────────────────────────────────────

interface TimelineShape {
  window: string;
  bucket: string;
  buckets: Array<{
    bucket_start: string;
    critical: number;
    high: number;
    medium: number;
    low: number;
  }>;
  prev_period_ratio: number | null;
}

function narrowTimeline(value: unknown): TimelineShape | undefined {
  const rec = asRecord(value);
  if (!rec) return undefined;
  const buckets_raw = Array.isArray(rec.buckets) ? rec.buckets : [];
  const buckets = buckets_raw
    .map((b) => asRecord(b))
    .filter((b): b is Record<string, unknown> => !!b)
    .map((b) => ({
      bucket_start: str(b.bucket_start),
      critical: num(b.critical),
      high: num(b.high),
      medium: num(b.medium),
      low: num(b.low),
    }));
  return {
    window: str(rec.window),
    bucket: str(rec.bucket),
    buckets,
    prev_period_ratio:
      typeof rec.prev_period_ratio === "number" ? rec.prev_period_ratio : null,
  };
}


// ─── View ────────────────────────────────────────────────────────────────────

const RECENT_LIMIT = 5;

export function ViewOverview({
  ws,
  url,
  severity = "all",
  workspaceName,
}: {
  ws: string;
  url: AlertsUrlState;
  /** Toolbar severity filter (applies to the recent-alerts list). */
  severity?: AlertsSeverityFilter;
  /** Human workspace name for the hierarchy tile (from the workspace context). */
  workspaceName?: string;
}) {
  const riskQ = useWorkspaceRiskHierarchy(ws);
  const alertsQ = useWorkspaceAlerts({
    ws,
    scope: url.scope,
    window: url.window,
    // A severity filter is applied client-side, so fetch a wider page to
    // still have five rows to show.
    limit: severity === "all" ? RECENT_LIMIT : 50,
  });
  const heatQ = useAlertsHeatmap({
    ws,
    dim: url.heatmap,
    window: url.window,
  });
  const timeQ = useAlertsTimeline({ ws, window: url.window });

  // Real-time fan-out: every SSE message busts the three workspace
  // alert queries so the list, heatmap, and timeline refetch in lockstep.
  const qc = useQueryClient();
  useWorkspaceAlertsStream(ws, () => {
    qc.invalidateQueries({ queryKey: ["alerts", "workspace", ws] });
    qc.invalidateQueries({ queryKey: ["alerts", "heatmap", ws] });
    qc.invalidateQueries({ queryKey: ["alerts", "timeline", ws] });
  });

  const allRows = useMemo(() => narrowAlertRows(alertsQ.data), [alertsQ.data]);
  const rows = useMemo(
    () => allRows.filter((r) => matchesSeverity(r, severity)).slice(0, RECENT_LIMIT),
    [allRows, severity],
  );
  const activeCount = alertsQ.data === undefined ? undefined : activeAlertCount(alertsQ.data, allRows);
  const heatmapView = narrowHeatmap(heatQ.data);
  const timelineView = narrowTimeline(timeQ.data);

  // Project names for the heatmap axes and row project column (never a UUID).
  const projectNames = useWorkspaceProjectNames(ws);

  // One number for "active alerts": when the risk envelope has no count, the
  // workspace tile shows the same figure as the list header.
  const stripData = useMemo<ScopeStripData | undefined>(() => {
    const d = riskQ.data;
    if (!d) return d;
    const withNames: ScopeStripData = {
      ...d,
      workspace: {
        ...d.workspace,
        // The legacy envelope has no name, so the adapter falls back to the
        // id; the layout's workspace context knows the real name.
        name: workspaceName && d.workspace.name === ws ? workspaceName : d.workspace.name,
      },
      projects: d.projects.map((p) => ({
        ...p,
        name: p.id && p.name === p.id ? (projectNames[p.id] ?? p.name) : p.name,
      })),
    };
    if (d.workspace.firings !== null || url.scope.kind !== "workspace" || activeCount === undefined) {
      return withNames;
    }
    return {
      ...withNames,
      workspace: { ...withNames.workspace, firings: activeCount },
    };
  }, [riskQ.data, projectNames, url.scope.kind, activeCount, workspaceName, ws]);

  return (
    <div className="space-y-4" data-testid="overview">
      {stripData && (
        <ScopeStrip ws={ws} data={stripData} onSelect={url.setScope} />
      )}

      <div className="grid grid-cols-1 gap-3 lg:grid-cols-[1.4fr_1fr]">
        <HeatmapPanel
          data={heatmapView}
          loading={heatQ.isLoading}
          error={heatQ.isError}
          dim={url.heatmap}
          onDimChange={url.setHeatmap}
          projectNames={projectNames}
          onCellClick={({ y }) => {
            if (!y || y === "__workspace__") return;
            if (url.heatmap === "a") {
              url.setScope({ kind: "project", id: y });
            } else if (url.heatmap === "b") {
              url.setScope({ kind: "endpoint", id: y });
            }
            // dim "c": y is a timestamp bucket — not a navigable scope.
          }}
        />
        <TimelinePanel data={timelineView} loading={timeQ.isLoading} />
      </div>

      <SectionCard
        title="Recent alerts"
        icon={ENTITY_ICONS.alert}
        meta={
          <span className="font-sans text-meta tabular-nums text-fg-secondary">
            {activeCount ?? 0} active
          </span>
        }
        actions={
          <Link
            href={`?view=triage&window=${url.window}`}
            className="inline-flex items-center gap-1 font-sans text-meta font-medium text-primary underline-offset-4 hover:underline"
            data-testid="view-triage-link"
          >
            Open the triage queue
            <ArrowRight className="size-3" aria-hidden />
          </Link>
        }
        contentClassName="p-0"
        testId="recent-alerts"
      >
        <div className="px-4 pt-3 empty:hidden">
          <FilteredByRbacBanner visible={getFilteredByRbac(alertsQ.data)} />
        </div>
        {alertsQ.isLoading ? (
          <AlertRowsSkeleton />
        ) : rows.length === 0 ? (
          <EmptyState
            variant="panel"
            tone="success"
            title="No alerts in this window"
            description={
              severity === "all"
                ? "Nothing needs attention across this workspace's projects."
                : "No alerts at this severity. Clear the severity filter to see the rest."
            }
            testId="recent-alerts-empty"
          />
        ) : (
          <div className="divide-y divide-border/60">
            {rows.map((r) => (
              <AlertListRow
                key={r.alert_id}
                alert={toListRowAlert(r)}
                scope="workspace"
                testId={`firing-row-${r.alert_id}`}
                {...workspaceRowLinks(ws, r, projectNames)}
              />
            ))}
          </div>
        )}
      </SectionCard>
    </div>
  );
}

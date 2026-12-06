"use client";

/**
 * Workspace alerts — "Risk across hierarchy" tiles.
 *
 * W6P-T1:
 *   - Counts read "N alerts" (never "firings").
 *   - Sentence case throughout (no `uppercase`).
 *   - Band colour comes from the shared severity registry
 *     (`SEVERITY_STATUS` / `INTENT_STYLES`), so Low is neutral grey — the
 *     same tone as the severity toolbar on this page — and never green.
 *   - A project tile's device count is the enrolled-device count from the
 *     same source as the project's Devices page and nav badge
 *     (`["devices", "list", "project", p]` → `api.devices.list`). It is
 *     shown for endpoint projects only, and omitted while unknown or on
 *     error, so the strip never contradicts Posture / Devices with a
 *     zero-filled figure from the risk envelope.
 */

import { useQueries, useQuery } from "@tanstack/react-query";

import { api } from "@/lib/api";
import { INTENT_STYLES, SEVERITY_STATUS } from "@/lib/status";
import { cn } from "@/lib/utils";

import type { Scope } from "../_hooks/useAlertsUrlState";
import { alertsLabel, devicesLabel } from "./labels";

type Band = "low" | "medium" | "high" | "critical";

interface Tile {
  id?: string;
  name: string;
  risk_score: number;
  band: Band;
  /** `null` = the risk endpoint did not report a count (legacy shape). */
  firings: number | null;
}

interface ProjectTile extends Tile {
  /**
   * Device count from the risk envelope. Not rendered: the legacy envelope
   * zero-fills it, so the strip reads the live enrolled-device count instead.
   */
  endpoints?: number | null;
}

interface FleetTile extends Tile {
  healthy: number;
  total: number;
}

export interface ScopeStripData {
  workspace: Tile & { delta?: number };
  projects: ProjectTile[];
  fleets: FleetTile[];
}

/** Max project tiles shown in the strip. */
const PROJECT_TILES = 3;

/** Tile chrome per band — neutral for Low, alarm colour only above it. */
const BAND_TILE: Record<Band, string> = {
  low: "border-border bg-card hover:bg-surface-2",
  medium: cn(INTENT_STYLES.warn.border, "bg-card hover:bg-surface-2"),
  high: cn(INTENT_STYLES.danger.border, INTENT_STYLES.danger.bg),
  critical: cn(INTENT_STYLES.danger.border, INTENT_STYLES.danger.bg),
};

/** Score colour per band — the headline number stays plain for Low. */
const BAND_SCORE: Record<Band, string> = {
  low: "text-foreground",
  medium: INTENT_STYLES.warn.fg,
  high: INTENT_STYLES.danger.fg,
  critical: INTENT_STYLES.danger.fg,
};

/** Band chip: intent dot + sentence-case label (colour always pairs with a dot). */
function BandLabel({ band }: { band: Band }) {
  const s = SEVERITY_STATUS[band];
  return (
    <span
      data-testid="scope-tile-band"
      data-band={band}
      className={cn(
        "inline-flex items-center gap-1 text-meta font-medium",
        band === "low" ? "text-fg-secondary" : INTENT_STYLES[s.intent].fg,
      )}
    >
      <span aria-hidden className={cn("size-1.5 rounded-full", INTENT_STYLES[s.intent].dot)} />
      {s.label}
    </span>
  );
}

/**
 * Enrolled-device counts for the shown project tiles, keyed by project id.
 * Only endpoint projects get a count; a missing key means "unknown — omit".
 */
function useProjectDeviceCounts(ws: string, projectIds: string[]): Map<string, number> {
  // Same key + fetch as `useWorkspaceProjectNames` in view-overview (cache hit).
  const projectsQ = useQuery({
    queryKey: ["projects", ws, "alerts-heatmap-names"],
    queryFn: () => api.projects.list(ws),
    staleTime: 5 * 60_000,
    enabled: ws.length > 0 && projectIds.length > 0,
  });
  const endpointIds = projectIds.filter((id) =>
    (projectsQ.data?.projects ?? []).some(
      (p) => p.project_id === id && (p.kind ?? "agent") === "endpoint",
    ),
  );
  // Same key + fetch as the project Devices page and its nav badge.
  const devicesQs = useQueries({
    queries: endpointIds.map((id) => ({
      queryKey: ["devices", "list", "project", id],
      queryFn: () => api.devices.list({ workspace_id: ws, project_id: id }),
      staleTime: 15_000,
      retry: false,
    })),
  });
  const counts = new Map<string, number>();
  endpointIds.forEach((id, i) => {
    const devices = devicesQs[i]?.data?.devices;
    if (Array.isArray(devices)) counts.set(id, devices.length);
  });
  return counts;
}

export function ScopeStrip({
  ws,
  data,
  onSelect,
}: {
  ws: string;
  data: ScopeStripData;
  onSelect: (s: Scope) => void;
}) {
  const projects = data.projects.slice(0, PROJECT_TILES);
  const deviceCounts = useProjectDeviceCounts(
    ws,
    projects.map((p) => p.id ?? "").filter((id) => id.length > 0),
  );

  return (
    <section aria-label="Risk across hierarchy">
      <div className="mb-2 text-meta font-medium text-fg-secondary">
        Risk across hierarchy
      </div>
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-5">
        <button
          type="button"
          data-testid="scope-tile-workspace"
          onClick={() => onSelect({ kind: "workspace" })}
          className={cn(
            "rounded-lg border-2 p-3 text-left transition-colors",
            BAND_TILE[data.workspace.band],
          )}
        >
          <div className="text-meta font-medium text-fg-tertiary">Workspace</div>
          <div className="font-semibold text-foreground">{data.workspace.name}</div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className={cn("text-2xl font-bold", BAND_SCORE[data.workspace.band])}>
              {data.workspace.risk_score}
            </span>
            <BandLabel band={data.workspace.band} />
          </div>
          <div className="mt-1 text-meta text-fg-tertiary">
            {data.workspace.delta != null &&
              `${data.workspace.delta > 0 ? "↑" : "↓"} ${Math.abs(data.workspace.delta)} from yesterday · `}
            {data.workspace.firings !== null && alertsLabel(data.workspace.firings)}
          </div>
        </button>

        {projects.map((p) => {
          const devices = p.id ? deviceCounts.get(p.id) : undefined;
          const meta = [
            p.firings !== null ? alertsLabel(p.firings) : null,
            devices !== undefined ? devicesLabel(devices) : null,
          ].filter((m): m is string => m !== null);
          return (
            <button
              key={p.id}
              type="button"
              data-testid={`scope-tile-project-${p.id}`}
              onClick={() => onSelect({ kind: "project", id: p.id! })}
              className={cn("rounded-lg border p-3 text-left transition-colors", BAND_TILE[p.band])}
            >
              <div className="text-meta font-medium text-fg-tertiary">Project</div>
              <div className="font-semibold text-foreground">{p.name}</div>
              <div className="mt-1 flex items-baseline gap-2">
                <span className={cn("text-xl font-bold", BAND_SCORE[p.band])}>{p.risk_score}</span>
                <BandLabel band={p.band} />
              </div>
              {meta.length > 0 && (
                <div className="mt-1 text-meta text-fg-tertiary" data-testid={`scope-tile-project-meta-${p.id}`}>
                  {meta.join(" · ")}
                </div>
              )}
            </button>
          );
        })}

        {data.fleets.slice(0, 1).map((f) => {
          const meta = [
            f.firings !== null ? alertsLabel(f.firings) : null,
            // A zero-filled 0/0 (legacy envelope) is not a health figure.
            f.total > 0 ? `${f.healthy}/${f.total} healthy` : null,
          ].filter((m): m is string => m !== null);
          return (
            <button
              key={f.id}
              type="button"
              data-testid={`scope-tile-fleet-${f.id}`}
              onClick={() => onSelect({ kind: "fleet", id: f.id! })}
              className={cn("rounded-lg border p-3 text-left transition-colors", BAND_TILE[f.band])}
            >
              <div className="text-meta font-medium text-fg-tertiary">Fleet</div>
              <div className="font-semibold text-foreground">{f.name}</div>
              <div className="mt-1 flex items-baseline gap-2">
                <span className={cn("text-xl font-bold", BAND_SCORE[f.band])}>{f.risk_score}</span>
                <BandLabel band={f.band} />
              </div>
              {meta.length > 0 && (
                <div className="mt-1 text-meta text-fg-tertiary">{meta.join(" · ")}</div>
              )}
            </button>
          );
        })}
      </div>
    </section>
  );
}

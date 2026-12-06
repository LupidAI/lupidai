"use client";

/**
 * HeatmapPanel — "Where alerts happen" on the workspace alerts Overview.
 *
 * Three views of one sparse grid:
 *   a) projects × rules
 *   b) devices × rules
 *   c) time × projects
 *
 * Cells come from `data.cells` ({ x, y, count } triples). The row/column
 * union is derived from the cells; missing intersections render as a dimmed
 * `·` so the grid stays rectangular without the BFF backfilling zeros.
 *
 * Colour follows the status registry (UX-08): 0 is neutral, a few alerts are
 * the warn tint, many are solid warn, a hot spot is solid danger. An empty
 * window is a designed EmptyState, never a blank card (UX-38).
 */

import { Grid3x3 } from "lucide-react";

import { EmptyState } from "@/components/empty-state";
import { Skeleton } from "@/components/ui/skeleton";
import { INTENT_STYLES } from "@/lib/status";
import { cn } from "@/lib/utils";

import type { HeatmapDim } from "../_hooks/useAlertsUrlState";
import { WORKSPACE_SCOPE, heatmapAxisLabel } from "./labels";

interface Cell {
  x: string;
  y: string;
  count: number;
}

interface HeatmapMeta {
  filtered_by_rbac: boolean;
  x_axis_total: number;
  y_axis_total: number;
}

export interface HeatmapData {
  dim: string;
  window: string;
  cells: Cell[];
  meta: HeatmapMeta;
}

const TABS: ReadonlyArray<{ id: HeatmapDim; label: string }> = [
  { id: "a", label: "Projects × rules" },
  { id: "b", label: "Devices × rules" },
  { id: "c", label: "Time × projects" },
];

function cellClass(count: number): string {
  if (count === 0) return "bg-muted text-fg-tertiary";
  if (count < 3) return cn(INTENT_STYLES.warn.bg, INTENT_STYLES.warn.fg);
  if (count < 10) return INTENT_STYLES.warn.solid;
  return INTENT_STYLES.danger.solid;
}

export function HeatmapPanel({
  data,
  loading,
  error = false,
  dim,
  onDimChange,
  onCellClick,
  projectNames = {},
}: {
  /** project_id → name, for human row / column labels. */
  projectNames?: Record<string, string>;
  data: HeatmapData | undefined;
  loading: boolean;
  /** The heatmap request failed — say so instead of rendering a blank grid. */
  error?: boolean;
  dim: HeatmapDim;
  onDimChange: (d: HeatmapDim) => void;
  onCellClick: (cell: { x: string; y: string }) => void;
}) {
  const xs = Array.from(new Set(data?.cells.map((c) => c.x) ?? []));
  const ys = Array.from(new Set(data?.cells.map((c) => c.y) ?? []));
  // dim "c" puts hour buckets on x (keep raw); every other axis is a
  // rule id, project id or device id → human label.
  const xLabel = (x: string) => (dim === "c" ? x : heatmapAxisLabel(x, projectNames));
  const yLabel = (y: string) => heatmapAxisLabel(y, projectNames);
  const get = (y: string, x: string) =>
    data?.cells.find((c) => c.x === x && c.y === y)?.count ?? 0;
  const empty = !loading && (!data || data.cells.length === 0);

  return (
    <section
      className="flex min-w-0 flex-col rounded-lg border border-border bg-card p-3 shadow-card"
      data-testid="alerts-heatmap"
      aria-label="Where alerts happen"
    >
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-col gap-0.5">
          <h3 className="font-sans text-body font-semibold text-foreground">Where alerts happen</h3>
        </div>
        <div role="tablist" aria-label="Heatmap view" className="inline-flex rounded-md bg-muted p-0.5">
          {TABS.map((t) => (
            <button
              key={t.id}
              type="button"
              role="tab"
              aria-selected={dim === t.id}
              data-testid={`heatmap-tab-${t.id}`}
              onClick={() => onDimChange(t.id)}
              className={cn(
                "rounded-[5px] px-2 py-1 font-sans text-meta font-medium transition-colors",
                dim === t.id
                  ? "bg-background text-foreground shadow-xs"
                  : "text-fg-secondary hover:text-foreground",
              )}
            >
              {t.label}
            </button>
          ))}
        </div>
      </div>

      {loading && (
        <div className="space-y-2" aria-busy="true">
          <span className="sr-only">Loading…</span>
          <Skeleton className="h-8 w-full" />
          <Skeleton className="h-8 w-full" />
          <Skeleton className="h-8 w-2/3" />
        </div>
      )}

      {empty && (
        <EmptyState
          variant="panel"
          icon={Grid3x3}
          title={error ? "Couldn't load the heatmap" : "No alerts in this window"}
          description={
            error
              ? "The heatmap request failed. Try another view or a wider window."
              : "When alerts fire, this shows which projects, devices and rules they come from."
          }
          testId="heatmap-empty"
        />
      )}

      {!loading && !empty && data && (
        <>
          <div className="overflow-x-auto">
            <table className="w-full border-collapse font-sans text-meta">
              <thead>
                <tr>
                  <th></th>
                  {xs.map((x) => (
                    <th key={x} className="px-2 pb-1 text-center font-medium text-fg-secondary" title={x}>
                      {xLabel(x)}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {ys.map((y) => (
                  <tr key={y}>
                    <td className="pr-2 text-right font-medium text-foreground" title={y}>
                      {y === WORKSPACE_SCOPE ? (
                        <span className="italic text-fg-tertiary">Workspace scope</span>
                      ) : (
                        yLabel(y)
                      )}
                    </td>
                    {xs.map((x) => {
                      const c = get(y, x);
                      return (
                        <td key={x} className="p-1">
                          <button
                            type="button"
                            data-testid={`heatmap-cell-${y}-${x}`}
                            onClick={() => onCellClick({ x, y })}
                            aria-label={`${c} alert${c === 1 ? "" : "s"}: ${yLabel(y)} × ${xLabel(x)}`}
                            className={cn(
                              "h-8 w-full rounded border border-transparent text-center tabular-nums transition-[filter] hover:brightness-95",
                              cellClass(c),
                            )}
                          >
                            {c === 0 ? "·" : c}
                          </button>
                        </td>
                      );
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="mt-2 font-sans text-meta text-fg-tertiary">Select a cell to filter to that project or device.</p>
        </>
      )}
    </section>
  );
}

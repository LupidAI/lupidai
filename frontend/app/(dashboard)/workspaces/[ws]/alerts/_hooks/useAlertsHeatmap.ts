"use client";

/**
 * Task 7.1 — alerts heatmap query.
 *
 * The URL state uses a compact `a`/`b`/`c` dimension code (mirrors
 * `useAlertsUrlState.HeatmapDim`); the backend speaks the longer
 * `projects-rules` / `endpoints-rules` / `time-projects` strings. The
 * translation lives here so consumers stay agnostic.
 */

import { useQuery } from "@tanstack/react-query";

import { api } from "@/lib/api";

import type { HeatmapDim, Window } from "./useAlertsUrlState";

const DIM_TO_SERVER: Record<HeatmapDim, string> = {
  a: "projects-rules",
  b: "endpoints-rules",
  c: "time-projects",
};

export interface UseAlertsHeatmapArgs {
  ws: string;
  dim: HeatmapDim;
  window: Window;
}

export function useAlertsHeatmap(args: UseAlertsHeatmapArgs) {
  const { ws, dim, window } = args;
  return useQuery({
    queryKey: ["alerts", "heatmap", ws, { dim, window }],
    queryFn: () =>
      api.workspaceAlerts.heatmap(ws, {
        dim: DIM_TO_SERVER[dim],
        window,
      }),
    staleTime: 30_000,
  });
}

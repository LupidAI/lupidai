"use client";

import { useRouter, usePathname, useSearchParams } from "next/navigation";
import { useCallback, useMemo } from "react";

export type ViewMode = "overview" | "triage" | "all";
export type Window = "24h" | "7d" | "30d";
export type HeatmapDim = "a" | "b" | "c"; // a=projects×rules, b=endpoints×rules, c=time×projects
export type Scope =
  | { kind: "workspace" }
  | { kind: "project"; id: string }
  | { kind: "fleet"; id: string }
  | { kind: "endpoint"; id: string };

export interface AlertsUrlState {
  view: ViewMode;
  window: Window;
  heatmap: HeatmapDim;
  scope: Scope;
  setView: (v: ViewMode) => void;
  setWindow: (w: Window) => void;
  setHeatmap: (h: HeatmapDim) => void;
  setScope: (s: Scope) => void;
}

const VIEW_VALUES = ["overview", "triage", "all"] as const;
const WINDOW_VALUES = ["24h", "7d", "30d"] as const;
const HEATMAP_VALUES = ["a", "b", "c"] as const;

function parseView(raw: string | null): ViewMode {
  return (VIEW_VALUES as readonly string[]).includes(raw ?? "")
    ? (raw as ViewMode)
    : "overview";
}

function parseWindow(raw: string | null): Window {
  return (WINDOW_VALUES as readonly string[]).includes(raw ?? "")
    ? (raw as Window)
    : "7d";
}

function parseHeatmap(raw: string | null): HeatmapDim {
  return (HEATMAP_VALUES as readonly string[]).includes(raw ?? "")
    ? (raw as HeatmapDim)
    : "a";
}

function parseScope(raw: string | null): Scope {
  if (!raw || raw === "workspace") return { kind: "workspace" };
  const idx = raw.indexOf(":");
  if (idx <= 0) return { kind: "workspace" };
  const kind = raw.slice(0, idx);
  const id = raw.slice(idx + 1);
  if (id && (kind === "project" || kind === "fleet" || kind === "endpoint")) {
    return { kind, id };
  }
  return { kind: "workspace" };
}

function encodeScope(s: Scope): string | null {
  if (s.kind === "workspace") return null;
  return `${s.kind}:${s.id}`;
}

export function useAlertsUrlState(): AlertsUrlState {
  const router = useRouter();
  const pathname = usePathname();
  const params = useSearchParams();

  const view = parseView(params.get("view"));
  const windowVal = parseWindow(params.get("window"));
  const heatmap = parseHeatmap(params.get("heatmap"));
  const scope = useMemo(() => parseScope(params.get("scope")), [params]);

  const writeParam = useCallback(
    (key: string, value: string | null) => {
      const next = new URLSearchParams(params.toString());
      if (value === null || value === "") next.delete(key);
      else next.set(key, value);
      const query = next.toString();
      router.replace(query ? `${pathname}?${query}` : pathname);
    },
    [params, router, pathname],
  );

  return {
    view,
    window: windowVal,
    heatmap,
    scope,
    setView: (v) => writeParam("view", v === "overview" ? null : v),
    setWindow: (w) => writeParam("window", w === "7d" ? null : w),
    setHeatmap: (h) => writeParam("heatmap", h === "a" ? null : h),
    setScope: (s) => writeParam("scope", encodeScope(s)),
  };
}

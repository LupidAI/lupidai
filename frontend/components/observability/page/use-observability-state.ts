"use client";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { useCallback, useMemo } from "react";

// ─── Types ────────────────────────────────────────────────────────────────────

export type ChipType = "fleet" | "endpoint" | "kind" | "project";
export type Chip = { type: ChipType; value: string };
export type Tab = "incidents" | "signal" | "all" | "shield" | "agents";
export type Trend = "stacked" | "multiline";
export type Horizon = "1h" | "24h" | "7d" | "30d" | string;
export type PanelRef = { kind: "firing" | "endpoint"; id: string } | null;

export interface ObservabilityState {
  since: Horizon;
  until: string | null;
  project: string | null;
  fleet: string[];
  endpoint: string[];
  kind: string[];
  tab: Tab;
  trend: Trend;
  panel: PanelRef;
}

// ─── localStorage keys ───────────────────────────────────────────────────────

const STORAGE = {
  horizon: "observability:lastHorizon",
  trend: "observability:lastTrend",
  tab: "observability:lastTab",
} as const;

// ─── Helpers ─────────────────────────────────────────────────────────────────

function readSticky<T extends string>(key: string, fallback: T): T {
  if (typeof window === "undefined") return fallback;
  return (window.localStorage.getItem(key) ?? fallback) as T;
}

function writeSticky(key: string, value: string): void {
  if (typeof window === "undefined") return;
  window.localStorage.setItem(key, value);
}

function parsePanel(raw: string | null): PanelRef {
  if (raw === null) return null;
  if (raw.startsWith("firing:")) return { kind: "firing", id: raw.slice(7) };
  if (raw.startsWith("endpoint:")) return { kind: "endpoint", id: raw.slice(9) };
  return null;
}

// ─── Hook ─────────────────────────────────────────────────────────────────────

export function useObservabilityState() {
  const params = useSearchParams();
  const router = useRouter();
  const pathname = usePathname();

  // ── Derived state (URL → localStorage sticky → hardcoded default) ──────────
  const state: ObservabilityState = useMemo(() => {
    const fallbackSince = readSticky<Horizon>(STORAGE.horizon, "24h");
    const fallbackTrend = readSticky<Trend>(STORAGE.trend, "stacked");
    const fallbackTab = readSticky<Tab>(STORAGE.tab, "incidents");

    return {
      since: params?.get("since") ?? fallbackSince,
      until: params?.get("until") ?? null,
      project: params?.get("project") ?? null,
      fleet: params?.getAll("fleet") ?? [],
      endpoint: params?.getAll("endpoint") ?? [],
      kind: params?.getAll("kind") ?? [],
      tab: (params?.get("tab") as Tab) ?? fallbackTab,
      trend: (params?.get("trend") as Trend) ?? fallbackTrend,
      panel: parsePanel(params?.get("panel") ?? null),
    };
  }, [params]);

  // ── URL writer ───────────────────────────────────────────────────────────────
  const writeUrl = useCallback(
    (next: URLSearchParams) => {
      const qs = next.toString();
      router.replace(qs ? `${pathname}?${qs}` : pathname);
    },
    [router, pathname],
  );

  /** Clone the current params bag so mutations don't affect the live params. */
  const cloneParams = useCallback(
    () => new URLSearchParams(params?.toString() ?? ""),
    [params],
  );

  // ── Mutators ─────────────────────────────────────────────────────────────────

  const setSince = useCallback(
    (h: Horizon) => {
      const next = cloneParams();
      next.set("since", h);
      next.delete("until"); // range mode ended
      writeSticky(STORAGE.horizon, h);
      writeUrl(next);
    },
    [cloneParams, writeUrl],
  );

  const setRange = useCallback(
    (since: string, until: string) => {
      const next = cloneParams();
      next.set("since", since);
      next.set("until", until);
      writeUrl(next);
    },
    [cloneParams, writeUrl],
  );

  const setTab = useCallback(
    (t: Tab) => {
      const next = cloneParams();
      next.set("tab", t);
      writeSticky(STORAGE.tab, t);
      writeUrl(next);
    },
    [cloneParams, writeUrl],
  );

  const setTrend = useCallback(
    (t: Trend) => {
      const next = cloneParams();
      next.set("trend", t);
      writeSticky(STORAGE.trend, t);
      writeUrl(next);
    },
    [cloneParams, writeUrl],
  );

  const addChip = useCallback(
    (c: Chip) => {
      const next = cloneParams();
      if (c.type === "project") {
        // Single-value: replace any existing project param.
        next.set("project", c.value);
      } else {
        // Multi-value: append only if not already present (deduplicate).
        const existing = next.getAll(c.type);
        if (!existing.includes(c.value)) {
          next.append(c.type, c.value);
        }
      }
      writeUrl(next);
    },
    [cloneParams, writeUrl],
  );

  const removeChip = useCallback(
    (c: Chip) => {
      const next = cloneParams();
      if (c.type === "project") {
        next.delete("project");
      } else {
        // Rebuild the list without the removed value.
        const remaining = next.getAll(c.type).filter((v) => v !== c.value);
        next.delete(c.type);
        for (const v of remaining) {
          next.append(c.type, v);
        }
      }
      writeUrl(next);
    },
    [cloneParams, writeUrl],
  );

  const openPanel = useCallback(
    (panel: NonNullable<PanelRef>) => {
      const next = cloneParams();
      next.set("panel", `${panel.kind}:${panel.id}`);
      writeUrl(next);
    },
    [cloneParams, writeUrl],
  );

  const closePanel = useCallback(() => {
    const next = cloneParams();
    next.delete("panel");
    writeUrl(next);
  }, [cloneParams, writeUrl]);

  return {
    state,
    setSince,
    setRange,
    setTab,
    setTrend,
    addChip,
    removeChip,
    openPanel,
    closePanel,
  };
}

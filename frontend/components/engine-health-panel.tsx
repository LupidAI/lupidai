"use client";

import { useQuery } from "@tanstack/react-query";
import { CheckCircle2, Clock, AlertTriangle, RefreshCw } from "lucide-react";

import { api } from "@/lib/api";
import { cn } from "@/lib/utils";
import { formatWithTz } from "@/lib/time";
import type { EngineSyncState } from "@/lib/types";

/**
 * ENG-5 (= NAV-8 = SEC-5) — Engine-Health console panel.
 *
 * Surfaces the agent-side engine's policy-convergence state reported via the
 * ENG-4 heartbeat: sync_state (in_sync / pending / stale / drifted), the
 * applied-vs-desired bundle hash, and heartbeat recency. A `stale` (engine
 * gone quiet) or `drifted` (applied ≠ desired) state raises a fail-closed
 * banner — the operator must know when enforcement on the agent may not match
 * central's intent. Colors route through the semantic --audit-outcome-* tokens
 * (no hardcoded hex): in_sync=allow, pending=flag, stale=flag, drifted=deny.
 */

const STATE_CFG: Record<
  EngineSyncState,
  { label: string; token: string; Icon: typeof CheckCircle2; alarming: boolean; blurb: string }
> = {
  in_sync: {
    label: "In sync",
    token: "var(--audit-outcome-allow)",
    Icon: CheckCircle2,
    alarming: false,
    blurb: "The engine has applied the current enforcement bundle.",
  },
  pending: {
    label: "Pending",
    token: "var(--audit-outcome-flag)",
    Icon: Clock,
    alarming: false,
    blurb: "Waiting for the engine to apply the latest bundle (within the grace window).",
  },
  stale: {
    label: "Stale",
    token: "var(--audit-outcome-flag)",
    Icon: AlertTriangle,
    alarming: true,
    blurb: "No recent heartbeat — the engine may be down or partitioned. Enforcement on the agent cannot be confirmed current.",
  },
  drifted: {
    label: "Drifted",
    token: "var(--audit-outcome-deny)",
    Icon: AlertTriangle,
    alarming: true,
    blurb: "The engine is applying a DIFFERENT bundle than central intends — enforcement does not match the desired policy.",
  },
};

function shortHash(h: string | null | undefined): string {
  if (!h) return "—";
  return h.length > 12 ? `${h.slice(0, 12)}…` : h;
}

export function EngineHealthPanel({ agentId }: { agentId: string }) {
  const { data, isLoading, isError, refetch, isFetching } = useQuery({
    queryKey: ["engine-health", agentId],
    queryFn: () => api.agents.engineHealth(agentId),
    enabled: agentId.length > 0,
    refetchInterval: 30_000,
    retry: false,
  });

  const cfg = data ? STATE_CFG[data.sync_state] : null;
  const Icon = cfg?.Icon ?? Clock;

  return (
    <section
      className="rounded border border-border bg-card p-4"
      data-testid="engine-health-panel"
      data-sync-state={data?.sync_state ?? "unknown"}
    >
      <header className="mb-3 flex items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <span className="text-sm font-semibold">Engine health</span>
          {cfg && (
            <span
              className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-eyebrow uppercase tracking-[0.04em] border"
              style={{ color: cfg.token, borderColor: cfg.token }}
              data-testid="engine-health-chip"
            >
              <Icon className="size-3" style={{ color: cfg.token }} />
              {cfg.label}
            </span>
          )}
        </div>
        <button
          type="button"
          onClick={() => refetch()}
          disabled={isFetching}
          className="text-fg-tertiary hover:text-foreground transition-colors"
          aria-label="Refresh engine health"
          data-testid="engine-health-refresh"
        >
          <RefreshCw className={cn("size-3.5", isFetching && "animate-spin")} />
        </button>
      </header>

      {isLoading ? (
        <p className="text-sm text-muted-foreground">Loading engine health…</p>
      ) : isError || !data || !cfg ? (
        <p className="text-sm text-muted-foreground" data-testid="engine-health-unavailable">
          Engine health is unavailable — the agent has not reported a heartbeat yet.
        </p>
      ) : (
        <div className="space-y-3">
          {cfg.alarming && (
            <div
              role="status"
              aria-live="polite"
              className="flex items-start gap-2 rounded border p-2.5 text-sm"
              style={{
                borderColor: cfg.token,
                color: cfg.token,
                background: `color-mix(in oklch, ${cfg.token}, transparent 92%)`,
              }}
              data-testid="engine-health-banner"
            >
              <AlertTriangle className="mt-0.5 size-4 shrink-0" />
              <span>{cfg.blurb}</span>
            </div>
          )}
          {!cfg.alarming && (
            <p className="text-sm text-muted-foreground">{cfg.blurb}</p>
          )}
          <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-sm">
            <dt className="text-muted-foreground">Applied bundle</dt>
            <dd className="font-mono" data-testid="engine-health-applied">
              {shortHash(data.applied_bundle_hash)}
            </dd>
            <dt className="text-muted-foreground">Desired bundle</dt>
            <dd className="font-mono" data-testid="engine-health-desired">
              {shortHash(data.desired_bundle_hash)}
            </dd>
            <dt className="text-muted-foreground">Last heartbeat</dt>
            <dd data-testid="engine-health-heartbeat">
              {data.heartbeat_at ? formatWithTz(data.heartbeat_at) : "never"}
            </dd>
            <dt className="text-muted-foreground">Protocol</dt>
            <dd>{data.protocol_version ?? "—"}</dd>
          </dl>
        </div>
      )}
    </section>
  );
}

"use client"

/**
 * MISSING-3 — Engine-fleet roll-up card.
 *
 * O-1: the fleet covers every enforcement point — policy-decision engines
 * (PDP sidecar / R22 proxy) AND enrolled endpoint devices (counted by their
 * shield heartbeat and the policy bundle they fetched). Offline devices have
 * their own neutral bucket; they are not "diverging".
 *
 * Tenant-wide companion to the per-agent `<EngineHealthPanel>`. Reads
 * `GET /api/v1/agents/engine-fleet-health` and renders the sync-state counts as
 * tone-coded chips:
 *   - in_sync           → ok (emerald)
 *   - pending           → info (the grace-window bucket)
 *   - stale / drifted   → danger (enforcement may not match central intent)
 *   - never_heartbeated → warn/muted, explicitly labelled (its OWN bucket, not
 *     folded into pending)
 *
 * W6P-T5 (UX-07, principle 3): a bucket at 0 is neutral grey — the tone only
 * applies once the count is non-zero (`countIntent`).
 *
 * W6P-T5 — fleet vs Posture: the workspace Posture "Policy out of date" tile
 * counts devices that have not checked in or picked up a policy in 24 h
 * (`devices.updated_at`, `workspace_posture.rs`). That is a different set
 * from the buckets here: Stale/Drifted are about a live engine's applied
 * policy, and a device silent for 2 min–24 h already counts as Stale/Offline
 * here before Posture flags it. The footnote points at Posture; it never
 * claims the two counts match.
 *
 * A non-zero stale/drifted count raises a fail-closed advisory banner — the
 * operator must know when engines across the fleet may be diverging.
 */

import { useQuery } from "@tanstack/react-query"
import { AlertTriangle, Boxes, RefreshCw } from "lucide-react"

import { api } from "@/lib/api"
import { cn } from "@/lib/utils"
import type { EngineFleetHealth } from "@/lib/types"
import { countIntent } from "@/lib/status"
import { Chip, chipToneIntent, type ChipTone } from "@/components/chip"

const TILES: ReadonlyArray<{
  key: Exclude<keyof EngineFleetHealth, "total">
  label: string
  tone: ChipTone
  /** What the bucket counts, shown as the chip's tooltip. */
  hint: string
  testid: string
}> = [
  {
    key: "in_sync",
    label: "In sync",
    tone: "ok",
    hint: "Running the current policy",
    testid: "engine-fleet-in-sync",
  },
  {
    key: "pending",
    label: "Pending",
    tone: "info",
    hint: "Connected and picking up the current policy (usually within 30 seconds)",
    testid: "engine-fleet-pending",
  },
  {
    key: "stale",
    label: "Stale",
    tone: "danger",
    hint: "No check-in for over 2 minutes, so its policy can't be confirmed",
    testid: "engine-fleet-stale",
  },
  {
    key: "drifted",
    label: "Drifted",
    tone: "danger",
    hint: "Reporting a different policy from the current one",
    testid: "engine-fleet-drifted",
  },
  {
    key: "never_heartbeated",
    label: "Never connected",
    tone: "warn",
    hint: "Enrolled or registered but has never checked in",
    testid: "engine-fleet-never-heartbeated",
  },
  {
    key: "offline",
    label: "Offline",
    tone: "neutral",
    hint: "Disconnected, or no check-in for more than 24 hours",
    testid: "engine-fleet-offline",
  },
]

/** A bucket's tone at a given count: neutral at 0, its own tone otherwise. */
export function fleetChipTone(tone: ChipTone, n: number): ChipTone {
  return countIntent(n, chipToneIntent(tone))
}

export function EngineFleetRollup({ className }: { className?: string }) {
  const { data, isLoading, isError, refetch, isFetching } = useQuery<EngineFleetHealth>({
    queryKey: ["engine-fleet-health"],
    queryFn: () => api.agents.engineFleetHealth(),
    refetchInterval: 30_000,
    retry: false,
  })

  const diverging = data ? data.stale + data.drifted : 0
  // Offline + never-connected enforcement points (engines AND devices). This
  // is NOT the same set as Posture's "Policy out of date": that tile is
  // per-workspace, devices only, and keyed on 24 h without an update — so the
  // note below only points at it, it never claims the counts match.
  const unreachable = data ? (data.offline ?? 0) + data.never_heartbeated : 0

  return (
    <section
      className={cn("rounded border border-border bg-card p-4", className)}
      data-testid="engine-fleet-rollup"
      data-diverging={diverging}
    >
      <header className="mb-3 flex items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <Boxes className="size-4 text-fg-secondary" />
          <span className="text-sm font-semibold">Enforcement fleet</span>
          {data && (
            <Chip tone="neutral" data-testid="engine-fleet-total">
              {data.total} total
            </Chip>
          )}
        </div>
        <button
          type="button"
          onClick={() => refetch()}
          disabled={isFetching}
          className="text-fg-tertiary transition-colors hover:text-foreground"
          aria-label="Refresh engine fleet health"
          data-testid="engine-fleet-refresh"
        >
          <RefreshCw className={cn("size-3.5", isFetching && "animate-spin")} />
        </button>
      </header>
      <p className="-mt-2 mb-3 text-meta text-muted-foreground">
        Policy engines and enrolled devices, and whether each runs the current
        policy.
      </p>

      {isLoading ? (
        <p className="text-sm text-muted-foreground">Loading fleet health…</p>
      ) : isError || !data ? (
        <p className="text-sm text-muted-foreground" data-testid="engine-fleet-unavailable">
          Fleet health is unavailable.
        </p>
      ) : data.total === 0 ? (
        <p className="text-sm text-muted-foreground" data-testid="engine-fleet-empty">
          No policy engines or enrolled devices yet.
        </p>
      ) : (
        <div className="space-y-3">
          {diverging > 0 && (
            <div
              role="status"
              aria-live="polite"
              className="flex items-start gap-2 rounded border p-2.5 text-sm"
              style={{
                borderColor: "var(--audit-outcome-deny)",
                color: "var(--audit-outcome-deny)",
                background: "color-mix(in oklch, var(--audit-outcome-deny), transparent 92%)",
              }}
              data-testid="engine-fleet-banner"
            >
              <AlertTriangle className="mt-0.5 size-4 shrink-0" />
              <span>
                {diverging} enforcement point{diverging === 1 ? "" : "s"} may not be
                running the current policy (stale or drifted). Enforcement on{" "}
                {diverging === 1 ? "it" : "them"} cannot be confirmed current.
              </span>
            </div>
          )}
          <div className="flex flex-wrap gap-2">
            {TILES.map((t) => {
              const n = data[t.key] ?? 0
              const tone = fleetChipTone(t.tone, n)
              return (
                <Chip
                  key={t.key}
                  tone={tone}
                  withDot
                  title={t.hint}
                  data-testid={t.testid}
                  data-count={n}
                >
                  <span className="tabular-nums">{n}</span>
                  <span className="ml-1 normal-case">{t.label}</span>
                </Chip>
              )
            })}
          </div>
          {unreachable > 0 && (
            <p className="text-meta text-fg-tertiary" data-testid="engine-fleet-unreachable-note">
              {unreachable === 1
                ? "1 enforcement point is offline or has never connected, so it can't pick up policy changes."
                : `${unreachable} enforcement points are offline or have never connected, so they can't pick up policy changes.`}{" "}
              Devices with no check-in for 24 hours show under Posture → Policy out of date.
            </p>
          )}
        </div>
      )}
    </section>
  )
}

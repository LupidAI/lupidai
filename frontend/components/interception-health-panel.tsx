"use client"
import { useQuery } from "@tanstack/react-query"
import { CheckCircle2, AlertTriangle, AlertCircle, HelpCircle, Activity } from "lucide-react"

import { api } from "@/lib/api"
import { cn } from "@/lib/utils"
import type { InterceptionStatus, InterceptionDiagnostic, TrafficMode } from "@/lib/types"

// ─── Traffic-mode presentation ─────────────────────────────────────────────────
//
// The `traffic_mode` column is stamped at SDK-register time (`'sdk-direct'`) and
// only overwritten by the gateway hot path for HTTPS-proxy traffic. Governed
// calls that traverse the R22 LLM reverse-proxy carry `decision_source=proxy`
// in the audit store but do NOT update `traffic_mode`, so a freshly onboarded
// agent governed entirely via R22 can still read `'sdk-direct'` here (finding
// F-2). Until the backend reconciles the column from `decision_source`, we map
// the value to an honest label and DON'T over-assert a specific plane when the
// signal is the default/ambiguous `sdk-direct` / `unknown`.
function trafficModeLabel(mode: TrafficMode): { label: string; asserted: boolean } {
  switch (mode) {
    case "https-proxy":
      return { label: "HTTPS proxy", asserted: true }
    case "mcp-jsonrpc":
      return { label: "MCP gateway", asserted: true }
    case "sdk-direct":
      // The default register-time stamp — could be true SDK-direct OR a call
      // that actually traversed R22. Don't claim "SDK direct" definitively.
      return { label: "SDK / proxy", asserted: false }
    case "unknown":
    default:
      return { label: "unconfirmed plane", asserted: false }
  }
}

// ─── Status presentation table ────────────────────────────────────────────────
//
// Centralised so the badge, banner, and accent-bar all stay in sync. Keep the
// palette tied to existing Tailwind tokens used elsewhere in the dashboard
// (emerald = healthy, amber = warning, rose = error, sky = info) so this card
// reads as part of the agent detail surface, not a one-off design.

const STATUS_CFG: Record<InterceptionStatus, {
  label: string
  text: string
  bg: string
  bar: string
  Icon: typeof CheckCircle2
}> = {
  healthy: {
    label: "Healthy",
    text: "text-emerald-600 dark:text-emerald-400",
    bg: "bg-emerald-500/10 border-emerald-500/25",
    bar: "bg-emerald-500",
    Icon: CheckCircle2,
  },
  warning: {
    label: "Warning",
    text: "text-amber-600 dark:text-amber-400",
    bg: "bg-amber-500/10 border-amber-500/25",
    bar: "bg-amber-500",
    Icon: AlertTriangle,
  },
  stale: {
    label: "Stale",
    text: "text-amber-600 dark:text-amber-400",
    bg: "bg-amber-500/10 border-amber-500/25",
    bar: "bg-amber-500",
    Icon: AlertCircle,
  },
  // never_seen 5–10 min after registration is *waiting*, not incident.
  // Stripe / Datadog / Honeycomb empty-state convention: neutral info tone,
  // self-resolving once data arrives.  Reserve rose for actual failures.
  never_seen: {
    label: "Waiting for first request",
    text: "text-sky-600 dark:text-sky-400",
    bg: "bg-sky-500/10 border-sky-500/20",
    bar: "bg-sky-500/60",
    Icon: HelpCircle,
  },
}

function formatRelative(seconds: number | null): string {
  if (seconds == null) return "never"
  if (seconds < 60) return `${seconds}s ago`
  if (seconds < 3_600) return `${Math.floor(seconds / 60)}m ago`
  if (seconds < 86_400) return `${Math.floor(seconds / 3_600)}h ago`
  return `${Math.floor(seconds / 86_400)}d ago`
}

function DiagnosticRow({ d }: { d: InterceptionDiagnostic }) {
  const cfg = d.level === "error"
    ? { tone: "text-rose-600 dark:text-rose-400",   Icon: AlertCircle }
    : d.level === "warn"
    ? { tone: "text-amber-600 dark:text-amber-400", Icon: AlertTriangle }
    : { tone: "text-sky-600 dark:text-sky-400",     Icon: Activity }
  return (
    <div className="flex items-start gap-2 text-body leading-relaxed">
      <cfg.Icon className={cn("size-3.5 shrink-0 mt-0.5", cfg.tone)} />
      <span className="text-fg-tertiary">{d.message}</span>
    </div>
  )
}

// ─── Panel ────────────────────────────────────────────────────────────────────

export function InterceptionHealthPanel({ wsId, pId, agentId }: { wsId: string; pId: string; agentId: string }) {
  // Refetch every 10s while the panel is visible — Phase 5 traffic counters
  // bounce on a 5s flush window so anything more aggressive is wasted.
  const { data, isLoading, error } = useQuery({
    queryKey: ["agent-interception-health", wsId, pId, agentId],
    queryFn: () => api.agents.interceptionHealth(wsId, pId, agentId),
    refetchInterval: 10_000,
    staleTime: 5_000,
  })

  if (isLoading) {
    return (
      <div className="rounded-lg border border-border/30 bg-card px-4 py-3.5 animate-pulse">
        <div className="h-3 w-32 bg-muted/40 rounded mb-3" />
        <div className="h-2 w-full bg-muted/30 rounded" />
      </div>
    )
  }

  if (error || !data) {
    return (
      <div className="rounded-lg border border-border/30 bg-card px-4 py-3.5">
        <span className="text-meta font-semibold uppercase tracking-mono text-fg-tertiary block mb-1">
          Interception Health
        </span>
        <span className="text-sm text-fg-tertiary">
          Unable to load — {error instanceof Error ? error.message : "unknown error"}
        </span>
      </div>
    )
  }

  const cfg = STATUS_CFG[data.status]
  const StatusIcon = cfg.Icon

  return (
    <div className={cn(
      "rounded-lg border bg-card overflow-hidden animate-fade-in-up",
      "border-border",
    )}
      data-testid="interception-health-panel"
    >
      {/* Top accent bar — picks up the status colour without dominating the layout. */}
      <div className={cn("h-0.5 w-full", cfg.bar)} />

      <div className="px-4 py-3.5 space-y-3">
        <div className="flex items-center justify-between gap-3">
          <div className="space-y-0.5">
            <span className="text-meta font-semibold uppercase tracking-mono text-fg-tertiary block">
              Interception Health
            </span>
            <div className="flex items-center gap-2">
              <StatusIcon className={cn("size-4", cfg.text)} />
              <span className={cn("text-sm font-semibold", cfg.text)} data-testid="interception-health-status">
                {cfg.label}
              </span>
              <span className="text-body text-fg-tertiary" data-testid="interception-health-source">
                {data.status === "never_seen"
                  ? "no traffic seen yet"
                  : (() => {
                      const tm = trafficModeLabel(data.traffic_mode)
                      const seen = `last seen ${formatRelative(data.last_seen_ago_seconds)}`
                      return tm.asserted ? `${seen} via ${tm.label}` : `${seen} (${tm.label})`
                    })()}
              </span>
            </div>
          </div>
        </div>

        {/* Quick-fact triplet — counts + source IP. Compact, tabular numbers
            so the eye can scan vertically. */}
        <div className="grid grid-cols-3 gap-2">
          <div className="rounded-md border border-border/30 bg-muted/15 px-3 py-2">
            <span className="block text-meta font-semibold uppercase tracking-mono text-fg-tertiary mb-1">
              Last 24h
            </span>
            <span className="block text-sm font-semibold tabular-nums text-fg-secondary">
              {data.request_count_24h.toLocaleString()}
            </span>
            <span className="block text-meta text-fg-tertiary mt-0.5">requests</span>
          </div>
          <div className="rounded-md border border-border/30 bg-muted/15 px-3 py-2">
            <span className="block text-meta font-semibold uppercase tracking-mono text-fg-tertiary mb-1">
              Total
            </span>
            <span className="block text-sm font-semibold tabular-nums text-fg-secondary">
              {data.request_count_total.toLocaleString()}
            </span>
            <span className="block text-meta text-fg-tertiary mt-0.5">all-time</span>
          </div>
          <div className="rounded-md border border-border/30 bg-muted/15 px-3 py-2">
            <span className="block text-meta font-semibold uppercase tracking-mono text-fg-tertiary mb-1">
              Source IP
            </span>
            <span className="block text-body font-mono tabular-nums text-fg-secondary truncate">
              {data.last_seen_ip || "—"}
            </span>
            <span className="block text-meta text-fg-tertiary mt-0.5">most recent</span>
          </div>
        </div>

        {/* Diagnostics — operator-actionable hints. The endpoint always
            returns at least one row so the section is never empty for a
            valid agent. */}
        {data.diagnostics.length > 0 && (
          <div className={cn(
            "rounded-md border px-3 py-2.5 space-y-1.5",
            cfg.bg,
          )}>
            {data.diagnostics.map((d, i) => (
              <DiagnosticRow key={i} d={d} />
            ))}
          </div>
        )}
      </div>
    </div>
  )
}

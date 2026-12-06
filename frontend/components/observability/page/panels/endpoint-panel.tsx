"use client"
/**
 * EndpointPanel — Task 1.7.
 *
 * Slides in from the right when an endpoint row is clicked on the
 * observability page. Shows device summary (shield health, last heartbeat,
 * installed agents, status) and exposes two primary actions:
 *   - "Filter hero to this endpoint" → calls onFilterToThis(endpointId)
 *   - "Open device page" → navigates to /devices/:endpointId
 *
 * Data: TanStack Query `["device", endpointId]` via `api.devices.get`.
 * Query is disabled when `endpointId` is null or the panel is closed.
 *
 * Aspirational fields (`open_incidents_today`, `open_incidents_7d`,
 * `top_agents`, `recent_denials`) are NOT present on the backend `Device`
 * shape today. The panel renders gracefully with "—" / empty sections
 * when absent.
 */
import Link from "next/link"
import { useQuery } from "@tanstack/react-query"

import { api } from "@/lib/api"
import type { Device } from "@/lib/types"
import { Button } from "@/components/ui/button"
import {
  Sheet,
  SheetContent,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet"

// ─── Aspirational panel-only extensions ──────────────────────────────────────
// These fields are not present on the wire today. The component treats them
// as optional so no backend gap blocks shipping.

interface TopAgent {
  name: string
  count: number
}

interface RecentDenial {
  ts: string
  summary: string
}

interface DevicePanelExtra {
  open_incidents_today?: number
  open_incidents_7d?: number
  top_agents?: TopAgent[]
  recent_denials?: RecentDenial[]
}

type DeviceWithExtras = Device & DevicePanelExtra

// ─── Props ────────────────────────────────────────────────────────────────────

export interface EndpointPanelProps {
  open: boolean
  endpointId: string | null
  onClose: () => void
  onFilterToThis: (endpointId: string) => void
}

// ─── Component ────────────────────────────────────────────────────────────────

export function EndpointPanel({
  open,
  endpointId,
  onClose,
  onFilterToThis,
}: EndpointPanelProps) {
  const { data, isLoading } = useQuery<DeviceWithExtras>({
    queryKey: ["device", endpointId],
    queryFn: () => api.devices.get(endpointId!) as Promise<DeviceWithExtras>,
    enabled: !!endpointId && open,
    retry: false,
  })

  return (
    <Sheet open={open} onOpenChange={(o) => { if (!o) onClose() }}>
      <SheetContent side="right" className="w-[420px] sm:max-w-[420px] flex flex-col gap-0 p-0">
        {endpointId && (
          <>
            {/* ── Header ─────────────────────────────────────────────── */}
            <SheetHeader className="px-5 pt-5 pb-3 border-b border-border">
              <SheetTitle
                data-testid="endpoint-panel-title"
                className="truncate text-base font-semibold text-foreground font-mono"
              >
                {isLoading && !data ? "Loading…" : endpointId}
              </SheetTitle>
              {data && (
                <p className="text-xs text-muted-foreground truncate">
                  {data.machine_hostname} · {data.platform}
                </p>
              )}
            </SheetHeader>

            {/* ── Body ───────────────────────────────────────────────── */}
            <div className="flex-1 overflow-y-auto px-5 py-4 space-y-4">
              {isLoading && !data && (
                <p className="text-sm text-muted-foreground animate-pulse">
                  Loading endpoint details…
                </p>
              )}

              {data && (
                <>
                  {/* Core fields */}
                  <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-sm">
                    <dt className="text-muted-foreground">Shield health</dt>
                    <dd
                      data-testid="endpoint-panel-shield-health"
                      className="text-foreground font-medium"
                    >
                      {data.health?.state ?? "—"}
                    </dd>

                    <dt className="text-muted-foreground">Last heartbeat</dt>
                    <dd className="text-foreground font-medium truncate">
                      {fmtTs(data.last_heartbeat_at ?? data.health?.last_heartbeat_at ?? null)}
                    </dd>

                    <dt className="text-muted-foreground">Status</dt>
                    <dd className="text-foreground font-medium">{data.status}</dd>

                    <dt className="text-muted-foreground">Policy version</dt>
                    <dd className="text-foreground font-medium truncate">{data.policy_version}</dd>

                    {/* Aspirational: open incidents */}
                    <dt className="text-muted-foreground">Open incidents (today)</dt>
                    <dd className="text-foreground font-medium">
                      {data.open_incidents_today != null
                        ? String(data.open_incidents_today)
                        : "—"}
                    </dd>

                    <dt className="text-muted-foreground">Open incidents (7d)</dt>
                    <dd className="text-foreground font-medium">
                      {data.open_incidents_7d != null
                        ? String(data.open_incidents_7d)
                        : "—"}
                    </dd>
                  </dl>

                  {/* Installed agents */}
                  {data.installed_agents.length > 0 && (
                    <div>
                      <p className="mb-1 text-xs font-medium text-muted-foreground uppercase tracking-wide">
                        Installed agents ({data.installed_agents.length})
                      </p>
                      <ul className="space-y-0.5">
                        {data.installed_agents.map((name) => (
                          <li
                            key={name}
                            className="font-mono text-xs text-foreground truncate"
                          >
                            {name}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {/* Aspirational: top agents (24h) */}
                  {data.top_agents && data.top_agents.length > 0 && (
                    <div>
                      <p className="mb-1 text-xs font-medium text-muted-foreground uppercase tracking-wide">
                        Top agents (24h)
                      </p>
                      <ul className="space-y-0.5">
                        {data.top_agents.map((a) => (
                          <li
                            key={a.name}
                            className="flex justify-between text-xs text-foreground"
                          >
                            <span className="font-mono truncate">{a.name}</span>
                            <span className="ml-2 text-muted-foreground">{a.count}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {/* Aspirational: recent denials */}
                  {data.recent_denials && data.recent_denials.length > 0 && (
                    <div>
                      <p className="mb-1 text-xs font-medium text-muted-foreground uppercase tracking-wide">
                        Recent denials
                      </p>
                      <ul className="space-y-1">
                        {data.recent_denials.map((d, i) => (
                          <li key={i} className="text-xs text-foreground">
                            <span className="text-muted-foreground mr-1">
                              {fmtTs(d.ts)}
                            </span>
                            {d.summary}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </>
              )}
            </div>

            {/* ── Actions ────────────────────────────────────────────── */}
            {data && (
              <div className="border-t border-border px-5 py-4 flex flex-wrap gap-2">
                <Button
                  data-testid="endpoint-panel-filter"
                  size="sm"
                  onClick={() => onFilterToThis(endpointId)}
                >
                  Filter hero to this endpoint
                </Button>

                <Link
                  data-testid="endpoint-panel-open-device"
                  href={`/devices/${endpointId}`}
                  className="inline-flex h-7 items-center gap-1.5 rounded-[min(var(--radius-md),12px)] border border-input bg-background px-2.5 text-body font-medium text-foreground shadow-xs hover:bg-accent hover:text-accent-foreground"
                >
                  Open device page →
                </Link>
              </div>
            )}
          </>
        )}
      </SheetContent>
    </Sheet>
  )
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

/** Format an ISO timestamp (or null) to a short local string. */
function fmtTs(iso: string | null | undefined): string {
  if (!iso) return "—"
  try {
    return new Date(iso).toLocaleString(undefined, {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    })
  } catch {
    return iso
  }
}

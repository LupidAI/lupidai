"use client"
/**
 * IncidentPanel — Task 1.6.
 *
 * Slides in from the right when an incident row is clicked on the
 * observability page. Shows firing details (severity, rule, device/agent,
 * event list, project/fleet) and exposes triage actions:
 *   - Ack → `POST /firings/:id/ack` (api.alerts.ack)
 *   - Snooze → `POST /firings/:id/snooze` for 60 min (api.alerts.snooze)
 *   - Suppress → `PATCH /alerts/:id` with status=suppressed (api.alerts.suppress)
 *   - Open full → navigates to /alerts/:firingId
 *
 * Data: TanStack Query `["firing", firingId]` via `api.alerts.get`.
 * Query is disabled when `firingId` is null or the panel is closed.
 */
import Link from "next/link"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { AlertOctagon, AlertTriangle, ExternalLink, Info } from "lucide-react"
import { toast } from "sonner"

import { api } from "@/lib/api"
import type { AlertSeverity, ProjectFiringDetail } from "@/lib/types"
import { Button } from "@/components/ui/button"
import {
  Sheet,
  SheetContent,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet"

// ─── Visual tokens (no inline hex — use semantic Tailwind classes) ────────────

const SEV_ICON: Record<AlertSeverity, typeof AlertOctagon> = {
  critical: AlertOctagon,
  warning: AlertTriangle,
  info: Info,
} as const

const SEV_CLASS: Record<AlertSeverity, string> = {
  critical: "text-red-500 dark:text-red-400",
  warning: "text-amber-500 dark:text-amber-400",
  info: "text-sky-500 dark:text-sky-400",
} as const

const SEV_BADGE: Record<AlertSeverity, string> = {
  critical:
    "border-red-500/50 text-red-300 bg-red-950/40 dark:border-red-400/50 dark:text-red-300",
  warning:
    "border-amber-500/50 text-amber-300 bg-amber-950/40 dark:border-amber-400/50",
  info:
    "border-sky-500/50 text-sky-300 bg-sky-950/40 dark:border-sky-400/50",
} as const

// ─── Default snooze duration ──────────────────────────────────────────────────

const DEFAULT_SNOOZE_MINUTES = 60

// ─── Component ───────────────────────────────────────────────────────────────

export interface IncidentPanelProps {
  open: boolean
  firingId: string | null
  workspaceId: string | null
  projectId: string | null
  onClose: () => void
}

export function IncidentPanel({
  open,
  firingId,
  workspaceId,
  projectId,
  onClose,
}: IncidentPanelProps) {
  const qc = useQueryClient()

  const scopeReady = !!workspaceId && !!projectId

  const { data: firing, isLoading } = useQuery<ProjectFiringDetail>({
    queryKey: ["firing", firingId],
    queryFn: () =>
      api.alerts.getProjectFiring(workspaceId!, projectId!, firingId!),
    enabled: !!firingId && open && scopeReady,
    retry: false,
  })

  const ackMutation = useMutation({
    mutationFn: () => api.alerts.ack(workspaceId!, projectId!, firingId!),
    onSuccess: () => {
      toast.success("Acknowledged")
      qc.invalidateQueries({ queryKey: ["firing", firingId] })
      qc.invalidateQueries({ queryKey: ["alerts"] })
    },
    onError: (err: Error) => toast.error(err.message ?? "Failed to acknowledge"),
  })

  const snoozeMutation = useMutation({
    mutationFn: () => api.alerts.snooze(firingId!, DEFAULT_SNOOZE_MINUTES),
    onSuccess: () => {
      toast.success(`Snoozed for ${DEFAULT_SNOOZE_MINUTES} min`)
      qc.invalidateQueries({ queryKey: ["firing", firingId] })
      qc.invalidateQueries({ queryKey: ["alerts"] })
    },
    onError: (err: Error) => toast.error(err.message ?? "Failed to snooze"),
  })

  const suppressMutation = useMutation({
    mutationFn: () => api.alerts.suppress(workspaceId!, projectId!, firingId!),
    onSuccess: () => {
      toast.success("Suppressed")
      qc.invalidateQueries({ queryKey: ["firing", firingId] })
      qc.invalidateQueries({ queryKey: ["alerts"] })
    },
    onError: (err: Error) => toast.error(err.message ?? "Failed to suppress"),
  })

  const anyPending =
    ackMutation.isPending || snoozeMutation.isPending || suppressMutation.isPending

  return (
    <Sheet open={open} onOpenChange={(o) => { if (!o) onClose() }}>
      <SheetContent side="right" className="w-[420px] sm:max-w-[420px] flex flex-col gap-0 p-0">
        {/* ── Header ─────────────────────────────────────────────────── */}
        <SheetHeader className="px-5 pt-5 pb-3 border-b border-border">
          <div className="flex items-center gap-2 min-w-0">
            {firing && (
              <SeverityIcon severity={firing.severity} />
            )}
            <SheetTitle
              data-testid="incident-panel-title"
              className="truncate text-base font-semibold text-foreground"
            >
              {firing
                ? firing.rule_name
                : isLoading
                ? "Loading…"
                : "Incident"}
            </SheetTitle>
          </div>
          {firing && <SeverityBadge severity={firing.severity} />}
        </SheetHeader>

        {/* ── Body ───────────────────────────────────────────────────── */}
        <div className="flex-1 overflow-y-auto px-5 py-4 space-y-4">
          {isLoading && !firing && (
            <p className="text-sm text-muted-foreground animate-pulse">
              Loading incident details…
            </p>
          )}

          {firing && (
            <>
              {/* Meta row */}
              <MetaGrid firing={firing} />

              {/* Contributing events */}
              <EventList eventIds={firing.contributing_event_ids} />
            </>
          )}
        </div>

        {/* ── Actions ────────────────────────────────────────────────── */}
        {firing && (
          <div className="border-t border-border px-5 py-4 flex flex-wrap gap-2">
            <Button
              data-testid="incident-panel-ack"
              variant="outline"
              size="sm"
              disabled={anyPending}
              onClick={() => ackMutation.mutate()}
            >
              Ack
            </Button>

            <Button
              data-testid="incident-panel-snooze"
              variant="outline"
              size="sm"
              disabled={anyPending}
              onClick={() => snoozeMutation.mutate()}
            >
              Snooze {DEFAULT_SNOOZE_MINUTES}m
            </Button>

            <Button
              data-testid="incident-panel-suppress"
              variant="outline"
              size="sm"
              disabled={anyPending}
              onClick={() => suppressMutation.mutate()}
            >
              Suppress
            </Button>

            <Link
              data-testid="incident-panel-open-full"
              href={`/alerts/${firingId}`}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex h-7 items-center gap-1.5 rounded-[min(var(--radius-md),12px)] border border-transparent bg-primary px-2.5 text-body font-medium text-primary-foreground shadow-xs hover:bg-primary/90"
            >
              <ExternalLink size={14} />
              Open full
            </Link>
          </div>
        )}
      </SheetContent>
    </Sheet>
  )
}

// ─── Sub-components ───────────────────────────────────────────────────────────

function SeverityIcon({ severity }: { severity: AlertSeverity }) {
  const Icon = SEV_ICON[severity] ?? Info
  return <Icon size={16} className={SEV_CLASS[severity] ?? ""} />
}

function SeverityBadge({ severity }: { severity: AlertSeverity }) {
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 text-xs font-medium ${SEV_BADGE[severity] ?? ""}`}
    >
      {severity}
    </span>
  )
}

function MetaGrid({ firing }: { firing: ProjectFiringDetail }) {
  return (
    <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-sm">
      <MetaItem label="Status" value={firing.status} />
      <MetaItem
        label="Occurrences"
        value={String(firing.occurrence_count)}
      />
      {firing.device_id && (
        <MetaItem label="Device" value={firing.device_id} />
      )}
      <MetaItem label="First seen" value={fmtTs(firing.first_seen_at)} />
      <MetaItem label="Last seen" value={fmtTs(firing.last_seen_at)} />
    </dl>
  )
}

function MetaItem({ label, value }: { label: string; value: string }) {
  return (
    <>
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="text-foreground font-medium truncate">{value}</dd>
    </>
  )
}

/** Compact event-ID list; capped at 10 visible. */
function EventList({ eventIds }: { eventIds: string[] }) {
  if (eventIds.length === 0) {
    return (
      <p className="text-xs text-muted-foreground">No contributing events.</p>
    )
  }
  const visible = eventIds.slice(0, 10)
  return (
    <div>
      <p className="mb-1 text-xs font-medium text-muted-foreground uppercase tracking-wide">
        Contributing events ({eventIds.length})
      </p>
      <ul className="space-y-0.5">
        {visible.map((id) => (
          <li
            key={id}
            className="font-mono text-xs text-foreground truncate"
          >
            {id}
          </li>
        ))}
        {eventIds.length > 10 && (
          <li className="text-xs text-muted-foreground">
            +{eventIds.length - 10} more
          </li>
        )}
      </ul>
    </div>
  )
}

/** Format an ISO timestamp to a short local string. */
function fmtTs(iso: string): string {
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

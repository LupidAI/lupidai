"use client"

/**
 * SessionsPanel — the shared Sessions surface used by BOTH:
 *   - the project-scoped Sessions page
 *     (`/workspaces/[ws]/projects/[p]/sessions`), and
 *   - the agent submodule "Sessions" tab (agent detail page).
 *
 * Extracted from the former project Sessions page body (SUC-UI-2) so the
 * agent submodule stops being a degraded Gantt-only re-implementation and
 * gains the full 9-col table + drawer + replay + status/search/dimension
 * filters + live-tick.
 *
 * Props:
 *   - `ws` / `p`: workspace + project ids (used to build the base path for
 *     intra-project links; API scoping comes from `useProjectContext`).
 *   - `agentId?`: when present, scope every query to a single agent. When
 *     omitted, the project's single agent (`project.agent_id`) is used — the
 *     historical project-page behaviour, so the project page renders
 *     identically with default props.
 *   - `embedded?`: when true, trims the page chrome (the "unique users?"
 *     signpost + `PageOpener` heading) since the agent tab already frames the
 *     surface. All functionality is preserved.
 */

import { useState, useMemo, useEffect, useRef, useCallback } from "react"
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query"
import Link from "next/link"
import { useSearchParams } from "next/navigation"
import { toast } from "sonner"
import {
  StopCircle, PlayCircle, Search, X, Clock, Activity,
  Globe, Server, Zap, Hash, Timer, ListFilter,
} from "lucide-react"
import { LastRefreshed } from "@/components/last-refreshed"
import { PageOpener } from "@/components/page-opener"
import { EmptyState } from "@/components/empty-state"
import { ErrorState } from "@/components/error-state"
import { Pagination } from "@/components/pagination"
import { ActionGate } from "@/components/action-gate"
import { Sheet, SheetContent, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { Button, buttonVariants } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent,
  AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import {
  Dialog, DialogContent, DialogHeader, DialogTitle,
} from "@/components/ui/dialog"
import { api } from "@/lib/api"
import { agentPageHref } from "@/components/agent/endpoint-agent-identity"
import type { Session, ReplayEvent } from "@/lib/types"
import { isAllowOutcome } from "@/lib/audit-outcome"
import { sessionLiveness } from "@/lib/session-liveness"
import { cn, STAGGER } from "@/lib/utils"
import { fmtDateTime, fmtRelative } from "@/lib/format"
import { useProjectContext } from "@/contexts/project-context"
import {
  AuditDimensionFilter,
  buildChipPredicate,
  type Chip as DimensionChip,
} from "@/components/audit/dimension-filter"
import { useSchemaDimensions } from "@/hooks/use-schema-dimensions"
import { useAuditSavedViews } from "@/hooks/use-audit-saved-views"

// ─── Status config ──────────────────────────────────────────────────────────

// DB CHECK constraint on `sessions.status` allows 'active' / 'pending' / 'ended'
// (see migrations/002_sessions.sql). Frontend must handle all three or
// `STATUS_CFG[session.status]` becomes undefined and `cfg.pulse` throws.
const STATUS_CFG = {
  active: {
    label: "Active",
    dot: "bg-emerald-500",
    text: "text-emerald-600 dark:text-emerald-400",
    pulse: false,
  },
  pending: {
    label: "Pending",
    dot: "bg-amber-400",
    text: "text-amber-600 dark:text-amber-400",
    pulse: false,
  },
  ended: {
    label: "Ended",
    dot: "bg-zinc-500",
    text: "text-zinc-500 dark:text-zinc-400",
    pulse: false,
  },
} as const

// Display config value shape. Liveness-aware lookup (`livenessCfg`, below)
// replaces the old raw-status lookup so heartbeat-stale `active` sessions
// render distinctly from genuinely live ones. `pulse` is a plain boolean here
// (not the `false` literal STATUS_CFG narrows to) so the live config — the
// only one that pulses — fits the same type.
interface StatusCfgValue {
  label: string
  dot: string
  text: string
  pulse: boolean
}

// Filter dimensions are HEARTBEAT-LIVENESS based, not raw DB status. The old
// "active" filter counted raw `status === "active"`, which includes hours-stale
// sessions and disagreed with the project header + Gantt overview + summary
// strip (all heartbeat-derived via `lib/session-liveness.ts`). "Live" and
// "Stale" now split the unended sessions the same way everywhere.
type StatusFilter = "all" | "live" | "stale" | "pending" | "ended"

// Map a session to its filter bucket using the shared liveness derivation, so
// the pill counts, the applied filter, and every other liveness surface agree.
function sessionFilterBucket(s: Session, nowMs: number): StatusFilter {
  if (s.status === "pending") return "pending"
  return sessionLiveness(s, nowMs) // "live" | "stale" | "ended"
}

const PAGE_SIZE = 20

const LIVENESS_CFG = {
  live: {
    label: "Active",
    dot: "bg-emerald-500",
    text: "text-emerald-600 dark:text-emerald-400",
    pulse: true,
  },
  stale: {
    label: "Stale",
    dot: "bg-amber-400",
    text: "text-amber-600 dark:text-amber-400",
    pulse: false,
  },
  ended: {
    label: "Ended",
    dot: "bg-zinc-500",
    text: "text-zinc-500 dark:text-zinc-400",
    pulse: false,
  },
} as const

// Display config that respects heartbeat freshness. For `pending` sessions we
// defer to the raw status config (they are not yet "live"); for everything
// else we key off the derived liveness so a heartbeat-stale `active` session
// renders distinctly from a genuinely live one.
function livenessCfg(s: Session, nowMs: number): StatusCfgValue {
  if (s.status === "pending") return STATUS_CFG.pending
  return LIVENESS_CFG[sessionLiveness(s, nowMs)]
}

// ─── Live duration ──────────────────────────────────────────────────────────

function LiveDuration({ startedAt }: { startedAt: string }) {
  // Elapsed time lives in state and is recomputed by the interval, so render
  // stays pure (no impure Date.now() read during render — React Compiler rule).
  const [ms, setMs] = useState(() => Date.now() - new Date(startedAt).getTime())

  useEffect(() => {
    const compute = () => setMs(Date.now() - new Date(startedAt).getTime())
    compute()
    const id = setInterval(compute, 1000)
    return () => clearInterval(id)
  }, [startedAt])

  if (ms < 0) return <span className="font-mono text-xs tabular-nums text-muted-foreground">0s</span>

  const secs = Math.floor(ms / 1000)
  const mins = Math.floor(secs / 60)
  const hrs = Math.floor(mins / 60)

  let label: string
  if (hrs > 0) label = `${hrs}h ${mins % 60}m`
  else if (mins > 0) label = `${mins}m ${secs % 60}s`
  else label = `${secs}s`

  return (
    <span className="font-mono text-xs tabular-nums text-emerald-600 dark:text-emerald-400">
      {label}
    </span>
  )
}

// Shared "now" ticker. Reading `Date.now()` during render is impure (React
// Compiler rule); instead each consumer takes `nowMs` from this state-backed
// hook, which advances on an interval. One hook per consumer subtree is fine —
// the interval is cheap and keeps liveness/duration current as heartbeats age.
function useNowTick(intervalMs = 1000): number {
  const [nowMs, setNowMs] = useState(() => Date.now())
  useEffect(() => {
    const id = setInterval(() => setNowMs(Date.now()), intervalMs)
    return () => clearInterval(id)
  }, [intervalMs])
  return nowMs
}

function SessionDuration({ session, nowMs }: { session: Session; nowMs: number }) {
  // Only genuinely live sessions get the ticking green counter. A
  // heartbeat-stale `active` session must NOT tick to 10h+ as if it were
  // running — show the elapsed-since-start once, muted, instead.
  if (session.status === "active" && sessionLiveness(session, nowMs) === "live") {
    return <LiveDuration startedAt={session.started_at} />
  }
  if (!session.ended_at) {
    // Unended but not live (stale heartbeat / never beat): show the static
    // wall-clock age since start, muted, rather than a perpetually-running timer.
    const ms = nowMs - new Date(session.started_at).getTime()
    if (ms < 0) return <span className="text-xs text-muted-foreground">—</span>
    const secs = Math.floor(ms / 1000)
    const mins = Math.floor(secs / 60)
    const hrs = Math.floor(mins / 60)
    let label: string
    if (hrs > 0) label = `${hrs}h ${mins % 60}m`
    else if (mins > 0) label = `${mins}m ${secs % 60}s`
    else label = `${secs}s`
    return <span className="font-mono text-xs tabular-nums text-muted-foreground">{label}</span>
  }
  const ms = new Date(session.ended_at).getTime() - new Date(session.started_at).getTime()
  const secs = Math.floor(ms / 1000)
  const mins = Math.floor(secs / 60)
  const hrs = Math.floor(mins / 60)

  let label: string
  if (hrs > 0) label = `${hrs}h ${mins % 60}m`
  else if (mins > 0) label = `${mins}m ${secs % 60}s`
  else label = `${secs}s`

  return <span className="font-mono text-xs tabular-nums text-muted-foreground">{label}</span>
}

// ─── Replay Dialog ──────────────────────────────────────────────────────────

function ReplayDialog({ session, open, onClose }: { session: Session; open: boolean; onClose: () => void }) {
  const { project } = useProjectContext()
  const { data, isLoading, isError, refetch } = useQuery({
    queryKey: ["project", project.project_id, "session-replay", session.session_id],
    queryFn: () => api.sessions.replay(project.workspace_id, project.project_id, session.session_id),
    enabled: open,
    // Ended sessions have immutable replay data — cache for 5 min to avoid refetch flash.
    // Active sessions get a shorter staleTime so replay stays reasonably current.
    staleTime: session.status === "ended" ? 5 * 60_000 : 30_000,
  })

  const events: ReplayEvent[] = data?.events ?? []

  return (
    <Dialog open={open} onOpenChange={onClose}>
      <DialogContent className="max-w-2xl max-h-[80vh] flex flex-col">
        <DialogHeader>
          <DialogTitle className="text-base">
            Session Replay — <code className="text-xs bg-muted px-1 py-0.5 rounded font-mono">{session.session_id.slice(0, 16)}…</code>
          </DialogTitle>
        </DialogHeader>
        <div className="flex-1 overflow-y-auto space-y-1 pr-1">
          {isLoading ? (
            Array.from({ length: 5 }).map((_, i) => <Skeleton key={i} className="h-10 w-full" />)
          ) : isError ? (
            <div className="flex flex-col items-center gap-3 py-10 text-center">
              <p className="text-sm text-muted-foreground">Failed to load session replay.</p>
              <Button variant="outline" size="sm" onClick={() => refetch()}>Retry</Button>
            </div>
          ) : events.length === 0 ? (
            <p className="text-sm text-muted-foreground text-center py-10">No audit events recorded for this session.</p>
          ) : (
            events.map(ev => (
              <div key={ev.event_id} className="flex items-start gap-3 py-2 border-b border-border last:border-0">
                <span className="text-xs font-mono text-muted-foreground w-20 shrink-0 pt-0.5 tabular-nums">
                  {new Date(ev.ts).toLocaleTimeString()}
                </span>
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="text-xs font-medium text-foreground">{ev.event_type.replace(/_/g, " ")}</span>
                    {ev.outcome && (
                      <span className={cn("text-xs font-medium", isAllowOutcome(ev.outcome) ? "text-emerald-600 dark:text-emerald-400" : "text-rose-600 dark:text-rose-400")}>
                        {ev.outcome}
                      </span>
                    )}
                    {ev.risk_score != null && ev.risk_score > 0 && (
                      <span className="text-xs text-amber-600 dark:text-amber-400 font-mono tabular-nums">risk: {(ev.risk_score * 100).toFixed(0)}%</span>
                    )}
                  </div>
                  {(ev.tool || ev.resource) && (
                    <p className="text-xs text-muted-foreground mt-0.5 truncate">
                      {ev.tool && <span className="mr-2">tool: <code className="font-mono">{ev.tool}</code></span>}
                      {ev.resource && <span>resource: <code className="font-mono">{ev.resource}</code></span>}
                    </p>
                  )}
                </div>
              </div>
            ))
          )}
        </div>
        <div className="text-xs text-muted-foreground pt-2 border-t border-border">
          {events.length} event{events.length !== 1 ? "s" : ""} • {fmtDateTime(session.started_at)}
        </div>
      </DialogContent>
    </Dialog>
  )
}

// ─── Session Detail Drawer ──────────────────────────────────────────────────

function SessionDrawer({
  session,
  open,
  onClose,
}: {
  session: Session | null
  open: boolean
  onClose: () => void
}) {
  const qc = useQueryClient()
  const { project } = useProjectContext()
  const [endOpen, setEndOpen] = useState(false)
  const [replayOpen, setReplayOpen] = useState(false)
  const nowMs = useNowTick()

  const endMutation = useMutation({
    mutationFn: () => api.sessions.end(project.workspace_id, project.project_id, session!.session_id),
    onSuccess: () => {
      toast.success("Session ended")
      qc.invalidateQueries({ queryKey: ["project", project.project_id, "sessions"] })
      setEndOpen(false)
      onClose()
    },
    onError: (e: Error) => toast.error(e.message),
  })

  if (!session) return null

  const cfg = livenessCfg(session, nowMs)

  return (
    <>
      <Sheet open={open} onOpenChange={onClose}>
        <SheetContent side="right" className="sm:max-w-md w-full overflow-y-auto">
          <SheetHeader className="pb-2">
            <div className="flex items-center gap-3">
              {/* Status indicator */}
              <div className="relative">
                <div className="size-10 rounded-none bg-muted/40 flex items-center justify-center border border-border">
                  <Activity className="size-4.5 text-muted-foreground" />
                </div>
                <span className={cn(
                  "absolute -bottom-0.5 -right-0.5 size-2.5 rounded-full ring-2 ring-background",
                  cfg.dot,
                )} />
              </div>
              <div className="flex-1 min-w-0">
                <SheetTitle className="text-sm font-semibold truncate">
                  {session.session_id.slice(0, 20)}…
                </SheetTitle>
                <p className="text-body text-muted-foreground">
                  <span className={cn("font-medium", cfg.text)}>{cfg.label}</span>
                  {" · "}
                  <SessionDuration session={session} nowMs={nowMs} />
                </p>
              </div>
            </div>
          </SheetHeader>

          <div className="px-4 pb-4 space-y-5">
            {/* Detail fields */}
            <div className="space-y-3">
              <DetailRow icon={Hash} label="Session ID">
                <code className="font-mono text-xs break-all">{session.session_id}</code>
              </DetailRow>
              <DetailRow icon={Zap} label="Agent">
                <Link
                  href={agentPageHref(`/workspaces/${project.workspace_id}/projects/${project.project_id}/agent`, session.agent_id)}
                  className="font-mono text-xs text-primary hover:underline"
                >
                  {session.agent_id}
                </Link>
              </DetailRow>
              {session.directive && (
                <DetailRow icon={Server} label="Directive">
                  <span className="inline-block px-1.5 py-0.5 rounded-none border border-border bg-muted/40 text-meta font-mono text-muted-foreground">
                    {session.directive}
                  </span>
                </DetailRow>
              )}
              <DetailRow icon={Globe} label="Source IP">
                <span className="font-mono text-xs">{session.source_ip ?? "—"}</span>
              </DetailRow>
              <DetailRow icon={Clock} label="Started">
                <span className="text-xs tabular-nums">{fmtDateTime(session.started_at)}</span>
              </DetailRow>
              {session.ended_at && (
                <DetailRow icon={Clock} label="Ended">
                  <span className="text-xs tabular-nums">{fmtDateTime(session.ended_at)}</span>
                </DetailRow>
              )}
              <DetailRow icon={Server} label="Active Host">
                <span className="font-mono text-xs">{session.active_request_host ?? "—"}</span>
              </DetailRow>
              <DetailRow icon={Activity} label="Requests">
                <span className="font-mono text-xs tabular-nums">
                  {(session.request_count ?? 0) > 0 ? (session.request_count!).toLocaleString() : "—"}
                </span>
              </DetailRow>
              <DetailRow icon={Timer} label="Gateway Latency">
                <span className="font-mono text-xs tabular-nums">
                  {(session.gateway_latency_ms ?? 0) > 0 ? `${session.gateway_latency_ms}ms` : "—"}
                </span>
              </DetailRow>
              {session.heartbeat_at && (
                <DetailRow icon={Activity} label="Last Heartbeat">
                  <span className="text-xs tabular-nums">{fmtRelative(session.heartbeat_at)}</span>
                </DetailRow>
              )}
              {session.launcher_pid != null && (
                <DetailRow icon={Hash} label="Launcher PID">
                  <span className="font-mono text-xs tabular-nums">{session.launcher_pid}</span>
                </DetailRow>
              )}
            </div>

            {/* Actions */}
            <div className="flex items-center gap-2 pt-2 border-t border-border">
              <Button
                variant="outline"
                size="sm"
                className="rounded-none gap-1.5"
                onClick={() => setReplayOpen(true)}
              >
                <PlayCircle className="size-3.5" />
                Replay
              </Button>
              {/* SUC-UI-1b: pivot into the audit log pre-filtered by this
                  session. Base-relative (workspace/project scoped). Rendered as
                  a Link styled with the shared button variants (the base-ui
                  Button primitive uses `render`, not an `asChild` slot). */}
              <Link
                href={`/workspaces/${project.workspace_id}/projects/${project.project_id}/audit?session_id=${encodeURIComponent(session.session_id)}`}
                className={cn(buttonVariants({ variant: "outline", size: "sm" }), "rounded-none gap-1.5")}
                data-testid="session-view-audit"
              >
                <ListFilter className="size-3.5" />
                View audit
              </Link>
              {/* PASS2-FE-02 Item 4 — gate End-Session on the action the
                  backend actually enforces. The DELETE end-session route
                  (`sessions.rs` router) is gated on
                  `require_action(Action::ProjectAgentConfigure)`, NOT a
                  `ProjectSessionEnd` action (which does not exist in the
                  action vocabulary). Use the project-scope action the server
                  checks rather than the coarse `minRole="operator"`. */}
              <ActionGate
                action="ProjectAgentConfigure"
                scope={{ kind: "project", id: project.project_id }}
                fallback="hide"
              >
                {session.status === "active" && (
                  <Button
                    variant="outline"
                    size="sm"
                    className="rounded-none gap-1.5 text-rose-600 dark:text-rose-400 border-rose-500/30 hover:bg-rose-500/10"
                    onClick={() => setEndOpen(true)}
                  >
                    <StopCircle className="size-3.5" />
                    End Session
                  </Button>
                )}
              </ActionGate>
            </div>
          </div>
        </SheetContent>
      </Sheet>

      {/* End confirmation */}
      <AlertDialog open={endOpen} onOpenChange={setEndOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>End this session?</AlertDialogTitle>
            <AlertDialogDescription>The session JWT will be invalidated. The agent will need to re-authenticate.</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Leave running</AlertDialogCancel>
            <AlertDialogAction onClick={() => endMutation.mutate()} className="bg-destructive text-destructive-foreground">End Session</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Replay */}
      <ReplayDialog session={session} open={replayOpen} onClose={() => setReplayOpen(false)} />
    </>
  )
}

function DetailRow({ icon: Icon, label, children }: { icon: React.ElementType; label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-start gap-3">
      <Icon className="size-3.5 text-fg-tertiary mt-0.5 shrink-0" />
      <div className="flex-1 min-w-0">
        <p className="text-body text-fg-tertiary mb-0.5">{label}</p>
        <div className="text-foreground">{children}</div>
      </div>
    </div>
  )
}

// ─── Session Posture ────────────────────────────────────────────────────────

function SessionPosture({
  sessions,
  serverTotal,
  isLoading,
}: {
  sessions: Session[]
  serverTotal: number
  isLoading: boolean
}) {
  const nowMs = useNowTick()

  if (isLoading) {
    return (
      <div className="flex items-center gap-6">
        <Skeleton className="h-8 w-16" />
        <Skeleton className="h-4 w-24" />
      </div>
    )
  }

  // "live" is heartbeat-derived, not status-derived: an `active` session whose
  // heartbeat is stale (or never reported) must not inflate the live count.
  const live = sessions.filter((s) => sessionLiveness(s, nowMs) === "live").length
  const stale = sessions.filter((s) => sessionLiveness(s, nowMs) === "stale").length
  // Use serverTotal when backend returns more sessions than the limit allows
  const total = Math.max(serverTotal, sessions.length)
  const ended = Math.max(0, total - live - stale)

  if (total === 0) return null

  return (
    <div className="flex items-center gap-2 py-0.5" role="status" data-testid="session-posture">
      {live > 0 ? (
        <>
          <span className="relative inline-flex size-1.5 shrink-0">
            <span className="animate-ping absolute inline-flex size-full rounded-full bg-emerald-500 opacity-60" />
            <span className="relative inline-flex size-1.5 rounded-full bg-emerald-500" />
          </span>
          <span className="text-body font-medium text-emerald-600/80 dark:text-emerald-400/70 tracking-wide">
            {live} live session{live !== 1 ? "s" : ""}
          </span>
        </>
      ) : (
        <>
          <span className="size-1.5 rounded-full bg-zinc-500/40 shrink-0" />
          <span className="text-body font-medium text-fg-tertiary tracking-wide">
            No live sessions
          </span>
        </>
      )}
      {stale > 0 && (
        <span className="text-body text-amber-600/70 dark:text-amber-400/60 tabular-nums">
          · {stale} stale
        </span>
      )}
      {ended > 0 && (
        <span className="text-body text-fg-tertiary tabular-nums">
          · {ended} ended
        </span>
      )}
    </div>
  )
}

// ─── Filter Strip ───────────────────────────────────────────────────────────

function FilterStrip({
  current,
  onChange,
  search,
  onSearch,
  sessions,
  serverTotal,
  nowMs,
}: {
  current: StatusFilter
  onChange: (s: StatusFilter) => void
  search: string
  onSearch: (s: string) => void
  sessions: Session[]
  serverTotal: number
  nowMs: number
}) {
  const searchRef = useRef<HTMLInputElement>(null)

  // Keyboard shortcut: / to focus search
  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if (e.key === "/" && !e.metaKey && !e.ctrlKey && document.activeElement?.tagName !== "INPUT") {
        e.preventDefault()
        searchRef.current?.focus()
      }
    }
    document.addEventListener("keydown", handler)
    return () => document.removeEventListener("keydown", handler)
  }, [])

  // Counts bucket by shared heartbeat liveness (`sessionFilterBucket`) so the
  // "Live"/"Stale" pills agree with the header, the Gantt overview, and the
  // summary strip — one source of truth in `lib/session-liveness.ts`.
  const counts = useMemo<Record<StatusFilter, number>>(() => {
    let live = 0
    let stale = 0
    let pending = 0
    let ended = 0
    for (const s of sessions) {
      switch (sessionFilterBucket(s, nowMs)) {
        case "live": live++; break
        case "stale": stale++; break
        case "pending": pending++; break
        default: ended++; break
      }
    }
    const total = Math.max(serverTotal, sessions.length)
    return {
      all: total,
      live,
      stale,
      pending,
      // `serverTotal` may exceed the loaded page; attribute the overflow to
      // ended (older sessions) so the "All" and "Ended" pills reconcile.
      ended: Math.max(ended, total - live - stale - pending),
    }
  }, [sessions, serverTotal, nowMs])

  // Only surface the Pending / Stale pills when at least one such session
  // exists, to keep the bar uncluttered. DB CHECK allows 'pending' so it can
  // appear at any time; the lookup is defensive (livenessCfg never returns
  // undefined).
  const pills: { key: StatusFilter; label: string; dot: string | null }[] = [
    { key: "all", label: "All", dot: null },
    { key: "live", label: "Live", dot: LIVENESS_CFG.live.dot },
    ...(counts.stale > 0
      ? [{ key: "stale" as const, label: "Stale", dot: LIVENESS_CFG.stale.dot }]
      : []),
    ...(counts.pending > 0
      ? [{ key: "pending" as const, label: "Pending", dot: STATUS_CFG.pending.dot }]
      : []),
    { key: "ended", label: "Ended", dot: STATUS_CFG.ended.dot },
  ]

  return (
    <div className="flex items-center gap-2">
      <div className="flex items-center gap-1 flex-wrap">
        {pills.map(({ key, label, dot }) => {
          const active = current === key
          const count = counts[key]
          return (
            <button
              key={key}
              onClick={() => onChange(key)}
              aria-pressed={active}
              className={cn(
                "inline-flex items-center gap-1.5 h-7 px-2.5 text-body font-medium rounded-none border transition-all",
                active
                  ? "bg-foreground/[0.08] border-border/55 text-foreground"
                  : "bg-transparent border-transparent text-fg-secondary hover:text-foreground hover:bg-foreground/[0.04] hover:border-border/30"
              )}
            >
              {dot && (
                <span className={cn("size-1.5 rounded-full shrink-0", dot, !active && "opacity-50")} />
              )}
              {label}
              <span className={cn("tabular-nums text-body font-mono", active ? "opacity-60" : "text-fg-tertiary")}>
                {count}
              </span>
            </button>
          )
        })}
      </div>

      <div className="flex-1" />

      {/* Search */}
      <div className="flex items-center gap-1.5 h-8 bg-background border border-border rounded-none px-2.5 focus-within:border-foreground/25 transition-colors sm:w-56">
        <Search className="size-3.5 text-muted-foreground shrink-0" />
        <input
          ref={searchRef}
          type="text"
          placeholder="Search sessions... (/)"
          value={search}
          onChange={e => onSearch(e.target.value)}
          aria-label="Search sessions"
          className="flex-1 bg-transparent text-sm outline-none placeholder:text-fg-tertiary"
        />
        {search && (
          <button onClick={() => onSearch("")} aria-label="Clear search" className="text-muted-foreground hover:text-foreground transition-colors">
            <X className="size-3" />
          </button>
        )}
      </div>
    </div>
  )
}

// ─── Row Actions (inline) ───────────────────────────────────────────────────

function RowActions({
  session,
  onReplay,
}: {
  session: Session
  onReplay: () => void
}) {
  const qc = useQueryClient()
  const { project } = useProjectContext()
  const [endOpen, setEndOpen] = useState(false)

  const end = useMutation({
    mutationFn: () => api.sessions.end(project.workspace_id, project.project_id, session.session_id),
    onSuccess: () => {
      toast.success("Session ended")
      qc.invalidateQueries({ queryKey: ["project", project.project_id, "sessions"] })
    },
    onError: (e: Error) => toast.error(e.message),
  })

  return (
    <>
      <div className="flex items-center gap-1 opacity-0 group-hover:opacity-100 transition-opacity">
        <Button variant="ghost" size="icon" className="h-7 w-7 text-muted-foreground hover:text-foreground" onClick={(e) => { e.stopPropagation(); onReplay() }} title="Replay session">
          <PlayCircle className="h-4 w-4" />
        </Button>
        {/* PASS2-FE-02 Item 4 — see the sheet-level gate above: the backend
            DELETE end-session route enforces `ProjectAgentConfigure`, so gate
            on that project-scope action rather than `minRole="operator"`. */}
        <ActionGate
          action="ProjectAgentConfigure"
          scope={{ kind: "project", id: project.project_id }}
          fallback="hide"
        >
          {session.status === "active" && (
            <Button variant="ghost" size="icon" className="h-7 w-7 text-rose-500 hover:text-rose-600 dark:hover:text-rose-400" onClick={(e) => { e.stopPropagation(); setEndOpen(true) }} title="End session">
              <StopCircle className="h-4 w-4" />
            </Button>
          )}
        </ActionGate>
      </div>

      <AlertDialog open={endOpen} onOpenChange={setEndOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>End this session?</AlertDialogTitle>
            <AlertDialogDescription>The session JWT will be invalidated. The agent will need to re-authenticate.</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Leave running</AlertDialogCancel>
            <AlertDialogAction onClick={() => end.mutate()} className="bg-destructive text-destructive-foreground">End Session</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  )
}

// ─── Governed customer / tier cell ──────────────────────────────────────────

// LOG-R3 — governed end-user tier → pill tint. Mirrors the trust-pill
// palette in the User cell: enterprise → emerald, pro → amber,
// free/other → slate.
function tierPillTint(tier: string): string {
  switch (tier.toLowerCase()) {
    case "enterprise":
      return "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
    case "pro":
      return "bg-amber-500/10 text-amber-700 dark:text-amber-400"
    default:
      return "bg-slate-500/10 text-slate-700 dark:text-slate-400"
  }
}

/**
 * LOG-R3 — the Customer cell content: the governed customer identity plus,
 * when present, a small tier pill. Pure/presentational (no hooks) so it can
 * be unit-tested in isolation. Rendered inside a `<td>` by the table.
 */
export function SessionCustomerCell({ session }: { session: Session }) {
  const tier = session.tier ?? null
  return (
    <div className="flex items-center gap-1.5" data-testid="session-customer-cell">
      <span
        className="text-xs text-foreground truncate max-w-[180px]"
        title={session.customer ?? undefined}
      >
        {session.customer ?? "—"}
      </span>
      {tier && (
        <span
          data-testid="session-tier-pill"
          className={cn(
            "text-eyebrow uppercase tracking-[0.04em] font-medium px-1 py-0.5 rounded-sm",
            tierPillTint(tier),
          )}
          title={`Tier: ${tier}`}
        >
          {tier}
        </span>
      )}
    </div>
  )
}

// ─── Sessions Table ─────────────────────────────────────────────────────────

function SessionsTable({
  sessions,
  isLoading,
  isError,
  onRetry,
  onSelect,
  pageIndex,
  onPageChange,
}: {
  sessions: Session[]
  isLoading: boolean
  isError: boolean
  onRetry: () => void
  onSelect: (s: Session) => void
  pageIndex: number
  onPageChange: (page: number) => void
}) {
  const { project } = useProjectContext()
  const [replaySession, setReplaySession] = useState<Session | null>(null)
  const nowMs = useNowTick()

  const pageCount = Math.max(1, Math.ceil(sessions.length / PAGE_SIZE))
  // Clamp pageIndex if sessions shrink (e.g. real-time update removes rows)
  const safePageIndex = Math.min(pageIndex, pageCount - 1)
  const pageStart = safePageIndex * PAGE_SIZE
  const pageEnd = Math.min(pageStart + PAGE_SIZE, sessions.length)
  const paged = sessions.slice(pageStart, pageEnd)

  if (isLoading) {
    return (
      <div className="rounded-none border border-border overflow-hidden">
        <table className="w-full">
          <thead>
            <tr className="bg-muted/30 border-b border-border">
              {["Status", "Agent", "User", "Customer", "Source IP", "Duration", "Requests", "Latency", ""].map((h, i) => (
                <th key={i} className="text-body font-semibold uppercase tracking-mono text-fg-secondary h-9 px-3 text-left">{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {Array.from({ length: 6 }).map((_, i) => (
              <tr key={i} className="border-b border-border/30">
                {Array.from({ length: 9 }).map((_, j) => (
                  <td key={j} className="px-3 py-2.5"><Skeleton className="h-4 w-full" /></td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    )
  }

  if (isError) {
    return <ErrorState onRetry={onRetry} />
  }

  if (sessions.length === 0) {
    return (
      <EmptyState
        icon={Activity}
        title="No sessions found"
        description="Sessions appear when agents authenticate through the gateway."
      />
    )
  }

  return (
    <>
      <div className="rounded-none border border-border overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead>
              <tr className="bg-muted/30 border-b border-border">
                <th className="text-body font-semibold uppercase tracking-mono text-fg-secondary h-9 px-3 text-left w-20">Status</th>
                <th className="text-body font-semibold uppercase tracking-mono text-fg-secondary h-9 px-3 text-left">Agent</th>
                <th className="text-body font-semibold uppercase tracking-mono text-fg-secondary h-9 px-3 text-left">User</th>
                <th className="text-body font-semibold uppercase tracking-mono text-fg-secondary h-9 px-3 text-left">Customer</th>
                <th className="text-body font-semibold uppercase tracking-mono text-fg-secondary h-9 px-3 text-left">Source IP</th>
                <th className="text-body font-semibold uppercase tracking-mono text-fg-secondary h-9 px-3 text-left">Duration</th>
                <th className="text-body font-semibold uppercase tracking-mono text-fg-secondary h-9 px-3 text-left">Requests</th>
                <th className="text-body font-semibold uppercase tracking-mono text-fg-secondary h-9 px-3 text-left">Latency</th>
                <th className="text-body font-semibold uppercase tracking-mono text-fg-secondary h-9 px-3 text-left w-12"></th>
              </tr>
            </thead>
            <tbody>
              {paged.map((session, idx) => {
                const cfg = livenessCfg(session, nowMs)
                return (
                  <tr
                    key={session.session_id}
                    onClick={() => onSelect(session)}
                    className={cn(
                      "border-b border-border/30 transition-colors duration-100 hover:bg-muted/30 cursor-pointer group",
                      "animate-fade-in-up",
                      STAGGER[Math.min(idx, 9)],
                    )}
                  >
                    {/* Status */}
                    <td className="px-3 py-2.5">
                      <div className="flex items-center gap-2">
                        <span className="relative inline-flex shrink-0">
                          {cfg.pulse && (
                            <span className="animate-ping absolute inline-flex size-2 rounded-full bg-emerald-500 opacity-40" />
                          )}
                          <span className={cn("relative inline-flex size-2 rounded-full", cfg.dot)} />
                        </span>
                        <span className={cn("text-body font-medium", cfg.text)}>{cfg.label}</span>
                      </div>
                    </td>
                    {/* Agent */}
                    <td className="px-3 py-2.5">
                      <div className="flex items-center gap-1.5">
                        <Link
                          href={agentPageHref(`/workspaces/${project.workspace_id}/projects/${project.project_id}/agent`, session.agent_id)}
                          onClick={e => e.stopPropagation()}
                          className="font-mono text-xs text-primary hover:underline"
                        >
                          {session.agent_id.slice(0, 12)}…
                        </Link>
                        {session.directive && (
                          <span
                            className="inline-block px-1 py-0.5 rounded-none border border-border bg-muted/40 text-[9px] font-mono text-muted-foreground shrink-0"
                            title={`directive: ${session.directive}`}
                          >
                            {session.directive}
                          </span>
                        )}
                      </div>
                    </td>
                    {/* User — prefer the email; fall back to the raw user_id
                        (always populated for end-user sessions) so the column
                        isn't blank when the email wasn't stamped at start. */}
                    <td className="px-3 py-2.5">
                      {(session.user_email || session.user_id) ? (
                        <div className="flex items-center gap-1.5">
                          <span
                            className="text-xs text-foreground truncate max-w-[180px]"
                            title={session.user_email || session.user_id || undefined}
                          >
                            {session.user_email || session.user_id}
                          </span>
                          {session.user_trust && (
                            <span
                              className={cn(
                                "text-eyebrow uppercase tracking-[0.04em] font-medium px-1 py-0.5 rounded-sm",
                                session.user_trust === "verified" && "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400",
                                session.user_trust === "trusted" && "bg-amber-500/10 text-amber-700 dark:text-amber-400",
                                session.user_trust === "service" && "bg-slate-500/10 text-slate-700 dark:text-slate-400",
                              )}
                              title={`Trust mode: ${session.user_trust}`}
                            >
                              {session.user_trust}
                            </span>
                          )}
                        </div>
                      ) : (
                        <span className="text-xs text-muted-foreground">—</span>
                      )}
                    </td>
                    {/* Customer — governed end-user + tier pill (LOG-R3). */}
                    <td className="px-3 py-2.5">
                      <SessionCustomerCell session={session} />
                    </td>
                    {/* Source IP */}
                    <td className="px-3 py-2.5">
                      <span className="font-mono text-xs text-muted-foreground">{session.source_ip ?? "—"}</span>
                    </td>
                    {/* Duration */}
                    <td className="px-3 py-2.5">
                      <SessionDuration session={session} nowMs={nowMs} />
                    </td>
                    {/* Requests */}
                    <td className="px-3 py-2.5">
                      {(session.request_count ?? 0) > 0 ? (
                        <span className="font-mono text-xs tabular-nums font-medium">{session.request_count!.toLocaleString()}</span>
                      ) : (
                        <span className="text-xs text-muted-foreground">—</span>
                      )}
                    </td>
                    {/* Latency */}
                    <td className="px-3 py-2.5">
                      {(session.gateway_latency_ms ?? 0) > 0 ? (
                        <span className="font-mono text-xs tabular-nums">{session.gateway_latency_ms}ms</span>
                      ) : (
                        <span className="text-xs text-muted-foreground">—</span>
                      )}
                    </td>
                    {/* Actions */}
                    <td className="px-3 py-2.5">
                      <RowActions session={session} onReplay={() => setReplaySession(session)} />
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Footer pagination. Always rendered (even at one page) so
          operators see the absolute count. */}
      <Pagination
        page={safePageIndex + 1}
        pageSize={PAGE_SIZE}
        totalItems={sessions.length}
        onPageChange={(p) => onPageChange(p - 1)}
        labelSingular="session"
        labelPlural="sessions"
        className="bg-transparent border-t-0 px-0"
      />

      {/* Replay dialog */}
      {replaySession && (
        <ReplayDialog session={replaySession} open={!!replaySession} onClose={() => setReplaySession(null)} />
      )}
    </>
  )
}

// ─── Panel ──────────────────────────────────────────────────────────────────

export interface SessionsPanelProps {
  /** Workspace id — used to build the base path for intra-project links. */
  ws: string
  /** Project id — used to build the base path for intra-project links. */
  p: string
  /**
   * Optional explicit agent scope. When omitted, the project's single agent
   * (`project.agent_id`) is used — the historical project-page behaviour.
   */
  agentId?: string
  /**
   * Trims the page chrome (signpost banner + heading) when rendered inside
   * the agent submodule tab, which already frames the surface.
   */
  embedded?: boolean
}

export function SessionsPanel({ ws, p, agentId, embedded = false }: SessionsPanelProps) {
  const { project } = useProjectContext()
  const base = `/workspaces/${ws}/projects/${p}`
  const [statusFilter, setStatusFilter] = useState<StatusFilter>("all")
  // R12c (#4 item 12): `?session=<id>` deep links (from the event explorer)
  // pre-filter to that session and open its drawer once it has loaded.
  const deepLinkSession = useSearchParams()?.get("session") ?? null
  const [search, setSearch] = useState(deepLinkSession ?? "")
  const [openedDeepLink, setOpenedDeepLink] = useState<string | null>(null)
  const [selectedSession, setSelectedSession] = useState<Session | null>(null)
  const [drawerOpen, setDrawerOpen] = useState(false)
  const [pageIndex, setPageIndex] = useState(0)
  // Dimension chips on the sessions surface. Sessions don't carry a `detail`
  // map (see `lib/types.ts`), so chips fall through to top-level fields
  // (`agent_id`, `user_email`, `user_trust`, `user_id`, `status`,
  // `source_ip`) — the structural overlap with `AuditLikeEvent` covered by
  // `readEventField`.
  const [dimensionChips, setDimensionChips] = useState<DimensionChip[]>([])

  // Resolve the agent scope: explicit prop wins, otherwise the project's
  // single agent. A project is created with its agent atomically, so
  // `project.agent_id` is always present; `?? ""` is a safe narrowing.
  const scopedAgentId = agentId ?? project.agent_id ?? ""

  const { dimensions: schemaDimensions } = useSchemaDimensions(
    scopedAgentId || undefined,
  )
  const { savedViews, saveView, deleteView, storageTooltip } =
    useAuditSavedViews()
  const chipPredicate = useMemo(
    () => buildChipPredicate(dimensionChips),
    [dimensionChips],
  )

  // Fetch sessions scoped to the resolved agent. Backend route accepts
  // `agent_id` (crates/agentum-api/src/routes/sessions.rs).
  const { data, isLoading, isError, dataUpdatedAt, refetch, isRefetching } = useQuery({
    queryKey: ["project", project.project_id, "sessions", scopedAgentId],
    queryFn: () => api.sessions.list(project.workspace_id, project.project_id, { agent_id: scopedAgentId, limit: 500 }),
    refetchInterval: 15_000,
  })

  const allSessions = data?.sessions ?? []
  if (deepLinkSession && openedDeepLink !== deepLinkSession) {
    const hit = allSessions.find((s) => s.session_id === deepLinkSession)
    if (hit) {
      // Render-time, once per link (no effect → no extra commit).
      setOpenedDeepLink(deepLinkSession)
      setSelectedSession(hit)
      setDrawerOpen(true)
    }
  }
  const serverTotal = data?.total ?? 0
  const nowMs = useNowTick()

  // Client-side status filter + search. The status filter buckets by shared
  // heartbeat liveness (`sessionFilterBucket`) rather than raw DB status, so a
  // stale `active` row lands in "Stale", not "Live" — keeping the pill counts in
  // lockstep with the header / overview / summary strip.
  const filtered = useMemo(() => {
    let result = allSessions
    if (statusFilter !== "all") {
      result = result.filter(s => sessionFilterBucket(s, nowMs) === statusFilter)
    }
    if (search.trim()) {
      const q = search.toLowerCase()
      result = result.filter(s =>
        s.agent_id.toLowerCase().includes(q) ||
        s.session_id.toLowerCase().includes(q) ||
        (s.source_ip && s.source_ip.toLowerCase().includes(q)) ||
        (s.active_request_host && s.active_request_host.toLowerCase().includes(q)) ||
        (s.user_email && s.user_email.toLowerCase().includes(q)) ||
        (s.user_id && s.user_id.toLowerCase().includes(q)) ||
        (s.customer && s.customer.toLowerCase().includes(q)) ||
        (s.tier && s.tier.toLowerCase().includes(q))
      )
    }
    // Apply dimension chips last so the predicate operates on the
    // already-narrowed set. No-op when no chips active.
    result = result.filter((s) =>
      chipPredicate(s as unknown as Parameters<typeof chipPredicate>[0]),
    )
    return result
  }, [allSessions, statusFilter, search, chipPredicate, nowMs])

  const handleFilterChange = useCallback((f: StatusFilter) => {
    setStatusFilter(f)
    setPageIndex(0)
  }, [])

  const handleSearchChange = useCallback((q: string) => {
    setSearch(q)
    setPageIndex(0)
  }, [])

  const handleSelect = useCallback((session: Session) => {
    setSelectedSession(session)
    setDrawerOpen(true)
  }, [])

  const handleCloseDrawer = useCallback(() => {
    setDrawerOpen(false)
  }, [])

  return (
    // Uniform `p-4` page padding. Outer container uses no `max-w-*` so
    // tables get the full viewport width. When `embedded`, drop the outer
    // padding — the agent tab supplies its own.
    <div className={cn("space-y-4", !embedded && "p-4")} data-testid="sessions-panel">
      {/* Session Explorer demotion. Sessions are JWT-lifecycle events;
          canonical-user analytics now live on /users. Keep this surface intact
          (operators still want raw session timelines) but signpost the
          relocation. Hidden in embedded mode — the agent tab already frames
          the surface and links to Users. */}
      {!embedded && (
        <div
          className="border border-border bg-muted/20 rounded p-3"
          data-testid="session-explorer-banner"
        >
          <p className="text-meta text-fg-secondary">
            <strong className="font-semibold">Looking for unique users?</strong>{" "}
            The <Link href={`${base}/users`} className="underline underline-offset-2 hover:text-foreground">Users</Link>{" "}
            page tracks canonical identities across session expiration. This page shows raw session events (JWT lifecycle).
          </p>
        </div>
      )}
      {!embedded && (
        <PageOpener
          title="Sessions"
          actions={dataUpdatedAt > 0 ? (
            <LastRefreshed dataUpdatedAt={dataUpdatedAt} onRefresh={refetch} isRefetching={isRefetching} />
          ) : null}
        />
      )}
      <SessionPosture sessions={allSessions} serverTotal={serverTotal} isLoading={isLoading} />

      {/* Dimension chips. Vocabulary comes from the per-agent live
          schema; chips narrow the visible session list via top-level
          field match (`agent_id`, `user_email`, etc.) since sessions
          don't carry a `detail` map. */}
      <AuditDimensionFilter
        dimensions={schemaDimensions}
        chips={dimensionChips}
        onChipsChange={(next) => {
          setDimensionChips(next)
          setPageIndex(0)
        }}
        title="Filter by dimension"
        savedViews={savedViews}
        onSaveView={(name) => {
          saveView(name, dimensionChips)
        }}
        onApplyView={(view) => {
          setDimensionChips(view.chips)
          setPageIndex(0)
        }}
        onDeleteView={deleteView}
        saveViewTooltip={storageTooltip}
      />

      {/* Filter strip */}
      <FilterStrip
        current={statusFilter}
        onChange={handleFilterChange}
        search={search}
        onSearch={handleSearchChange}
        sessions={allSessions}
        serverTotal={serverTotal}
        nowMs={nowMs}
      />

      {/* DATA-3: the list is fetched with a hard cap (500) and paged/filtered
          client-side, so when the backend has MORE than the cap, sessions past
          it are unreachable in the table — a silent blind spot in a security
          console. Surface it explicitly (the summary strip already counts the
          true serverTotal) so the operator knows to narrow with filters/search;
          full server-side pagination is the ENT-5 <PaginatedTable> follow-up. */}
      {serverTotal > allSessions.length && (
        <div
          data-testid="sessions-capped-notice"
          className="flex items-start gap-2 border border-[color:var(--audit-outcome-flag)]/40 bg-[color:var(--audit-outcome-flag)]/10 px-3 py-2 text-sm text-[color:var(--audit-outcome-flag)]"
          role="status"
        >
          <span>
            Showing the most recent <strong>{allSessions.length}</strong> of{" "}
            <strong>{serverTotal}</strong> sessions. Narrow with the status
            filter or search to reach older sessions — full pagination is coming.
          </span>
        </div>
      )}

      {/* Table */}
      <SessionsTable
        sessions={filtered}
        isLoading={isLoading}
        isError={isError}
        onRetry={refetch}
        onSelect={handleSelect}
        pageIndex={pageIndex}
        onPageChange={setPageIndex}
      />

      {/* Detail drawer */}
      <SessionDrawer
        session={selectedSession}
        open={drawerOpen}
        onClose={handleCloseDrawer}
      />
    </div>
  )
}

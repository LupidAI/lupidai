"use client"

import { useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Activity, AlertOctagon, AlertTriangle, Camera, ChevronDown, ChevronRight, Database, History, Loader2, Radio as RadioIcon, RefreshCw, Send } from "lucide-react"
import { toast } from "sonner"
import { api } from "@/lib/api"
import type {
  FlightRecorderSnapshot,
  FlightRecorderStateSizes,
  FlightRecorderSubscriber,
  IncidentSnapshotDetail,
  IncidentSnapshotSummary,
} from "@/lib/types"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Pagination, usePagination } from "@/components/pagination"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Skeleton } from "@/components/ui/skeleton"
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip"
import { cn } from "@/lib/utils"
import { useAuth } from "@/hooks/use-auth"
import { ForbiddenPage } from "@/components/forbidden-page"
import { PageHeader } from "@/components/page-header"
import { StatusBadge } from "@/components/ui/status-badge"
import { HeartPulse } from "lucide-react"

// ── Fill ratio thresholds ───────────────────────────────────────────────────
// Mirrors the visual conventions used elsewhere in the dashboard:
//   < 25%  → green (healthy)
//   < 50%  → amber (watching)
//   ≥ 50%  → red   (pressure)
function fillTone(ratio: number): { fill: string; text: string; label: string } {
  if (ratio > 0.5) return { fill: "bg-rose-500", text: "text-red-600 dark:text-rose-700 dark:text-rose-400", label: "pressure" }
  if (ratio > 0.25) return { fill: "bg-amber-500", text: "text-amber-600 dark:text-amber-400", label: "watch" }
  return { fill: "bg-emerald-500", text: "text-emerald-600 dark:text-emerald-400", label: "healthy" }
}

function pct(ratio: number): string {
  // Defensive: clamp to [0, 1] in case the backend reports >1 transiently.
  const clamped = Math.max(0, Math.min(1, ratio))
  return `${(clamped * 100).toFixed(1)}%`
}

// Human-friendly labels for anomaly state buckets. Keys match the backend
// payload exactly; if a new bucket is added there it will fall through to a
// title-cased version of the snake_case key.
const STATE_LABELS: Record<keyof FlightRecorderStateSizes, string> = {
  dedup: "Dedup keys",
  auth_failed: "Auth-failed counters",
  bulk: "Bulk-access counters",
  audit_queries: "Audit query counters",
  policy_changes: "Policy-change counters",
  recent_role_grants: "Recent role grants",
  geo_seen: "Geo seen",
  cred_rotations: "Credential rotations",
  enum_accesses: "Enumeration accesses",
  last_auth_location: "Last-auth locations",
}

function FillBar({
  label,
  depth,
  capacity,
  ratio,
  testId,
}: {
  label: string
  depth: number
  capacity: number
  ratio: number
  testId: string
}) {
  const tone = fillTone(ratio)
  const widthPct = `${Math.max(0, Math.min(100, ratio * 100))}%`
  return (
    <div data-testid={testId} className="space-y-1.5">
      <div className="flex items-baseline justify-between gap-3">
        <span className="text-body font-medium text-fg-secondary">{label}</span>
        <span className="text-body font-mono tabular-nums text-muted-foreground">
          <span className="text-fg-secondary">{depth.toLocaleString()}</span>
          <span className="text-fg-tertiary">{" / "}{capacity.toLocaleString()}</span>
          <span className={cn("ml-2 font-medium", tone.text)}>{pct(ratio)}</span>
        </span>
      </div>
      <div className="h-1.5 w-full overflow-hidden rounded-full bg-zinc-200 dark:bg-zinc-800">
        <div
          className={cn("h-full rounded-full transition-[width] duration-300", tone.fill)}
          style={{ width: widthPct }}
          data-testid={`${testId}-fill`}
          data-tone={tone.label}
        />
      </div>
    </div>
  )
}

function Pill({
  label,
  enabled,
  enabledLabel,
  disabledLabel,
  warnWhenDisabled,
  tooltip,
  testId,
}: {
  label: string
  enabled: boolean
  enabledLabel: string
  disabledLabel: string
  warnWhenDisabled?: boolean
  tooltip?: string
  testId: string
}) {
  const warn = warnWhenDisabled && !enabled
  const tone = enabled
    ? "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border-emerald-500/20"
    : warn
      ? "bg-amber-500/10 text-amber-700 dark:text-amber-400 border-amber-500/25"
      : "bg-zinc-500/10 text-zinc-600 dark:text-zinc-400 border-zinc-500/20"
  const dot = enabled ? "bg-emerald-500" : warn ? "bg-amber-500" : "bg-zinc-400"

  const body = (
    <span
      data-testid={testId}
      className={cn(
        "inline-flex items-center gap-2 rounded-full border px-2.5 py-1 text-meta font-medium",
        tone,
      )}
    >
      <span className={cn("size-1.5 rounded-full", dot)} />
      <span className="text-fg-secondary">{label}{":"}</span>
      <span>{enabled ? enabledLabel : disabledLabel}</span>
    </span>
  )

  if (!tooltip) return body
  return (
    <Tooltip>
      <TooltipTrigger render={body} />
      <TooltipContent>{tooltip}</TooltipContent>
    </Tooltip>
  )
}

function Section({
  icon: Icon,
  title,
  description,
  children,
  testId,
}: {
  icon: React.ElementType
  title: string
  description: string
  children: React.ReactNode
  testId: string
}) {
  return (
    <section
      data-testid={testId}
      className="rounded-lg border border-border bg-card p-5 shadow-sm"
    >
      <header className="mb-4 flex items-start gap-3">
        <span className="mt-0.5 flex size-7 shrink-0 items-center justify-center rounded-md bg-muted text-muted-foreground">
          <Icon className="size-4" strokeWidth={1.75} />
        </span>
        <div className="min-w-0">
          <h2 className="text-sm font-semibold tracking-tight text-foreground">{title}</h2>
          <p className="mt-0.5 text-body text-muted-foreground">{description}</p>
        </div>
      </header>
      {children}
    </section>
  )
}

function SubscriberTable({
  subscribers,
  expected,
}: {
  subscribers: FlightRecorderSubscriber[]
  expected: string[]
}) {
  // Compute the wiring diff: any expected name with no live registration
  // is a regression — a background task that didn't spawn or has crashed.
  // The set comparison is on names alone (kind isn't checked) because
  // expected is a flat list — kind mismatch on the same name is so
  // unusual it would land as a dead row visible by inspection.
  const liveNames = new Set(subscribers.map((s) => s.name))
  const missing = expected.filter((n) => !liveNames.has(n))

  if (subscribers.length === 0 && missing.length === 0) {
    return (
      <div
        data-testid="subscribers-empty"
        className="rounded-md border border-amber-500/30 bg-amber-500/5 px-3 py-2.5 text-body text-amber-700 dark:text-amber-400"
      >
        {"No named subscribers registered and no expected list reported. Check that the API has finished startup."}
      </div>
    )
  }

  // Group by kind so critical (lossless) consumers are visually distinct
  // from broadcast (best-effort) ones — a missing critical row is a more
  // serious wiring regression than a missing broadcast row.
  const sorted = [...subscribers].sort((a, b) => {
    if (a.kind !== b.kind) return a.kind === "critical" ? -1 : 1
    return a.name.localeCompare(b.name)
  })

  return (
    <>
      {missing.length > 0 && (
        <div
          data-testid="subscribers-missing-banner"
          className="mb-3 rounded-md border border-rose-500/30 bg-rose-500/5 px-3 py-2 text-[12.5px] text-rose-700 dark:text-rose-400"
        >
          <span className="font-medium">{"Missing subscribers: "}</span>
          <span className="font-mono">{missing.join(", ")}</span>
          <span className="ml-1 text-red-700/80 dark:text-rose-700 dark:text-rose-400/80">
            {" — background task did not spawn or has crashed. Check the API logs."}
          </span>
        </div>
      )}
      <div className="overflow-hidden rounded-md border border-border">
        <table className="w-full text-body" data-testid="subscriber-table">
          <thead className="bg-muted/40">
            <tr className="text-left text-meta font-medium uppercase tracking-mono text-muted-foreground">
              <th className="px-3 py-2">{"Subscriber"}</th>
              <th className="px-3 py-2">{"Kind"}</th>
              <th className="px-3 py-2 text-right">{"Registered"}</th>
            </tr>
          </thead>
          <tbody>
            {sorted.map((s, idx) => (
              <tr
                key={`${s.kind}:${s.name}:${s.registered_at}:${idx}`}
                className={cn("border-t border-border", idx % 2 === 1 && "bg-muted/20")}
                data-testid={`subscriber-row-${s.name}`}
              >
                <td className="px-3 py-2 font-mono text-[12.5px] text-fg-secondary">{s.name}</td>
                <td className="px-3 py-2">
                  <span
                    className={cn(
                      "inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-meta font-medium",
                      s.kind === "critical"
                        ? "border-violet-500/25 bg-violet-500/10 text-violet-700 dark:text-violet-400"
                        : "border-sky-500/25 bg-sky-500/10 text-sky-700 dark:text-sky-400",
                    )}
                  >
                    <span
                      className={cn(
                        "size-1.5 rounded-full",
                        s.kind === "critical" ? "bg-violet-500" : "bg-sky-500",
                      )}
                    />
                    {s.kind === "critical" ? "lossless" : "best-effort"}
                  </span>
                </td>
                <td className="px-3 py-2 text-right font-mono tabular-nums text-muted-foreground">
                  {relativeTime(s.registered_at)}
                </td>
              </tr>
            ))}
            {missing.map((name) => (
              <tr
                key={`missing:${name}`}
                className="border-t border-border bg-rose-500/5"
                data-testid={`subscriber-missing-${name}`}
              >
                <td className="px-3 py-2 font-mono text-[12.5px] text-rose-700 dark:text-rose-400">
                  {name}
                </td>
                <td className="px-3 py-2">
                  <span className="inline-flex items-center gap-1.5 rounded-full border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 text-meta font-medium text-rose-700 dark:text-rose-400">
                    <span className="size-1.5 rounded-full bg-rose-500" />
                    {"missing"}
                  </span>
                </td>
                <td className="px-3 py-2 text-right text-meta italic text-red-700/80 dark:text-rose-700 dark:text-rose-400/80">
                  {"expected — not registered"}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  )
}

function SummaryCell({
  label,
  value,
  testId,
  highlight,
}: {
  label: string
  value: number
  testId: string
  highlight?: boolean
}) {
  // Borderless cell — per the playbook "no card-per-stat" rule, the
  // grouping border lives on the parent strip and the cells are
  // separated by hairline divide rules.  Keeps the unit reading as
  // a single sentence rather than four visually disconnected cards.
  return (
    <div className="px-4 py-2.5" data-testid={testId}>
      <dt className="text-eyebrow uppercase tracking-[0.04em] text-muted-foreground">{label}</dt>
      <dd
        className={cn(
          "mt-1 font-mono text-lg font-semibold tabular-nums",
          highlight ? "text-amber-700 dark:text-amber-400" : "text-foreground",
        )}
      >
        {value.toLocaleString()}
      </dd>
    </div>
  )
}

// ─── Incident snapshots (G5) ───────────────────────────────────────────────

function CaptureSnapshotDialog({
  onCreated,
}: {
  onCreated: (id: string) => void
}) {
  const [open, setOpen] = useState(false)
  const [anchorEventId, setAnchorEventId] = useState("")
  const [windowBefore, setWindowBefore] = useState("300")
  const [windowAfter, setWindowAfter] = useState("60")
  const queryClient = useQueryClient()

  // Don't collapse `0` to undefined — `0 || undefined` is a real bug that
  // would silently apply the default 300-second window when an operator
  // explicitly typed 0. Treat empty-string as "use default", any number
  // (including 0) as the explicit value the operator picked.
  const parseWindowField = (raw: string): number | undefined => {
    const trimmed = raw.trim()
    if (trimmed === "") return undefined
    const n = Number(trimmed)
    return Number.isFinite(n) && n >= 0 ? n : undefined
  }

  const createMutation = useMutation({
    mutationFn: () =>
      api.incidentSnapshots.create({
        anchor_event_id: anchorEventId.trim(),
        window_before_seconds: parseWindowField(windowBefore),
        window_after_seconds: parseWindowField(windowAfter),
      }),
    onSuccess: (snap) => {
      toast.success(
        `Captured snapshot ${snap.snapshot_id.slice(0, 8)} (${snap.event_count} events)`,
      )
      queryClient.invalidateQueries({ queryKey: ["incident-snapshots"] })
      setOpen(false)
      setAnchorEventId("")
      onCreated(snap.snapshot_id)
    },
    onError: (e) => {
      toast.error(`Capture failed: ${e instanceof Error ? e.message : "unknown"}`)
    },
  })

  const valid =
    anchorEventId.trim().length > 0 &&
    Number(windowBefore) >= 0 &&
    Number(windowAfter) >= 0

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger
        render={
          <Button variant="outline" size="sm" data-testid="action-capture-snapshot">
            <Camera className="mr-1.5 size-3.5" strokeWidth={1.75} />
            {"Capture incident"}
          </Button>
        }
      />
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{"Capture incident snapshot"}</DialogTitle>
          <DialogDescription>
            {"Anchor a forensic capture on a specific audit event. The snapshot freezes the time window; the underlying events stay in the durable audit store."}
          </DialogDescription>
        </DialogHeader>
        <form
          className="space-y-4 py-2"
          onSubmit={(e) => {
            e.preventDefault()
            if (valid) createMutation.mutate()
          }}
        >
          <div className="space-y-1.5">
            <Label htmlFor="anchor_event_id">{"Anchor event ID"}</Label>
            <Input
              id="anchor_event_id"
              data-testid="anchor-event-id-input"
              placeholder="00000000-0000-0000-0000-000000000000"
              autoComplete="off"
              autoFocus
              value={anchorEventId}
              onChange={(e) => setAnchorEventId(e.target.value)}
            />
            <p className="text-xs text-muted-foreground">
              {"Find an event_id from the audit page detail panel."}
            </p>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <Label htmlFor="window_before">{"Seconds before"}</Label>
              <Input
                id="window_before"
                type="number"
                min={0}
                max={21600}
                value={windowBefore}
                onChange={(e) => setWindowBefore(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="window_after">{"Seconds after"}</Label>
              <Input
                id="window_after"
                type="number"
                min={0}
                max={21600}
                value={windowAfter}
                onChange={(e) => setWindowAfter(e.target.value)}
              />
            </div>
          </div>
          <DialogFooter>
            <Button
              type="button"
              variant="ghost"
              onClick={() => setOpen(false)}
              disabled={createMutation.isPending}
            >
              {"Cancel"}
            </Button>
            <Button type="submit" disabled={!valid || createMutation.isPending}>
              {createMutation.isPending ? (
                <Loader2 className="mr-1.5 size-3.5 animate-spin" />
              ) : null}
              {"Capture"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function SnapshotRow({
  snap,
  expanded,
  onToggle,
}: {
  snap: IncidentSnapshotSummary
  expanded: boolean
  onToggle: () => void
}) {
  const { data: detail, isLoading } = useQuery<IncidentSnapshotDetail>({
    queryKey: ["incident-snapshot", snap.snapshot_id],
    queryFn: () => api.incidentSnapshots.get(snap.snapshot_id),
    enabled: expanded,
  })

  const triggerKind = snap.trigger_reason.startsWith("anomaly:")
    ? "anomaly"
    : "manual"

  return (
    <>
      <tr
        className="cursor-pointer border-t border-border hover:bg-muted/30"
        data-testid={`snapshot-row-${snap.snapshot_id}`}
        onClick={onToggle}
      >
        <td className="px-3 py-2 text-fg-secondary">
          <span className="inline-flex items-center gap-1.5">
            {expanded ? (
              <ChevronDown className="size-3.5 text-muted-foreground" />
            ) : (
              <ChevronRight className="size-3.5 text-muted-foreground" />
            )}
            <span className="font-mono text-meta">{snap.snapshot_id.slice(0, 8)}</span>
          </span>
        </td>
        <td className="px-3 py-2">
          <span
            className={cn(
              "inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-meta font-medium",
              triggerKind === "anomaly"
                ? "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-400"
                : "border-zinc-500/25 bg-zinc-500/10 text-zinc-700 dark:text-zinc-300",
            )}
          >
            <span
              className={cn(
                "size-1.5 rounded-full",
                triggerKind === "anomaly" ? "bg-amber-500" : "bg-zinc-500",
              )}
            />
            {snap.trigger_reason}
          </span>
        </td>
        <td className="px-3 py-2 font-mono text-meta text-fg-secondary">
          {snap.anchor_event_id.slice(0, 8)}
        </td>
        <td className="px-3 py-2 text-right font-mono tabular-nums text-foreground">
          {snap.event_count.toLocaleString()}
        </td>
        <td className="px-3 py-2 text-right font-mono tabular-nums text-muted-foreground">
          {relativeTime(snap.created_at)}
        </td>
      </tr>
      {expanded && (
        <tr className="border-t border-border bg-muted/10">
          <td colSpan={5} className="px-3 py-3" data-testid={`snapshot-detail-${snap.snapshot_id}`}>
            {isLoading || !detail ? (
              <div className="flex items-center gap-2 text-[12.5px] text-muted-foreground">
                <Loader2 className="size-3.5 animate-spin" />
                {"Loading snapshot…"}
              </div>
            ) : (
              <div className="space-y-3 text-[12.5px]">
                <div className="grid grid-cols-2 gap-x-6 gap-y-1.5 sm:grid-cols-4">
                  <DetailField label="Triggered by" value={detail.triggered_by} mono />
                  <DetailField
                    label="Window start"
                    value={new Date(detail.window_start).toISOString()}
                    mono
                  />
                  <DetailField
                    label="Window end"
                    value={new Date(detail.window_end).toISOString()}
                    mono
                  />
                  <DetailField
                    label="Events returned"
                    value={`${detail.events.length} of ${detail.event_count}`}
                  />
                </div>
                {detail.truncated_oldest && (
                  <div
                    data-testid={`snapshot-truncated-${snap.snapshot_id}`}
                    className="rounded-md border border-amber-500/30 bg-amber-500/5 px-3 py-2 text-meta text-amber-700 dark:text-amber-400"
                  >
                    <span className="font-medium">{"Truncated: "}</span>
                    {`The window contains ${detail.event_count.toLocaleString()} events but only the newest ${detail.max_events_per_snapshot.toLocaleString()} are shown — older precursor events are not included. `}
                    {detail.anchor_event && typeof detail.anchor_event["agent_id"] === "string" && (detail.anchor_event["agent_id"] as string).length > 0 ? (
                      <a
                        className="font-medium underline underline-offset-2 hover:text-amber-800 dark:hover:text-amber-300"
                        href={`/audit?agent_id=${encodeURIComponent(detail.anchor_event["agent_id"] as string)}`}
                        data-testid={`snapshot-truncated-link-${snap.snapshot_id}`}
                      >
                        {"Open in /audit for the full window"}
                      </a>
                    ) : (
                      <a
                        className="font-medium underline underline-offset-2 hover:text-amber-800 dark:hover:text-amber-300"
                        href="/audit"
                      >
                        {"Open /audit"}
                      </a>
                    )}
                  </div>
                )}
                {detail.anchor_event && (
                  <div>
                    <div className="mb-1 flex items-center justify-between gap-2 text-meta font-medium uppercase tracking-mono text-muted-foreground">
                      <span>{"Anchor event"}</span>
                      {typeof detail.anchor_event["agent_id"] === "string" && (detail.anchor_event["agent_id"] as string).length > 0 && (
                        <a
                          className="normal-case font-medium tracking-normal text-violet-600 underline underline-offset-2 hover:text-violet-700 dark:text-violet-400 dark:hover:text-violet-300"
                          href={`/audit?agent_id=${encodeURIComponent(detail.anchor_event["agent_id"] as string)}`}
                          data-testid={`anchor-deeplink-${snap.snapshot_id}`}
                        >
                          {"View in /audit →"}
                        </a>
                      )}
                    </div>
                    <pre className="max-h-40 overflow-auto rounded-md border border-border bg-background/40 p-2 font-mono text-meta leading-snug text-fg-secondary">
                      {JSON.stringify(detail.anchor_event, null, 2)}
                    </pre>
                  </div>
                )}
                <div>
                  <div className="mb-1 text-meta font-medium uppercase tracking-mono text-muted-foreground">
                    {`Events in window (${detail.events.length})`}
                  </div>
                  {detail.events.length === 0 ? (
                    <div className="rounded-md border border-border bg-background/40 p-2 text-muted-foreground">
                      {"No events in this window."}
                    </div>
                  ) : (
                    <pre className="max-h-72 overflow-auto rounded-md border border-border bg-background/40 p-2 font-mono text-meta leading-snug text-fg-secondary">
                      {JSON.stringify(detail.events, null, 2)}
                    </pre>
                  )}
                </div>
              </div>
            )}
          </td>
        </tr>
      )}
    </>
  )
}

function DetailField({
  label,
  value,
  mono,
}: {
  label: string
  value: string
  mono?: boolean
}) {
  return (
    <div>
      <div className="text-meta uppercase tracking-mono text-muted-foreground">
        {label}
      </div>
      <div className={cn("text-fg-secondary", mono && "font-mono text-meta")}>{value}</div>
    </div>
  )
}

function IncidentSnapshotsSection() {
  const [expandedId, setExpandedId] = useState<string | null>(null)
  const pagination = usePagination({ defaultPageSize: 25 })
  // Fetch a generous batch (200) and paginate client-side.  The
  // /incident-snapshots endpoint accepts a limit but no offset, so
  // server-side paging would require backend changes.  Client-mode
  // is correct for typical fleet sizes; if a tenant exceeds 200
  // snapshots this is the next ticket.
  const { data, isLoading, isError, error } = useQuery({
    queryKey: ["incident-snapshots"],
    queryFn: () => api.incidentSnapshots.list(200),
    refetchInterval: 15_000,
    refetchIntervalInBackground: false,
  })

  const snapshots = data?.snapshots ?? []
  const total = data?.total ?? 0
  const pagedSnapshots = pagination.paginate(snapshots)

  return (
    <Section
      icon={Camera}
      title="Incident snapshots"
      description="Anchor-on-event forensic captures. Auto-created for critical anomalies; can also be triggered manually for any event_id."
      testId="section-incident-snapshots"
    >
      <div className="mb-3 flex items-center justify-between gap-3">
        <p className="text-[12.5px] text-muted-foreground">
          {snapshots.length > 0 ? (
            <>
              {"Showing "}
              <span className="font-mono tabular-nums">{snapshots.length}</span>
              {" of "}
              <span className="font-mono tabular-nums">{total}</span>
              {data?.has_more ? " (more available — bump ?limit=)" : ""}
              {". Click a row to inspect the captured window."}
            </>
          ) : (
            "Click a row to inspect the captured window."
          )}
        </p>
        <CaptureSnapshotDialog onCreated={(id) => setExpandedId(id)} />
      </div>
      {isError && (
        <Alert variant="destructive" className="mb-3" data-testid="snapshots-error">
          <AlertTriangle />
          <AlertTitle>{"Could not load snapshots"}</AlertTitle>
          <AlertDescription>
            {error instanceof Error ? error.message : "Unknown error"}
          </AlertDescription>
        </Alert>
      )}
      {isLoading ? (
        <div className="space-y-2" data-testid="snapshots-loading">
          <Skeleton className="h-8 w-full" />
          <Skeleton className="h-8 w-full" />
        </div>
      ) : snapshots.length === 0 ? (
        <div
          className="rounded-md border border-dashed border-border bg-background/40 px-3 py-4 text-center text-[12.5px] text-muted-foreground"
          data-testid="snapshots-empty"
        >
          {"No incident snapshots yet. Critical anomalies trigger automatic captures; you can also capture one manually."}
        </div>
      ) : (
        <div className="overflow-hidden rounded-md border border-border">
          <table className="w-full text-body" data-testid="snapshots-table">
            <thead className="bg-muted/40">
              <tr className="text-left text-meta font-medium uppercase tracking-mono text-muted-foreground">
                <th className="px-3 py-2">{"Snapshot"}</th>
                <th className="px-3 py-2">{"Trigger"}</th>
                <th className="px-3 py-2">{"Anchor"}</th>
                <th className="px-3 py-2 text-right">{"Events"}</th>
                <th className="px-3 py-2 text-right">{"Created"}</th>
              </tr>
            </thead>
            <tbody>
              {pagedSnapshots.map((s) => (
                <SnapshotRow
                  key={s.snapshot_id}
                  snap={s}
                  expanded={expandedId === s.snapshot_id}
                  onToggle={() =>
                    setExpandedId(expandedId === s.snapshot_id ? null : s.snapshot_id)
                  }
                />
              ))}
            </tbody>
          </table>
        </div>
      )}
      {snapshots.length > 0 && (
        <Pagination
          page={pagination.page}
          pageSize={pagination.pageSize}
          totalItems={snapshots.length}
          onPageChange={pagination.setPage}
          onPageSizeChange={pagination.setPageSize}
          labelSingular="snapshot"
          labelPlural="snapshots"
          className="bg-transparent border-t-0 px-0 mt-2"
        />
      )}
    </Section>
  )
}

// ─── Admin action history (UI2) ───────────────────────────────────────────

interface AdminActionDetail {
  action?: string
  drained?: number
  dlq_depth_after?: number
  attempted?: number
  succeeded?: number
  failed?: number
  operator_email?: string
  operator_role?: string
}

interface AdminActionRow {
  event_id: string
  ts: string
  outcome: string
  operator_email: string
  detail: AdminActionDetail | null
}

function AdminActionHistorySection() {
  const { data, isLoading, isError, error } = useQuery({
    queryKey: ["tenant-audit", "flight-recorder-admin-history"],
    queryFn: () =>
      api.tenant.audit.events({
        event_type: "audit_accessed",
        resource_id: "flight_recorder.admin",
        limit: 20,
      }),
    refetchInterval: 30_000,
    refetchIntervalInBackground: false,
  })

  // Same narrowing pattern as OperationalAlertsSection — cast through
  // unknown to avoid coupling AdminActionRow to the full AuditEvent
  // type from lib/types.
  const rows: AdminActionRow[] = (data?.events ?? []).map((e) => {
    const ev = e as unknown as Record<string, unknown>
    return {
      event_id: String(ev.event_id ?? ""),
      ts: String(ev.ts ?? ""),
      outcome: String(ev.outcome ?? ""),
      operator_email: String(ev.operator_email ?? ""),
      detail: (ev.detail ?? null) as AdminActionDetail | null,
    }
  })

  return (
    <Section
      icon={History}
      title="Admin action history"
      description="Recent operator actions on the audit pipeline (Flush, Retry DLQ). Backed by the AuditAccessed events emitted by each endpoint — same data path as /audit, scoped to the flight_recorder.admin resource_id."
      testId="section-admin-history"
    >
      {isError && (
        <Alert variant="destructive" className="mb-3" data-testid="admin-history-error">
          <AlertTriangle />
          <AlertTitle>{"Could not load admin action history"}</AlertTitle>
          <AlertDescription>
            {error instanceof Error ? error.message : "Unknown error"}
          </AlertDescription>
        </Alert>
      )}
      {isLoading ? (
        <div className="space-y-2" data-testid="admin-history-loading">
          <Skeleton className="h-7 w-full" />
          <Skeleton className="h-7 w-full" />
        </div>
      ) : rows.length === 0 ? (
        <div
          className="rounded-md border border-dashed border-border bg-background/40 px-3 py-4 text-center text-[12.5px] text-muted-foreground"
          data-testid="admin-history-empty"
        >
          {"No recent admin actions. Flush and Retry DLQ operations land here."}
        </div>
      ) : (
        <div className="overflow-hidden rounded-md border border-border">
          <table className="w-full text-body" data-testid="admin-history-table">
            <thead className="bg-muted/40">
              <tr className="text-left text-meta font-medium uppercase tracking-mono text-muted-foreground">
                <th className="px-3 py-2">{"Action"}</th>
                <th className="px-3 py-2">{"Operator"}</th>
                <th className="px-3 py-2">{"Outcome"}</th>
                <th className="px-3 py-2">{"Result"}</th>
                <th className="px-3 py-2 text-right">{"When"}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r, idx) => {
                const action = r.detail?.action ?? "—"
                const isFlush = action === "flight_recorder.flush"
                const isRetry = action === "flight_recorder.dlq_retry"
                // Outcome coloring: ok = emerald, partial_failure = amber,
                // anything else = zinc.
                const outcomeTone =
                  r.outcome === "ok"
                    ? "border-emerald-500/25 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                    : r.outcome === "partial_failure"
                      ? "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-400"
                      : "border-zinc-500/25 bg-zinc-500/10 text-zinc-700 dark:text-zinc-300"
                const outcomeDot =
                  r.outcome === "ok"
                    ? "bg-emerald-500"
                    : r.outcome === "partial_failure"
                      ? "bg-amber-500"
                      : "bg-zinc-500"
                // Result string: flush shows drained count, retry shows
                // succeeded/failed/attempted.
                const result = isFlush
                  ? `drained ${(r.detail?.drained ?? 0).toLocaleString()}, DLQ depth ${(r.detail?.dlq_depth_after ?? 0).toLocaleString()}`
                  : isRetry
                    ? `${r.detail?.succeeded ?? 0}/${r.detail?.attempted ?? 0} succeeded, ${r.detail?.failed ?? 0} failed`
                    : "—"
                return (
                  <tr
                    key={`${r.event_id}:${idx}`}
                    className={cn(
                      "border-t border-border",
                      idx % 2 === 1 && "bg-muted/20",
                    )}
                    data-testid={`admin-history-row-${r.event_id}`}
                  >
                    <td className="px-3 py-2">
                      <span
                        className={cn(
                          "inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-meta font-medium",
                          isFlush
                            ? "border-sky-500/25 bg-sky-500/10 text-sky-700 dark:text-sky-400"
                            : isRetry
                              ? "border-violet-500/25 bg-violet-500/10 text-violet-700 dark:text-violet-400"
                              : "border-zinc-500/25 bg-zinc-500/10 text-zinc-700 dark:text-zinc-300",
                        )}
                      >
                        <span
                          className={cn(
                            "size-1.5 rounded-full",
                            isFlush ? "bg-sky-500" : isRetry ? "bg-violet-500" : "bg-zinc-500",
                          )}
                        />
                        {isFlush ? "Flush" : isRetry ? "Retry DLQ" : action}
                      </span>
                    </td>
                    <td className="px-3 py-2 font-mono text-meta text-fg-secondary">
                      {r.operator_email || "—"}
                    </td>
                    <td className="px-3 py-2">
                      <span
                        className={cn(
                          "inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-meta font-medium",
                          outcomeTone,
                        )}
                      >
                        <span className={cn("size-1.5 rounded-full", outcomeDot)} />
                        {r.outcome || "—"}
                      </span>
                    </td>
                    <td className="px-3 py-2 font-mono text-meta text-fg-secondary">
                      {result}
                    </td>
                    <td className="px-3 py-2 text-right font-mono tabular-nums text-muted-foreground">
                      {relativeTime(r.ts)}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </Section>
  )
}

// ─── Operational alerts (G1: critical-event drops) ────────────────────────

interface OperationalAlertRow {
  event_id: string
  ts: string
  detail: {
    category?: string
    dropped_event_id?: string
    dropped_event_type?: string
    dropped_at?: string
    drop_reason?: string
  } | null
}

function OperationalAlertsSection() {
  const { data, isLoading, isError, error } = useQuery({
    queryKey: ["tenant-audit", "operational-alerts"],
    queryFn: () => api.tenant.audit.events({ event_type: "operational_alert", limit: 20 }),
    refetchInterval: 30_000,
    refetchIntervalInBackground: false,
  })

  // The /audit response is shape-typed as AuditEvent[], but we only need
  // event_id, ts, and detail. Cast through unknown to avoid coupling
  // OperationalAlertRow to the full AuditEvent type (which carries
  // dozens of optional fields irrelevant here).
  const rows: OperationalAlertRow[] = (data?.events ?? []).map((e) => {
    const ev = e as unknown as Record<string, unknown>
    return {
      event_id: String(ev.event_id ?? ""),
      ts: String(ev.ts ?? ""),
      detail: (ev.detail ?? null) as OperationalAlertRow["detail"],
    }
  })

  return (
    <Section
      icon={AlertOctagon}
      title="Operational alerts"
      description="Audit-pipeline self-alerts. Each row is an OperationalAlert event from the FlightRecorder — most commonly a compliance-critical event that was dropped because a downstream subscriber blocked past 500 ms."
      testId="section-operational-alerts"
    >
      {isError && (
        <Alert variant="destructive" className="mb-3" data-testid="op-alerts-error">
          <AlertTriangle />
          <AlertTitle>{"Could not load operational alerts"}</AlertTitle>
          <AlertDescription>
            {error instanceof Error ? error.message : "Unknown error"}
          </AlertDescription>
        </Alert>
      )}
      {isLoading ? (
        <div className="space-y-2" data-testid="op-alerts-loading">
          <Skeleton className="h-7 w-full" />
          <Skeleton className="h-7 w-full" />
        </div>
      ) : rows.length === 0 ? (
        <div
          className="rounded-md border border-dashed border-border bg-background/40 px-3 py-4 text-center text-[12.5px] text-muted-foreground"
          data-testid="op-alerts-empty"
        >
          {"No operational alerts. The pipeline has not synthesised an audit-self-alert in the recent window."}
        </div>
      ) : (
        <div className="overflow-hidden rounded-md border border-border">
          <table className="w-full text-body" data-testid="op-alerts-table">
            <thead className="bg-muted/40">
              <tr className="text-left text-meta font-medium uppercase tracking-mono text-muted-foreground">
                <th className="px-3 py-2">{"Category"}</th>
                <th className="px-3 py-2">{"Dropped event"}</th>
                <th className="px-3 py-2">{"Reason"}</th>
                <th className="px-3 py-2 text-right">{"When"}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r, idx) => {
                const category = r.detail?.category ?? "—"
                const droppedType = r.detail?.dropped_event_type ?? "—"
                const droppedId = r.detail?.dropped_event_id ?? ""
                const reason = r.detail?.drop_reason ?? "—"
                return (
                  <tr
                    key={`${r.event_id}:${idx}`}
                    className={cn("border-t border-border", idx % 2 === 1 && "bg-muted/20")}
                    data-testid={`op-alert-row-${r.event_id}`}
                  >
                    <td className="px-3 py-2">
                      <span className="inline-flex items-center gap-1.5 rounded-full border border-rose-500/25 bg-rose-500/10 px-2 py-0.5 text-meta font-medium text-rose-700 dark:text-rose-400">
                        <span className="size-1.5 rounded-full bg-rose-500" />
                        {category}
                      </span>
                    </td>
                    <td className="px-3 py-2">
                      <div className="font-mono text-meta text-fg-secondary">{droppedType}</div>
                      {droppedId && (
                        <div className="font-mono text-meta text-muted-foreground">
                          {droppedId.slice(0, 8)}
                        </div>
                      )}
                    </td>
                    <td className="px-3 py-2 font-mono text-meta text-fg-secondary">{reason}</td>
                    <td className="px-3 py-2 text-right font-mono tabular-nums text-muted-foreground">
                      {relativeTime(r.ts)}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </Section>
  )
}

function LoadingSkeleton() {
  // Shape-of-content — mirrors the three actual sections of this page:
  // (1) recorder pipeline strip with 4-up dl grid, (2) anomaly engine
  // table, (3) subscriber table.  No rounded-lg shadow scaffolds that
  // don't predict the final layout.
  return (
    <div className="space-y-6" data-testid="flight-recorder-skeleton" aria-busy>
      {/* Recorder pipeline placeholder */}
      <div className="border border-border">
        <div className="px-4 py-2.5 border-b border-border flex items-baseline justify-between">
          <Skeleton className="h-2 w-32" />
          <Skeleton className="h-2 w-20" />
        </div>
        <div className="grid grid-cols-2 sm:grid-cols-4 divide-x divide-border/40">
          {[0, 1, 2, 3].map((i) => (
            <div key={i} className="px-4 py-2.5 space-y-1.5">
              <Skeleton className="h-2 w-20" />
              <Skeleton className="h-5 w-12" />
            </div>
          ))}
        </div>
      </div>
      {/* Anomaly engine table placeholder */}
      <div className="border border-border">
        <div className="px-4 py-2.5 border-b border-border flex justify-between">
          <Skeleton className="h-2 w-28" />
          <Skeleton className="h-2 w-14" />
        </div>
        <div className="px-4 py-2 space-y-2">
          {Array.from({ length: 5 }).map((_, i) => (
            <div key={i} className="flex justify-between items-center">
              <Skeleton className="h-3 w-44" />
              <Skeleton className="h-3 w-8" />
            </div>
          ))}
        </div>
      </div>
      {/* Subscribers placeholder */}
      <div className="border border-border">
        <div className="px-4 py-2.5 border-b border-border">
          <Skeleton className="h-2 w-24" />
        </div>
        <div className="px-4 py-2 space-y-2">
          {Array.from({ length: 3 }).map((_, i) => (
            <Skeleton key={i} className="h-3 w-full" />
          ))}
        </div>
      </div>
    </div>
  )
}

function relativeTime(iso: string): string {
  const then = new Date(iso).getTime()
  if (Number.isNaN(then)) return iso
  const diff = Math.max(0, Date.now() - then)
  const sec = Math.floor(diff / 1_000)
  if (sec < 60) return `${sec}s ago`
  const min = Math.floor(sec / 60)
  if (min < 60) return `${min}m ago`
  const hr = Math.floor(min / 60)
  if (hr < 24) return `${hr}h ago`
  return `${Math.floor(hr / 24)}d ago`
}

/**
 * Platform super-admin gate (UX-16). Nothing below — no snapshot query, no
 * Flush/Retry mutations — mounts until auth has resolved AND the operator
 * is a super-admin, so an admin never sees a raw "requires platform_read
 * role" error. The skeleton keeps the chrome while auth loads; everyone
 * else gets the in-place ForbiddenPage (URL unchanged, chrome intact).
 */
export default function FlightRecorderPage() {
  const { isSuperAdmin, isLoading, role } = useAuth()
  if (isLoading) return <LoadingSkeleton />
  if (!isSuperAdmin) return <ForbiddenPage requiredRole="superadmin" currentRole={role} />
  return <FlightRecorderContent />
}

export function FlightRecorderContent() {
  const queryClient = useQueryClient()
  const { data, isLoading, error, isError } = useQuery<FlightRecorderSnapshot>({
    queryKey: ["flight-recorder"],
    queryFn: api.flightRecorder.snapshot,
    refetchInterval: 5_000,
    refetchIntervalInBackground: false,
  })

  const flushMutation = useMutation({
    mutationFn: api.flightRecorder.flush,
    onSuccess: (report) => {
      toast.success(
        `Flushed ${report.drained.toLocaleString()} event${report.drained === 1 ? "" : "s"}` +
          (report.dlq_depth_after > 0
            ? ` — DLQ still holds ${report.dlq_depth_after} batch${report.dlq_depth_after === 1 ? "" : "es"}`
            : ""),
      )
      queryClient.invalidateQueries({ queryKey: ["flight-recorder"] })
    },
    onError: (e) => {
      toast.error(`Flush failed: ${e instanceof Error ? e.message : "unknown error"}`)
    },
  })

  const retryMutation = useMutation({
    mutationFn: api.flightRecorder.retryDlq,
    onSuccess: (report) => {
      const msg =
        report.attempted === 0
          ? "DLQ was empty — nothing to retry"
          : `Retried ${report.attempted}: ${report.succeeded} succeeded, ${report.failed} failed`
      if (report.failed > 0) toast.warning(msg)
      else toast.success(msg)
      queryClient.invalidateQueries({ queryKey: ["flight-recorder"] })
    },
    onError: (e) => {
      toast.error(`DLQ retry failed: ${e instanceof Error ? e.message : "unknown error"}`)
    },
  })

  return (
    <TooltipProvider>
      <div className="space-y-6" data-testid="flight-recorder-page">
        {/* ── Page header ─────────────────────────────────────────── */}
        <PageHeader
          icon={HeartPulse}
          eyebrow="Tenant admin"
          title="Flight recorder"
          status={
            <StatusBadge
              intent="neutral"
              label="Platform super-admin only"
              variant="soft"
              testId="flight-recorder-role-chip"
            />
          }
          description="Live audit-pipeline health: ring buffer, dead-letter queue and anomaly engine state, refreshed every 5 seconds."
          testId="flight-recorder-header"
          secondaryActions={
            <>
              <Button
                variant="outline"
                size="sm"
                data-testid="action-flush"
                disabled={flushMutation.isPending || !data}
                onClick={() => flushMutation.mutate()}
              >
                {flushMutation.isPending ? (
                  <Loader2 className="mr-1.5 size-3.5 animate-spin" />
                ) : (
                  <Send className="mr-1.5 size-3.5" strokeWidth={1.75} />
                )}
                {"Flush now"}
              </Button>
              <Button
                variant="outline"
                size="sm"
                data-testid="action-retry-dlq"
                disabled={
                  retryMutation.isPending ||
                  !data ||
                  data.recorder.dlq_depth === 0
                }
                onClick={() => retryMutation.mutate()}
              >
                {retryMutation.isPending ? (
                  <Loader2 className="mr-1.5 size-3.5 animate-spin" />
                ) : (
                  <RefreshCw className="mr-1.5 size-3.5" strokeWidth={1.75} />
                )}
                {"Retry DLQ"}
              </Button>
            </>
          }
        />

        {isError && (
          <Alert variant="destructive" data-testid="flight-recorder-error">
            <AlertTriangle />
            <AlertTitle>{"Could not load flight recorder snapshot"}</AlertTitle>
            <AlertDescription>
              {error instanceof Error ? error.message : "Unknown error"}
            </AlertDescription>
          </Alert>
        )}

        {isLoading && !data ? (
          <LoadingSkeleton />
        ) : data ? (
          <>
            {/* ── DLQ permanent-loss banner ─────────────────────── */}
            {/* Non-zero values mean audit events were permanently
                dropped due to a sustained upstream-store outage that
                drove the DLQ to capacity. This is the strongest
                operator-visible signal of real audit data loss; render
                it above everything else with a destructive variant so
                it can't be missed during incident review. */}
            {data.recorder.dlq_batches_lost > 0 && (
              <Alert variant="destructive" data-testid="dlq-loss-banner">
                <AlertOctagon />
                <AlertTitle>{"Audit data lost — investigate immediately"}</AlertTitle>
                <AlertDescription>
                  {`${data.recorder.dlq_batches_lost.toLocaleString()} batch${data.recorder.dlq_batches_lost === 1 ? "" : "es"} (${data.recorder.dlq_events_lost.toLocaleString()} event${data.recorder.dlq_events_lost === 1 ? "" : "s"}) permanently dropped because the dead-letter queue overflowed. Likely cause: sustained ClickHouse / Postgres outage. Check upstream connectivity and the agentum_audit_dlq_permanent_loss_total metric for trend.`}
                </AlertDescription>
              </Alert>
            )}

            {/* ── Integrity gap banner ──────────────────────────────
                Non-zero integrity_write_failures means the per-tenant
                Merkle hash chain has gaps — events landed but their
                commitment row didn't. Compliance auditors flag this. */}
            {data.recorder.integrity_write_failures > 0 && (
              <Alert
                variant="destructive"
                data-testid="integrity-failures-banner"
              >
                <AlertOctagon />
                <AlertTitle>{"Audit integrity gaps detected"}</AlertTitle>
                <AlertDescription>
                  {`${data.recorder.integrity_write_failures.toLocaleString()} integrity-row write${data.recorder.integrity_write_failures === 1 ? "" : "s"} failed. The events themselves are stored, but the per-tenant Merkle commitment did not land — auditors will flag the chain-of-custody gap. Investigate the IntegrityStore backend and replay missing rows if the underlying outage is resolved.`}
                </AlertDescription>
              </Alert>
            )}

            {/* ── OperationalAlerts list incomplete banner ──────────
                Non-zero critical_drop_alerts_overflow means the
                synthesized alert queue itself overflowed — drops
                happened that won't appear in the OperationalAlerts
                list below. Operators must treat the list as a lower
                bound during incident review. */}
            {data.recorder.critical_drop_alerts_overflow > 0 && (
              <Alert
                data-testid="drop-alerts-overflow-banner"
                className="border-amber-500/40 bg-amber-500/5 text-amber-700 dark:text-amber-400 [&>svg]:text-amber-500"
              >
                <AlertTriangle />
                <AlertTitle>{"Operational alerts list is incomplete"}</AlertTitle>
                <AlertDescription>
                  {`${data.recorder.critical_drop_alerts_overflow.toLocaleString()} drop-alert synthesis${data.recorder.critical_drop_alerts_overflow === 1 ? " was" : "es were"} skipped because the alert queue itself was full. The "Operational alerts" section below is a lower bound — additional critical events were dropped without a synthesized alert event.`}
                </AlertDescription>
              </Alert>
            )}

            {/* ── Auto-capture failure banner ───────────────────────
                A critical anomaly fired but the incident-snapshot
                auto-capture insert failed. The anomaly itself is in
                /audit but no forensic snapshot exists for it. */}
            {data.anomaly.auto_capture_failures > 0 && (
              <Alert
                data-testid="auto-capture-failures-banner"
                className="border-amber-500/40 bg-amber-500/5 text-amber-700 dark:text-amber-400 [&>svg]:text-amber-500"
              >
                <AlertTriangle />
                <AlertTitle>{"Incident snapshot auto-capture failures"}</AlertTitle>
                <AlertDescription>
                  {`${data.anomaly.auto_capture_failures.toLocaleString()} critical anomal${data.anomaly.auto_capture_failures === 1 ? "y" : "ies"} fired but the forensic snapshot creation failed. The events are in the audit log; create a manual snapshot via "Capture incident" below if the underlying anchor event is still queryable.`}
                </AlertDescription>
              </Alert>
            )}

            {/* ── Recorder pipeline ─────────────────────────────── */}
            <Section
              icon={Activity}
              title="Recorder pipeline"
              description="Ring buffer + DLQ saturation. Sustained pressure signals downstream-consumer lag."
              testId="section-recorder"
            >
              <div className="space-y-5">
                <FillBar
                  label="Ring buffer"
                  depth={data.recorder.queue_depth}
                  capacity={data.recorder.queue_capacity}
                  ratio={data.recorder.queue_fill_ratio}
                  testId="recorder-queue"
                />
                <FillBar
                  label="Dead-letter queue"
                  depth={data.recorder.dlq_depth}
                  capacity={data.recorder.dlq_capacity}
                  ratio={data.recorder.dlq_fill_ratio}
                  testId="recorder-dlq"
                />
              </div>
              {/* Cumulative-loss summary: shown even when zero so the
                  page makes the metric's existence visible, removing
                  any "is this even tracked?" ambiguity. */}
              <dl className="mt-5 border border-border bg-card grid grid-cols-2 sm:grid-cols-4 divide-x divide-y sm:divide-y-0 divide-border/40">
                <SummaryCell
                  testId="dlq-batches-lost"
                  label="DLQ batches lost"
                  value={data.recorder.dlq_batches_lost}
                  highlight={data.recorder.dlq_batches_lost > 0}
                />
                <SummaryCell
                  testId="dlq-events-lost"
                  label="DLQ events lost"
                  value={data.recorder.dlq_events_lost}
                  highlight={data.recorder.dlq_events_lost > 0}
                />
                <SummaryCell
                  testId="integrity-write-failures"
                  label="Integrity gaps"
                  value={data.recorder.integrity_write_failures}
                  highlight={data.recorder.integrity_write_failures > 0}
                />
                <SummaryCell
                  testId="drop-alerts-overflow"
                  label="Drop-alert overflows"
                  value={data.recorder.critical_drop_alerts_overflow}
                  highlight={data.recorder.critical_drop_alerts_overflow > 0}
                />
              </dl>
            </Section>

            {/* ── Anomaly engine ────────────────────────────────── */}
            <Section
              icon={Database}
              title="Anomaly engine"
              description="Per-rule in-memory state. Persistence + geo resolver toggles gate which rules can fire."
              testId="section-anomaly"
            >
              <div className="mb-5 flex flex-wrap items-center gap-2">
                <Pill
                  label="Persistence"
                  enabled={data.anomaly.persistence_enabled}
                  enabledLabel="enabled"
                  disabledLabel="disabled"
                  testId="pill-persistence"
                />
                <Pill
                  label="Geo resolver"
                  enabled={data.anomaly.geo_enabled}
                  enabledLabel="enabled"
                  disabledLabel="disabled (rules silent)"
                  warnWhenDisabled
                  tooltip="anomaly_new_geo and anomaly_impossible_travel rules are silent"
                  testId="pill-geo"
                />
              </div>

              <div className="overflow-hidden rounded-md border border-border">
                <table className="w-full text-body" data-testid="anomaly-state-table">
                  <thead className="bg-muted/40">
                    <tr className="text-left text-meta font-medium uppercase tracking-mono text-muted-foreground">
                      <th className="px-3 py-2">{"State bucket"}</th>
                      <th className="px-3 py-2 text-right tabular-nums">{"Entries"}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(Object.keys(data.anomaly.state_sizes) as Array<keyof FlightRecorderStateSizes>).map(
                      (key, idx) => {
                        const count = data.anomaly.state_sizes[key]
                        return (
                          <tr
                            key={key}
                            className={cn(
                              "border-t border-border",
                              idx % 2 === 1 && "bg-muted/20",
                            )}
                            data-testid={`anomaly-state-row-${key}`}
                          >
                            <td className="px-3 py-2 text-fg-secondary">
                              {STATE_LABELS[key] ?? key}
                              <span className="ml-2 font-mono text-meta text-fg-tertiary">
                                {key}
                              </span>
                            </td>
                            <td className="px-3 py-2 text-right font-mono tabular-nums text-foreground">
                              {count.toLocaleString()}
                            </td>
                          </tr>
                        )
                      },
                    )}
                  </tbody>
                </table>
              </div>
              <dl className="mt-5 grid grid-cols-1 gap-3">
                <SummaryCell
                  testId="auto-capture-failures"
                  label="Auto-capture failures"
                  value={data.anomaly.auto_capture_failures}
                  highlight={data.anomaly.auto_capture_failures > 0}
                />
              </dl>
            </Section>

            {/* ── Subscribers ───────────────────────────────────── */}
            <Section
              icon={RadioIcon}
              title="Subscribers"
              description="Live registry of background consumers wired to the audit pipeline. A missing entry indicates a crashed or never-spawned task."
              testId="section-subscribers"
            >
              <SubscriberTable
                subscribers={data.recorder.subscribers}
                expected={data.recorder.expected_subscribers}
              />
              <dl className="mt-5 border border-border bg-card grid grid-cols-2 sm:grid-cols-4 divide-x divide-y sm:divide-y-0 divide-border/40">
                <SummaryCell
                  testId="sub-critical-count"
                  label="Critical receivers"
                  value={data.recorder.critical_subscribers}
                />
                <SummaryCell
                  testId="sub-broadcast-count"
                  label="Broadcast receivers"
                  value={data.recorder.broadcast_receivers}
                />
                <SummaryCell
                  testId="sub-broadcast-capacity"
                  label="Broadcast capacity"
                  value={data.recorder.broadcast_capacity}
                />
                <SummaryCell
                  testId="sub-pending-drop-alerts"
                  label="Pending drop alerts"
                  value={data.recorder.pending_drop_alerts}
                  highlight={data.recorder.pending_drop_alerts > 0}
                />
              </dl>
            </Section>

            {/* ── Admin action history (UI2) ────────────────────── */}
            <AdminActionHistorySection />

            {/* ── Operational alerts (G1: critical-drop) ────────── */}
            <OperationalAlertsSection />

            {/* ── Incident snapshots (G5) ───────────────────────── */}
            <IncidentSnapshotsSection />
          </>
        ) : null}
      </div>
    </TooltipProvider>
  )
}

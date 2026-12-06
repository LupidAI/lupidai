"use client"
/**
 * Alert detail page (3-tab pane).
 *
 * Route: `/workspaces/[ws]/projects/[p]/alerts/[firing_id]`. Reached
 * from the alerts list — each row's `data-testid="alerts-row-{id}"`
 * deep-links here.
 *
 * Header actions (W6-T7): Acknowledge and Resolve are the primary lifecycle
 * actions (the next step is the solid button); "Create suppression rule" is
 * secondary. The full status/assignee controls stay in the status bar.
 *
 * Tabs:
 *   - Timeline (default) — contributing_event_ids rendered through
 *     `<MergedEventTimeline>`.
 *   - Events (`?tab=audit`) — `<EventExplorer>` over the firing's time window (± 5 min)
 *     (ts_from = first_seen_at, ts_to = last_seen_at,
 *     device_id when set).
 *   - Notes — read/edit, optimistic update, 16 KiB guard, empty-
 *     string clears.
 *
 * The Causality tab is hidden until its graph backend exists (UX-38): a
 * permanently disabled tab is a dead end. An old `?tab=causality` link
 * falls back to Timeline.
 *
 * URL sync via `?tab=timeline|audit|notes`.
 */
import { useCallback, useEffect, useMemo, useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { useRouter, useSearchParams } from "next/navigation"
import Link from "next/link"
import { BellOff, CheckCheck, Eye } from "lucide-react"
import { toast } from "sonner"

import { api } from "@/lib/api"
import type { AlertStatus, ProjectFiringDetail } from "@/lib/types"
import { ActionGate } from "@/components/action-gate"
import { Button } from "@/components/ui/button"
import {
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from "@/components/ui/tabs"
import { EventExplorer } from "@/components/events/event-explorer"
import { firingWindow } from "@/lib/events"
import { FiringHeader } from "@/components/alerts/firing-header"
import { FiringStatusBar } from "@/components/alerts/firing-status-bar"
import { FiringTimeline } from "@/components/alerts/firing-timeline"
import { FiringNotes } from "@/components/alerts/firing-notes"
import { FiringTriageWall } from "@/components/firings/firing-triage-wall"
import { useProjectContext } from "@/contexts/project-context"
import { useWorkspaceContext } from "@/contexts/workspace-context"

const TABS = ["timeline", "audit", "notes"] as const
type Tab = (typeof TABS)[number]
const DEFAULT_TAB: Tab = "timeline"

function isTab(value: string | null): value is Tab {
  return value !== null && (TABS as readonly string[]).includes(value)
}

interface PageParams {
  ws: string
  p: string
  firing_id: string
}

export default function FiringDetailPage({
  params,
}: {
  params: Promise<PageParams>
}) {
  const [resolved, setResolved] = useState<PageParams | null>(null)
  useEffect(() => {
    let cancelled = false
    params.then((p) => {
      if (!cancelled) setResolved(p)
    })
    return () => {
      cancelled = true
    }
  }, [params])

  if (!resolved) return null

  return (
    <ActionGate
      action="ProjectAlertsView"
      scope={{ kind: "project", id: resolved.p }}
      fallback="hide"
    >
      <FiringDetailInner
        workspaceId={resolved.ws}
        projectId={resolved.p}
        firingId={resolved.firing_id}
      />
    </ActionGate>
  )
}

function FiringDetailInner({
  workspaceId,
  projectId,
  firingId,
}: {
  workspaceId: string
  projectId: string
  firingId: string
}) {
  const router = useRouter()
  const searchParams = useSearchParams()
  const { workspace } = useWorkspaceContext()
  const { project } = useProjectContext()

  const { data: firing, isLoading, isError } = useQuery<ProjectFiringDetail>({
    queryKey: ["project", projectId, "alerts", firingId],
    queryFn: () =>
      api.alerts.getProjectFiring(workspaceId, projectId, firingId),
  })

  const initialTab: Tab = useMemo(() => {
    const fromUrl = searchParams.get("tab")
    return isTab(fromUrl) ? fromUrl : DEFAULT_TAB
  }, [searchParams])

  const [tab, setTab] = useState<Tab>(initialTab)

  // Sync state -> URL whenever the user clicks a tab.
  useEffect(() => {
    const current = searchParams.get("tab")
    if (current === tab) return
    if (!current && tab === DEFAULT_TAB) return
    const params = new URLSearchParams(searchParams.toString())
    if (tab === DEFAULT_TAB) {
      params.delete("tab")
    } else {
      params.set("tab", tab)
    }
    const qs = params.toString()
    const url = `${window.location.pathname}${qs ? `?${qs}` : ""}`
    router.replace(url, { scroll: false })
    // We intentionally omit searchParams from deps — re-running on every
    // URL change would create a loop (state→URL→state). Only react to
    // local tab changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab])

  const onTabChange = useCallback((value: string) => {
    if (isTab(value)) setTab(value)
  }, [])

  if (isLoading) {
    return (
      <div
        data-testid="firing-detail-loading"
        className="text-sm text-muted-foreground"
      >
        Loading alert…
      </div>
    )
  }

  if (isError || !firing) {
    return (
      <div
        data-testid="firing-detail-error"
        className="rounded-md border border-border bg-card px-4 py-6 font-sans text-body text-fg-secondary"
      >
        Couldn&apos;t load this alert. It may have been pruned, or you may not have access.
      </div>
    )
  }

  // Deep-link to the Suppression Rules create form, pre-filling criteria
  // from this firing (rule_id + severity — the keys the firing envelope
  // actually carries). R42 Part 1.3.
  const suppressHref = (() => {
    const qp = new URLSearchParams({ create: "1" })
    if (firing.rule_id) qp.set("rule_id", firing.rule_id)
    if (firing.severity) qp.set("severity", firing.severity)
    return `/workspaces/${workspaceId}/projects/${projectId}/suppression-rules?${qp.toString()}`
  })()

  return (
    <div data-testid="firing-detail" className="flex flex-col gap-6">
      <div className="flex flex-col gap-3 md:flex-row md:items-start md:justify-between md:gap-4">
        <div className="min-w-0 flex-1">
          <FiringHeader firing={firing} />
        </div>
        <div
          className="flex shrink-0 flex-wrap items-center gap-2"
          data-testid="firing-header-actions"
        >
          <ActionGate
            action="ProjectAlertsView"
            scope={{ kind: "project", id: projectId }}
            fallback="hide"
          >
            <Button
              variant="outline"
              size="sm"
              data-testid="firing-create-suppression"
              nativeButton={false}
              render={<Link href={suppressHref} />}
            >
              <BellOff className="size-4" />
              Create suppression rule
            </Button>
          </ActionGate>
          <FiringLifecycleActions
            workspaceId={workspaceId}
            projectId={projectId}
            firingId={firingId}
            status={firing.status}
          />
        </div>
      </div>

      <FiringStatusBar
        workspaceId={workspaceId}
        projectId={projectId}
        firingId={firingId}
        firing={firing}
      />

      <FiringTriageWall
        workspaceSlug={workspaceId}
        projectId={projectId}
        firing={firing}
        eventsScope={{ kind: "project", workspaceId: workspace.workspace_id, projectId: project.project_id }}
      />

      <Tabs value={tab} onValueChange={onTabChange}>
        <TabsList variant="line">
          <TabsTrigger
            value="timeline"
            data-testid="firing-tab-timeline"
          >
            Timeline
          </TabsTrigger>
          <TabsTrigger value="audit" data-testid="firing-tab-audit">
            Events
          </TabsTrigger>
          <TabsTrigger value="notes" data-testid="firing-tab-notes">
            Notes
          </TabsTrigger>
        </TabsList>

        <TabsContent
          value="timeline"
          data-testid="firing-tabpanel-timeline"
        >
          <FiringTimeline
            workspaceId={workspaceId}
            projectId={projectId}
            firing={firing}
          />
        </TabsContent>

        <TabsContent
          value="audit"
          data-testid="firing-tabpanel-audit"
          keepMounted
        >
          {/* R12c (#4 item 1): scoped by the project + the firing's time
              window (± 5 min) — never by an agent id the page doesn't have,
              which left the old tab permanently empty. */}
          <EventExplorer
            scope={{ kind: "project", workspaceId: workspace.workspace_id, projectId: project.project_id }}
            title="Events around this alert"
            liveDefault={false}
            initialFilters={firingWindow(firing.first_seen_at, firing.last_seen_at)}
            forcedFilters={firing.device_id ? { devices: [firing.device_id] } : undefined}
            testId="firing-events"
          />
        </TabsContent>

        <TabsContent value="notes" data-testid="firing-tabpanel-notes">
          <FiringNotes
            workspaceId={workspaceId}
            projectId={projectId}
            firingId={firingId}
            initialNotes={{
              notes_md: firing.notes_md,
              notes_updated_at: firing.notes_updated_at ?? null,
              notes_updated_by: firing.notes_updated_by ?? null,
            }}
          />
        </TabsContent>
      </Tabs>
    </div>
  )
}

// ─── Header lifecycle actions ─────────────────────────────────────────────

const TERMINAL: ReadonlySet<AlertStatus> = new Set<AlertStatus>([
  "resolved",
  "false_positive",
  "suppressed",
])

/**
 * Acknowledge (→ investigating) and Resolve (→ resolved) as the page's
 * primary actions. The next step is the solid button: Acknowledge while the
 * alert is open, Resolve once someone is on it. Closed alerts show neither —
 * the status bar below can still reopen them.
 *
 * Same PATCH and the same permission as the status bar
 * (`ProjectAlertsAcknowledge`); a principal without it sees the buttons
 * disabled with the reason, never silently missing.
 */
function FiringLifecycleActions({
  workspaceId,
  projectId,
  firingId,
  status,
}: {
  workspaceId: string
  projectId: string
  firingId: string
  status: AlertStatus
}) {
  const qc = useQueryClient()
  const mut = useMutation({
    mutationFn: (next: AlertStatus) =>
      api.alerts.transition(workspaceId, projectId, firingId, { status: next }),
    onSuccess: (_data, next) => {
      toast.success(next === "resolved" ? "Alert resolved" : "Alert acknowledged")
      qc.invalidateQueries({ queryKey: ["project", projectId, "alerts", firingId] })
      qc.invalidateQueries({ queryKey: ["project", projectId, "alerts"] })
    },
    onError: (err: unknown) =>
      toast.error(err instanceof Error ? err.message : "Couldn't update the alert"),
  })

  if (TERMINAL.has(status)) return null
  const open = status === "open"
  const pending = mut.isPending

  return (
    <ActionGate action="ProjectAlertsAcknowledge" scope={{ kind: "project", id: projectId }}>
      <div className="flex items-center gap-2">
        {open && (
          <Button
            size="sm"
            data-testid="firing-acknowledge"
            disabled={pending}
            onClick={() => mut.mutate("investigating")}
          >
            <Eye className="size-4" />
            Acknowledge
          </Button>
        )}
        <Button
          size="sm"
          variant={open ? "outline" : "default"}
          data-testid="firing-resolve"
          disabled={pending}
          onClick={() => mut.mutate("resolved")}
        >
          <CheckCheck className="size-4" />
          Resolve
        </Button>
      </div>
    </ActionGate>
  )
}

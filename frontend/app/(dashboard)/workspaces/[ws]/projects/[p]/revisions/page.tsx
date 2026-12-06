/**
 * Project-scoped revisions list.
 *
 * Renders the revisions surface inside the existing `ProjectLayout`
 * chrome. Loads `GET /api/v1/revisions?agent_id=...` once PER project agent
 * and filters client-side (page size <200; filtering hot enough that
 * re-fetching on every dropdown change burns more request volume than
 * re-rendering).
 *
 * W4-T4 (UX-43): the list is segmented into Needs approval (n) · In
 * progress · Live · History tabs (`components/revisions/state-legend.tsx`
 * owns the grouping), with a secondary exact-state Select scoped to the
 * active tab. The primary action is "Change policy" (→ Policies) because
 * console saves create revisions by themselves; "Push from CI" opens the
 * pipeline dialog. An Approval-rules card gathers the tenant / project /
 * agent switches that decide how a revision becomes live.
 *
 * N24 — agent resolution. `project.agent_id` is the project's PRINCIPAL
 * agent: for an SDK project that is the one agent; for an ENDPOINT project
 * it is the endpoint-mode placeholder principal, while the revisions live on
 * the DEVICE agent(s) (`framework = "device"`, bound to the project at
 * enrol). So the page lists the project's agents (`api.agents.list`), puts
 * device agents first for endpoint projects, and unions every agent's
 * revisions — showing an Agent column when there is more than one.
 *
 * Client component on purpose — BFF HMAC is injected by `proxy.ts` on
 * browser→Next requests only. SSR would 401 against the Rust backend.
 *
 * RBAC:
 *   - Page read: `ProjectRevisionRead` (the nav entry is gated by this
 *     action, so by the time this page renders the operator already has it).
 *     Defense in depth for direct-link access still relies on the backend
 *     403 surfacing via the BFF redirect.
 *   - Push-from-CI CTA: `ProjectRevisionPush` — wrapped in `<ActionGate>`.
 */

"use client"

import { useMemo, useState } from "react"
import { useQuery } from "@tanstack/react-query"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { GitPullRequest, RefreshCw, Scale, Terminal } from "lucide-react"

import { api } from "@/lib/api"
import type { Agent, Revision } from "@/lib/types"
import { useProjectContext } from "@/contexts/project-context"
import type { ActionScope } from "@/lib/actions"
import { ActionGate } from "@/components/action-gate"
import { PageHeader } from "@/components/page-header"
import { EmptyState } from "@/components/empty-state"
import { Button } from "@/components/ui/button"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectSeparator,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { Skeleton } from "@/components/ui/skeleton"
import { StatusBadge } from "@/components/ui/status-badge"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import { fmtRelative } from "@/lib/format"
import { timeTooltip } from "@/lib/time"
import { useTz } from "@/hooks/use-tz"
import { revisionSummaryLine } from "@/components/revisions/revision-summary"
import { cn } from "@/lib/utils"
import type { RevisionStateName } from "@/components/revisions/state-chip"
import {
  REVISION_TAB_LABELS,
  REVISION_TAB_ORDER,
  REVISION_TAB_STATES,
  RevisionStateTabs,
  revisionStateLabel,
  revisionTab,
  type RevisionTabValue,
} from "@/components/revisions/state-legend"
import { ChangesBar } from "@/components/revisions/changes-bar"
import { AccessChangeChip } from "@/components/revisions/access-change-chip"
import { DiffClassBadge } from "@/components/revisions/diff-class-badge"
import { PostureChangeLine } from "@/components/revisions/posture-change-line"
import { ProposeRevisionDialog } from "@/components/revisions/propose-revision-dialog"
import {
  ApprovalRulesCard,
  useTenantGovernance,
} from "@/components/revisions/approval-rules-card"
import { SelfApprovedBadge } from "@/components/revisions/quorum-panel"
import {
  approvalPathCopy,
  effectiveApprovalPath,
  operatorLabel,
  pseudonymLabel,
} from "@/components/revisions/approval-path"

/** Exact-state filter inside the active tab; "all" = every state of the tab. */
type StateFilterValue = "all" | RevisionStateName

/**
 * N24 — order the project's agents for the revisions surface: for endpoint
 * projects the device agent(s) come first (they own the revisions), then
 * the principal, then anything else; for SDK projects the principal leads.
 * Exported for unit tests.
 */
export function resolveRevisionAgents(
  project: { agent_id: string | null; kind?: string },
  agents: Agent[] | undefined,
): Agent[] {
  const list = agents ?? []
  const principal = list.find((a) => a.agent_id === project.agent_id)
  const devices = list.filter((a) => a.framework === "device")
  const rest = list.filter((a) => a.framework !== "device" && a.agent_id !== project.agent_id)
  const ordered =
    project.kind === "endpoint"
      ? [...devices, ...(principal ? [principal] : []), ...rest]
      : [...(principal ? [principal] : []), ...devices, ...rest]
  const seen = new Set<string>()
  return ordered.filter((a) => (seen.has(a.agent_id) ? false : (seen.add(a.agent_id), true)))
}

/**
 * Default tab before the operator picks one: the first non-empty group in
 * priority order (what needs me → what is moving → what is enforced →
 * history). While nothing has loaded, "Needs approval" leads. Exported for
 * unit tests.
 */
export function defaultRevisionTab(counts: Record<RevisionTabValue, number>): RevisionTabValue {
  for (const tab of REVISION_TAB_ORDER) if (counts[tab] > 0) return tab
  return "needs_approval"
}

const EMPTY_COUNTS: Record<RevisionTabValue, number> = {
  needs_approval: 0,
  in_progress: 0,
  live: 0,
  history: 0,
}

export default function RevisionsListPage() {
  const router = useRouter()
  const { project } = useProjectContext()
  const principalAgentId = project.agent_id
  const wsId = project.workspace_id
  const projectId = project.project_id
  const basePath = `/workspaces/${wsId}/projects/${projectId}`
  const policiesHref = `${basePath}/policies`
  const scope: ActionScope = { kind: "project", id: projectId }
  const isEndpointProject = project.kind === "endpoint"

  // `null` = no explicit choice yet → derived from the data (see
  // `defaultRevisionTab`). Picking a tab resets the exact-state filter.
  const [tabChoice, setTabChoice] = useState<RevisionTabValue | null>(null)
  const [stateFilter, setStateFilter] = useState<StateFilterValue>("all")
  // U2 (R-6): sequence numbers restart per agent — let the operator narrow
  // the flat list to one agent. X-4: one time convention (local by default,
  // the other zone in the tooltip), shared with the audit log toggle.
  const [agentFilter, setAgentFilter] = useState<string>("all")
  const { mode: tzMode } = useTz()
  const [proposeOpen, setProposeOpen] = useState(false)
  const governance = useTenantGovernance()

  // N24: the project's agents. Shares the key the audit shell uses.
  const agentsQ = useQuery({
    queryKey: ["agents-names", "project", projectId],
    queryFn: () => api.agents.list(wsId, projectId, { limit: 200 }),
    staleTime: 5 * 60_000,
  })
  const revisionAgents = useMemo(
    () => resolveRevisionAgents(project, agentsQ.data?.agents),
    [project, agentsQ.data?.agents],
  )
  // Until the agents list resolves, fall back to the principal so an SDK
  // project renders on first paint exactly as before.
  const agentIds = useMemo<string[]>(() => {
    if (revisionAgents.length > 0) return revisionAgents.map((a) => a.agent_id)
    return principalAgentId && !isEndpointProject ? [principalAgentId] : []
  }, [revisionAgents, principalAgentId, isEndpointProject])
  const agentId = agentIds[0]
  const agentNames = useMemo<Record<string, string>>(() => {
    const m: Record<string, string> = {}
    for (const a of revisionAgents) m[a.agent_id] = a.name
    return m
  }, [revisionAgents])

  const listQ = useQuery({
    // The agent set is undefined on first paint until the project context /
    // agents list hydrate. It MUST be part of the queryKey: without it the key
    // is stable across empty→resolved, so TanStack never refetches when the
    // agents arrive and the disabled query stays empty ("0 of 0") until a
    // remount. Including the ids changes the query identity → fetch once enabled.
    queryKey: ["revisions", wsId, projectId, agentIds.join(",")],
    queryFn: async () => {
      const lists = await Promise.all(
        agentIds.map((id) => api.revisions.list(wsId, projectId, { agent_id: id })),
      )
      const seen = new Set<string>()
      return lists
        .flat()
        .filter((r) => (seen.has(r.revision_id) ? false : (seen.add(r.revision_id), true)))
        .sort((a, b) => Date.parse(b.submitted_at) - Date.parse(a.submitted_at))
    },
    enabled: agentIds.length > 0,
    staleTime: 30_000,
  })

  // Treat the agents lookup as part of loading so an endpoint project doesn't
  // flash "No revisions yet" before its device agent resolves. U3 (R-2):
  // also loading while the agent set is still settling (the list key changes
  // once the agents arrive) or the first fetch has not produced data yet —
  // never render "0 of 0 revisions" for a list we have not loaded.
  const loading =
    listQ.isLoading ||
    agentsQ.isLoading ||
    (agentIds.length > 0 && listQ.data === undefined && !listQ.isError)

  const allRows: Revision[] = useMemo(() => listQ.data ?? [], [listQ.data])
  const agentRows: Revision[] = useMemo(
    () => (agentFilter === "all" ? allRows : allRows.filter((r) => r.agent_id === agentFilter)),
    [allRows, agentFilter],
  )
  const counts = useMemo<Record<RevisionTabValue, number>>(() => {
    const c = { ...EMPTY_COUNTS }
    for (const r of agentRows) c[revisionTab(r.state, r.is_live)] += 1
    return c
  }, [agentRows])
  const tab: RevisionTabValue = tabChoice ?? defaultRevisionTab(counts)
  const tabRows = useMemo(
    () => agentRows.filter((r) => revisionTab(r.state, r.is_live) === tab),
    [agentRows, tab],
  )
  const filtered: Revision[] = useMemo(
    () => (stateFilter === "all" ? tabRows : tabRows.filter((r) => r.state === stateFilter)),
    [tabRows, stateFilter],
  )
  const tabStates = REVISION_TAB_STATES[tab]

  function selectTab(next: RevisionTabValue) {
    setTabChoice(next)
    setStateFilter("all")
  }

  const colSpan = agentIds.length > 1 ? 7 : 6
  const description = governance.twoPerson
    ? "Every policy and settings change for this project. Changes that widen access need a second approver before they go live; tightening changes can apply directly."
    : "Every policy and settings change for this project, from the first proposal to what is live now."

  const changePolicyButton = (
    <Button nativeButton={false} render={<Link href={policiesHref} />} data-testid="revisions-change-policy-cta">
      <Scale className="mr-1 size-4" aria-hidden />
      Change policy
    </Button>
  )
  const pushFromCiButton = (
    <ActionGate
      action="ProjectRevisionPush"
      scope={scope}
      fallback="disabled-with-tooltip"
      tooltip="Your role does not allow pushing revisions"
    >
      <Button
        type="button"
        variant="outline"
        onClick={() => setProposeOpen(true)}
        data-testid="revisions-propose-cta"
      >
        <Terminal className="mr-1 size-4" aria-hidden />
        Push from CI
      </Button>
    </ActionGate>
  )

  // ─── No-agent empty state ─────────────────────────────────────────────────
  if (!agentId && !agentsQ.isLoading) {
    return (
      <section className="flex flex-col gap-6" data-testid="revisions-list-no-agent">
        <PageHeader icon={ENTITY_ICONS.revision} title="Revisions" description={description} />
        <EmptyState
          icon={GitPullRequest}
          variant="panel"
          title={isEndpointProject ? "No device enrolled yet" : "No agent onboarded yet"}
          description={
            isEndpointProject
              ? "Revisions belong to the device agent. Enroll a device to start recording changes."
              : "Revisions belong to the agent. Onboard an agent to start recording changes."
          }
          primaryAction={
            isEndpointProject
              ? { label: "Enroll device", href: `${basePath}/devices` }
              : { label: "Set up the agent", href: `${basePath}/agent` }
          }
        />
      </section>
    )
  }

  return (
    <section className="flex flex-col gap-6" data-testid="revisions-list-page">
      <PageHeader
        icon={ENTITY_ICONS.revision}
        title="Revisions"
        description={description}
        meta={
          <span className="text-meta text-fg-secondary">
            <span>{project.name}</span>
            <span aria-hidden> · </span>
            <span data-testid="revisions-agent-label">
              {agentIds.length > 1
                ? `${agentIds.length} agents`
                : agentId
                  ? `Agent ${agentNames[agentId] ?? agentId.slice(0, 8)}`
                  : "—"}
            </span>
          </span>
        }
        primaryAction={changePolicyButton}
        secondaryActions={pushFromCiButton}
        testId="revisions-page-header"
      />

      <div className="flex flex-wrap items-center gap-3">
        <RevisionStateTabs value={tab} onValueChange={selectTab} counts={counts} loading={loading} />
        {tabStates.length > 1 && (
          <Select value={stateFilter} onValueChange={(v) => setStateFilter(v as StateFilterValue)}>
            <SelectTrigger
              className="w-[200px]"
              data-testid="revisions-state-filter"
              aria-label="Filter revisions by state"
            >
              <SelectValue>
                {(v: unknown) =>
                  v === "all" || typeof v !== "string"
                    ? `Any ${REVISION_TAB_LABELS[tab].toLowerCase()} state`
                    : revisionStateLabel(v)}
              </SelectValue>
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">Any {REVISION_TAB_LABELS[tab].toLowerCase()} state</SelectItem>
              <SelectSeparator />
              {tabStates.map((s) => (
                <SelectItem key={s} value={s}>
                  {revisionStateLabel(s)}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        )}
        {agentIds.length > 1 && (
          <Select value={agentFilter} onValueChange={(v) => setAgentFilter(String(v))}>
            <SelectTrigger
              className="w-[240px]"
              data-testid="revisions-agent-filter"
              aria-label="Filter revisions by agent"
            >
              <SelectValue>
                {(v: unknown) =>
                  v === "all" || typeof v !== "string"
                    ? "All agents"
                    : (agentNames[v] ?? `Agent ${v.slice(0, 8)}`)}
              </SelectValue>
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All agents</SelectItem>
              {agentIds.map((id) => (
                <SelectItem key={id} value={id}>
                  {agentNames[id] ?? `Agent ${id.slice(0, 8)}`}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        )}
        <div className="flex-1" />
        <span className="text-meta text-fg-secondary" data-testid="revisions-result-count">
          {loading
            ? "Loading revisions…"
            : listQ.isError
              ? "Couldn't load revisions"
              : `${filtered.length} of ${allRows.length} revisions`}
        </span>
        <Button
          type="button"
          variant="ghost"
          size="sm"
          onClick={() => listQ.refetch()}
          disabled={listQ.isFetching}
          data-testid="revisions-refresh"
          aria-label="Refresh revisions list"
        >
          <RefreshCw className={cn("mr-1 size-3.5", listQ.isFetching && "animate-spin")} />
          Refresh
        </Button>
      </div>

      <div className="overflow-x-auto rounded-md border border-border">
        <Table data-testid="revisions-table">
          <caption className="sr-only">Revisions</caption>
          <TableHeader>
            <TableRow>
              <TableHead className="w-[56px]">#</TableHead>
              <TableHead>Revision</TableHead>
              <TableHead className="w-[160px]">State</TableHead>
              <TableHead className="w-[220px]">Impact</TableHead>
              {agentIds.length > 1 && <TableHead className="w-[170px]">Agent</TableHead>}
              <TableHead className="w-[160px]">Author</TableHead>
              <TableHead className="w-[120px]">Created</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {loading &&
              Array.from({ length: 8 }).map((_, i) => (
                <TableRow key={`skeleton-${i}`}>
                  <TableCell colSpan={colSpan}>
                    <Skeleton className="h-8 w-full" />
                  </TableCell>
                </TableRow>
              ))}

            {!loading && listQ.isError && (
              <TableRow>
                <TableCell colSpan={colSpan} className="whitespace-normal">
                  <div className="flex flex-col items-start gap-2 px-2 py-4">
                    <p className="text-body text-[var(--status-danger-fg)]">
                      Couldn&apos;t load revisions.
                      {listQ.error instanceof Error && listQ.error.message
                        ? ` ${listQ.error.message}`
                        : ""}
                    </p>
                    <Button type="button" variant="outline" size="sm" onClick={() => listQ.refetch()}>
                      Retry
                    </Button>
                  </div>
                </TableCell>
              </TableRow>
            )}

            {!loading && !listQ.isError && allRows.length === 0 && (
              <TableRow>
                <TableCell colSpan={colSpan} className="whitespace-normal">
                  <EmptyState
                    icon={GitPullRequest}
                    variant="panel"
                    title="No revisions yet"
                    description="Revisions appear when you save a policy or setting, or push from CI."
                    primaryAction={{
                      label: "Change policy",
                      href: policiesHref,
                      icon: Scale,
                      testId: "revisions-empty-change-policy",
                    }}
                    secondaryAction={{
                      label: "Push from CI",
                      onClick: () => setProposeOpen(true),
                      icon: Terminal,
                      testId: "revisions-empty-push-from-ci",
                    }}
                    testId="revisions-empty"
                  />
                </TableCell>
              </TableRow>
            )}

            {!loading && !listQ.isError && filtered.length === 0 && allRows.length > 0 && (
              <TableRow>
                <TableCell colSpan={colSpan} className="whitespace-normal">
                  {tab === "needs_approval" && stateFilter === "all" ? (
                    <EmptyState
                      variant="inline"
                      tone="success"
                      title="Nothing needs approval"
                      description="Every revision for this project has been decided."
                      testId="revisions-empty-filtered"
                    />
                  ) : (
                    <p
                      className="px-2 py-6 text-body text-fg-secondary"
                      data-testid="revisions-empty-filtered"
                    >
                      No {REVISION_TAB_LABELS[tab].toLowerCase()} revisions match this filter.
                    </p>
                  )}
                </TableCell>
              </TableRow>
            )}

            {!loading &&
              !listQ.isError &&
              filtered.map((r) => {
                const rowHref = `${basePath}/revisions/${r.revision_id}`
                const summary = revisionSummaryLine(r, agentNames)
                // A `live` row with `is_live === false` was superseded by a
                // newer live revision; the State column shows the enforced truth.
                const effectiveState =
                  r.state === "live" && r.is_live === false ? "superseded" : r.state
                return (
                  <TableRow
                    key={r.revision_id}
                    onClick={() => router.push(rowHref)}
                    className="cursor-pointer hover:bg-accent/40"
                    data-testid={`revision-row-${r.revision_id}`}
                  >
                    <TableCell className="font-mono text-meta text-fg-secondary">{r.seq}</TableCell>
                    <TableCell>
                      <div className="flex flex-col gap-0.5">
                        <span className="font-medium text-foreground">
                          {r.title || `Revision #${r.seq}`}
                        </span>
                        {/* Task J (J-3): readable posture switch line. */}
                        {/* U2 (R-5): Cedar changes get a plain summary line too. */}
                        {summary && (
                          <span
                            className="line-clamp-2 max-w-[48ch] text-meta text-fg-secondary"
                            data-testid={`revision-row-summary-${r.revision_id}`}
                            title={summary}
                          >
                            {summary}
                          </span>
                        )}
                        <PostureChangeLine
                          change={r.posture_change}
                          showChip={false}
                          testId={`revision-row-posture-change-${r.revision_id}`}
                        />
                        <code className="text-meta font-mono text-fg-tertiary">{r.revision_id}</code>
                      </div>
                    </TableCell>
                    <TableCell>
                      <StatusBadge
                        domain="revision_state"
                        value={effectiveState}
                        variant="dot"
                        size="sm"
                        testId={`state-chip-${effectiveState}`}
                      />
                    </TableCell>
                    <TableCell>
                      <div className="flex flex-col gap-1.5">
                        <div className="flex flex-wrap items-center gap-1.5">
                          {/* Task I: Cedar revisions carry the server's semantic
                              direction (widens / narrows / mixed / no effect). */}
                          {r.access_change ? (
                            <AccessChangeChip value={r.access_change} testId="revision-row-access-change" />
                          ) : (
                            <DiffClassBadge changes={r.changes} postureChange={r.posture_change} />
                          )}
                          <ChangesBar changes={r.changes} />
                        </div>
                        <QuorumCell rev={r} />
                      </div>
                    </TableCell>
                    {agentIds.length > 1 && (
                      <TableCell
                        className="text-meta text-fg-secondary"
                        data-testid="revision-row-agent"
                        title={r.agent_id}
                      >
                        {agentNames[r.agent_id] ?? `Agent ${r.agent_id.slice(0, 8)}`}
                      </TableCell>
                    )}
                    <TableCell>
                      <span
                        className="block max-w-[160px] truncate text-meta text-fg-secondary"
                        data-testid="revision-row-author"
                        title={
                          r.submitted_by_display
                            ? `${r.submitted_by_display} (${pseudonymLabel(r.submitted_by)})`
                            : r.source_system === "rollback"
                              ? "Created by a rollback"
                              : "No email on record for this operator — shown by pseudonym"
                        }
                      >
                        {r.source_system === "rollback" && !r.submitted_by_display
                          ? "Rollback"
                          : operatorLabel(r.submitted_by, r.submitted_by_display)}
                      </span>
                    </TableCell>
                    <TableCell>
                      <time
                        dateTime={r.submitted_at}
                        className="text-meta text-fg-secondary whitespace-nowrap"
                        title={timeTooltip(r.submitted_at, tzMode)}
                        data-testid="revision-row-created"
                      >
                        {fmtRelative(r.submitted_at)}
                      </time>
                    </TableCell>
                  </TableRow>
                )
              })}
          </TableBody>
        </Table>
      </div>

      {/* Counts push principals on `project.agent_id` (the principal) — the
          same agent the linked push-principals page manages, so the count
          and the edit page agree on endpoint projects too. */}
      <ApprovalRulesCard project={project} basePath={basePath} />

      <ProposeRevisionDialog
        open={proposeOpen}
        onOpenChange={setProposeOpen}
        agentId={agentId}
        projectId={projectId}
        basePath={basePath}
      />
    </section>
  )
}

/**
 * Approval line inside the Impact cell of a revision LIST row.
 *
 * U3 (R-1): labels the approval flow that actually ran
 * (`quorum.approval_path`) — a live tightening change applied without a
 * second approver reads "Tightening", never a pending "0/1". The recorded
 * approver count stays visible as the accountability signal (F-23).
 */
function QuorumCell({ rev }: { rev: Revision }) {
  const path = effectiveApprovalPath(rev)
  const copy = approvalPathCopy(rev)
  const approverCount = rev.approvers?.length ?? 0
  const intent =
    copy.tone === "met"
      ? "ok"
      : copy.tone === "pending"
        ? "pending"
        : copy.tone === "rejected"
          ? "danger"
          : "neutral"
  return (
    <span
      className="inline-flex flex-wrap items-center gap-1.5 text-meta tabular-nums"
      data-testid="revision-quorum-cell"
      data-approval-path={path}
      title={copy.detail}
    >
      {path !== "self_approved" && (
        <StatusBadge intent={intent} label={copy.label} variant="soft" size="sm" icon={null} />
      )}
      {approverCount > 0 && path !== "self_approved" && (
        <span
          className="text-fg-secondary"
          title={`${approverCount} distinct approver${approverCount === 1 ? "" : "s"}`}
        >
          {approverCount} signed
        </span>
      )}
      {path === "self_approved" && <SelfApprovedBadge testId="revision-row-self-approved" />}
    </span>
  )
}

"use client"

/**
 * Project Approvals (tool calls) — UX overhaul W3-T6 (UX-39 / UX-31 / UX-23).
 *
 * Tool calls a policy is holding for a human decision, as name-led
 * `ApprovalRequestCard`s with a live countdown. The empty state is honest:
 * when the Approvals add-on is off or no policy in the project requires
 * approval it says so and offers the setup path, instead of "all resolved".
 *
 * The queue stays live through the project-scoped SSE stream (`useHitlSse`)
 * with a 60s poll as backstop. A decision invalidates `hitlKeys.root`, which
 * is a prefix of both this list and the inline-queue widget.
 */

import { useMemo } from "react"
import { useMutation, useQueries, useQuery, useQueryClient } from "@tanstack/react-query"
import { toast } from "sonner"

import { PageHeader } from "@/components/page-header"
import { PageSkeleton } from "@/components/page-skeleton"
import { StatusBadge } from "@/components/ui/status-badge"
import { ErrorState } from "@/components/error-state"
import { Pagination, usePagination } from "@/components/pagination"
import { ApprovalRequestCard } from "@/components/approvals/approval-request-card"
import {
  ApprovalsEmptyState,
  approvalsConfigured,
  policyRequiresApproval,
  type ApprovalsSetupState,
} from "@/components/approvals/approvals-empty-state"
import { AddonOffBanner } from "@/components/addon-off-banner"
import { HITL_ADDON_ID, isHitlAddonEnabled } from "@/components/agent/hitl-capability-badge"
import { api } from "@/lib/api"
import { hitlKeys } from "@/lib/query-keys"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import type { HitlRequest } from "@/lib/types"
import { useProjectContext } from "@/contexts/project-context"
import { useHitlSse } from "@/hooks/use-hitl-sse"
import { useEffectiveActions } from "@/hooks/use-effective-actions"
import { useProjectAgentNames } from "@/hooks/use-project-agent-names"

/** Agent policy files are `<agent-uuid>.cedar` (same filter as the Policies
 *  page's `UUID_CEDAR_RE`); global / non-agent files have no `getForAgent`
 *  text and must not take up fetch slots. */
const UUID_CEDAR_RE = /^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.cedar$/
/** Upper bound on per-agent policy fetches for the setup check. Past it the
 *  scan is reported as uncertain rather than concluding "no rule". */
const MAX_POLICY_TEXT_FETCHES = 20

function HitlCards({
  requests,
  agentNames,
  policiesHref,
  canDecide,
  onDecide,
}: {
  requests: HitlRequest[]
  agentNames: Record<string, string>
  policiesHref: string
  canDecide: boolean
  onDecide: (request: HitlRequest, approved: boolean) => Promise<unknown>
}) {
  return (
    <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3" data-testid="hitl-pending-grid">
      {requests.map((r) => (
        <ApprovalRequestCard
          key={r.request_id}
          request={r}
          agentName={agentNames[r.agent_id]}
          policiesHref={policiesHref}
          canDecide={canDecide}
          decideHint="Operator role required to approve or deny."
          onDecide={(approved) => onDecide(r, approved)}
        />
      ))}
    </div>
  )
}

function HitlPageInner() {
  const { project, effectiveAddons } = useProjectContext()
  const qc = useQueryClient()
  const wsId = project.workspace_id
  const pId = project.project_id
  const base = `/workspaces/${wsId}/projects/${pId}`

  // Live queue updates (DATA-5): the backend only exposes the project-scoped
  // stream, routed through the canonical hook that owns reconnect/backoff.
  useHitlSse({ workspaceId: wsId, projectId: pId })

  // Approve/deny need the approve-class action the decide route checks
  // (`ProjectRevisionApprove`); viewers see the queue read-only. While the
  // actions load, buttons stay hidden rather than flashing in.
  const { actions: projectActions } = useEffectiveActions({ kind: "project", id: pId })
  const canDecide = projectActions?.has("ProjectRevisionApprove") ?? false

  const { data, isLoading, isError, refetch } = useQuery({
    queryKey: hitlKeys.list(wsId, pId),
    queryFn: () => api.hitl.list(wsId, pId),
    refetchInterval: 60_000,
  })

  const agentNames = useProjectAgentNames(wsId, pId)

  // Setup signal for the empty state: add-on on AND some policy text in the
  // project carries `require_hitl`. Shares the Policies page's cache keys.
  const addonEnabled = isHitlAddonEnabled(effectiveAddons)
  const policiesList = useQuery({
    queryKey: ["project", pId, "policies-list"],
    queryFn: () => api.policies.list(wsId, pId),
    staleTime: 30_000,
  })
  const allPolicyAgentIds = useMemo(
    () =>
      (policiesList.data?.policies ?? [])
        .map((p) => UUID_CEDAR_RE.exec(p.name)?.[1] ?? null)
        .filter((id): id is string => id != null)
        .sort(),
    [policiesList.data],
  )
  const policyAgentIds = useMemo(
    () => allPolicyAgentIds.slice(0, MAX_POLICY_TEXT_FETCHES),
    [allPolicyAgentIds],
  )
  const policyListTruncated = allPolicyAgentIds.length > MAX_POLICY_TEXT_FETCHES
  const policyTexts = useQueries({
    queries: policyAgentIds.map((agentId) => ({
      queryKey: ["project", pId, "policy", agentId],
      queryFn: () => api.policies.getForAgent(agentId),
      staleTime: 30_000,
      retry: false,
    })),
  })
  const hasApprovalRule = policyTexts.some((q) => policyRequiresApproval(q.data?.policy))
  // A failed list, any failed policy fetch (retry: false) or a truncated
  // list means a negative scan proves nothing — never say "no rule" then.
  const ruleCheckUncertain =
    !hasApprovalRule &&
    (policiesList.isError || policyListTruncated || policyTexts.some((q) => q.isError))
  const setupKnown = !policiesList.isLoading && policyTexts.every((q) => !q.isLoading)
  const setup: ApprovalsSetupState = {
    addonEnabled,
    hasApprovalRule,
    ruleCheckUncertain,
    builderHref: `${base}/policies/builder?requireApproval=1`,
    addonsHref: `${base}/integrations`,
  }

  const decide = useMutation({
    mutationFn: ({ request, approved }: { request: HitlRequest; approved: boolean }) =>
      api.hitl.decide(wsId, pId, request.request_id, approved),
    onSuccess: (_d, { approved }) => {
      toast.success(approved ? "Request approved" : "Request denied")
      void qc.invalidateQueries({ queryKey: hitlKeys.root(wsId, pId) })
    },
    onError: (e: Error) => toast.error(e.message),
  })

  const pending = useMemo(
    () => (data?.requests ?? []).filter((r: HitlRequest) => r.status === "pending"),
    [data],
  )
  const pagination = usePagination({ defaultPageSize: 12 })
  const pagedPending = pagination.paginate(pending)

  // Never pair a green "clear" with "nothing requires approval yet" (UX-23):
  // an unconfigured queue is neutral, not healthy. No badge at all while
  // loading or when the queue failed to load — `pending` is a `[]` fallback
  // then, and a badge next to the ErrorState would contradict it.
  const configured = approvalsConfigured(setup)
  const status =
    isLoading || isError || (pending.length === 0 && !setupKnown) ? null : pending.length > 0 ? (
      <StatusBadge intent="warn" label={`${pending.length} waiting`} />
    ) : configured ? (
      <StatusBadge intent="ok" variant="dot" label="Queue clear" />
    ) : ruleCheckUncertain && addonEnabled ? (
      <StatusBadge intent="neutral" variant="dot" label="Nothing waiting" />
    ) : (
      <StatusBadge intent="neutral" variant="dot" label="Not set up" />
    )

  return (
    <div className="flex flex-col gap-6" data-testid="project-approvals-page">
      {/* W6-T9 — the sidebar locks Approvals while its add-on is off; a direct
          visit keeps the page but says so up front, with the way to turn it on. */}
      <AddonOffBanner
        addon={HITL_ADDON_ID}
        label="Approvals"
        effectiveAddons={effectiveAddons}
        enableHref={setup.addonsHref}
        testId="approvals-addon-off-banner"
      />
      <PageHeader
        icon={ENTITY_ICONS.approval}
        title="Approvals"
        status={status}
        description="Tool calls your policies hold for a human decision."
        testId="project-approvals-header"
      />

      {isLoading ? (
        <PageSkeleton variant="content" testId="project-approvals-loading" />
      ) : isError ? (
        <ErrorState
          title="Couldn't load approvals"
          description="The approval queue didn't load. Try again in a moment."
          onRetry={() => void refetch()}
        />
      ) : pending.length ? (
        <>
          <HitlCards
            requests={pagedPending}
            agentNames={agentNames}
            policiesHref={`${base}/policies`}
            canDecide={canDecide}
            onDecide={(request, approved) => decide.mutateAsync({ request, approved })}
          />
          <Pagination
            page={pagination.page}
            pageSize={pagination.pageSize}
            totalItems={pending.length}
            onPageChange={pagination.setPage}
            onPageSizeChange={pagination.setPageSize}
            labelSingular="request"
            labelPlural="requests"
            className="bg-transparent border-t-0 px-0"
          />
        </>
      ) : setupKnown ? (
        <ApprovalsEmptyState setup={setup} />
      ) : (
        <PageSkeleton variant="content" testId="project-approvals-setup-loading" />
      )}
    </div>
  )
}

export default function HitlPage() {
  // Every project is created with its agent atomically, so there is no
  // "agent not onboarded" guard here.
  return <HitlPageInner />
}

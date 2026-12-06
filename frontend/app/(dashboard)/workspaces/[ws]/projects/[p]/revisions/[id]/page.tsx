/**
 * Revision detail page.
 *
 * Project-scoped detail page for one `agent_revisions` row. The only
 * place in the dashboard where state transitions fire: sign-and-approve,
 * apply, reject, roll back.
 *
 * Wired against the action vocabulary (`ProjectRevisionRead` /
 * `ProjectRevisionApprove` / `ProjectRevisionApply`), with a fallback to
 * `ProjectRevisionPush` where the backend cascade does not yet grant
 * those at every reachable scope (Approver signs, Operator applies).
 *
 * W4-T5 (UX-43/13/14): one page with three tabs, driven by `?tab=`:
 *   - summary (default): what changes, who must act, is it safe;
 *   - diff: block-level before/after (`RevisionDiffPanel`, embedded);
 *   - sign: the signing ceremony (`RevisionApprovePanel`, embedded).
 * The URL is the single source of truth for the active tab, so `Link`s to
 * `?tab=diff` / `?tab=sign` and the tab strip both work. Reject and
 * Roll back go through `ConfirmActionDialog` with a required reason.
 *
 * Optimistic mutation patterns:
 *   - approve: bumps `quorum.have` and flips state to `approved` when
 *     `have >= need`.
 *   - apply:   flips this row to `live`; in the list cache, demotes the
 *     previous live row to `superseded`.
 *   - reject:  flips this row to `rejected` (will roll back if the
 *     backend stub returns 501 — see api.ts:revisions.reject).
 *   - rollback: no optimistic write (server-side cascade is non-trivial;
 *     `onSettled` re-fetch is authoritative).
 *
 * Client Component on purpose — BFF HMAC requires browser-side fetch.
 */
"use client"

import { use, useCallback, useState } from "react"
import Link from "next/link"
import { usePathname, useRouter, useSearchParams } from "next/navigation"
import {
  useQuery,
  useMutation,
  useQueryClient,
} from "@tanstack/react-query"
import { toast } from "sonner"
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  CircleDashed,
  Clock,
  Fingerprint,
  FlaskConical,
  GitBranch,
  ShieldCheck,
} from "lucide-react"

import { api } from "@/lib/api"
import { Button, buttonVariants } from "@/components/ui/button"
import { Card, CardContent } from "@/components/ui/card"
import { Skeleton } from "@/components/ui/skeleton"
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { PageHeader } from "@/components/page-header"
import { ConfirmActionDialog } from "@/components/confirm-action-dialog"
import { RevisionDiffPanel } from "@/components/revision-diff-panel"
import { RevisionApprovePanel } from "@/components/revision-approve-panel"
import { useProjectContext } from "@/contexts/project-context"
import { useEffectiveActions } from "@/hooks/use-effective-actions"
import { useAuth } from "@/hooks/use-auth"
import {
  PROPOSER_BLOCKED_REASON,
  isMyPseudonym,
  whoCanApprove,
} from "@/lib/revision-proposer"
import type { Action } from "@/lib/actions"
import { AccessDeniedPanel } from "@/components/access-denied-panel"
import { StateChip } from "@/components/revisions/state-chip"
import { LifecycleRail } from "@/components/revisions/lifecycle-rail"
import { QuorumPanel } from "@/components/revisions/quorum-panel"
import { ChangesSummaryPanel } from "@/components/revisions/changes-summary-panel"
import { DetailsCard } from "@/components/revisions/details-card"
import { SignApproveDialog } from "@/components/revisions/sign-approve-dialog"
import { CedarReviewCard } from "@/components/revisions/cedar-review-card"
import { PostureChangeLine } from "@/components/revisions/posture-change-line"
import { LiveOnDevicesPanel, shouldShowLiveOnDevices } from "@/components/revisions/live-on-devices-panel"
import { AccessChangeChip } from "@/components/revisions/access-change-chip"
import { operatorLabel, pseudonymLabel } from "@/components/revisions/approval-path"
import type {
  Revision,
  RollbackResponse,
} from "@/lib/types"
import { cn } from "@/lib/utils"

type RouteParams = { ws: string; p: string; id: string }

const TABS = ["summary", "diff", "sign"] as const
type DetailTab = (typeof TABS)[number]
const DEFAULT_TAB: DetailTab = "summary"

function isTab(value: string | null | undefined): value is DetailTab {
  return value != null && (TABS as readonly string[]).includes(value)
}

interface MutationContextApply {
  prevDetail?: Revision
  prevList?: Revision[]
}

export default function RevisionDetailPage({
  params,
}: {
  params: Promise<RouteParams>
}) {
  const { ws, p, id } = use(params)
  const { project } = useProjectContext()
  const { user } = useAuth()
  const queryClient = useQueryClient()
  const router = useRouter()
  const pathname = usePathname()
  const searchParams = useSearchParams()
  // The URL is the one source of truth for the active tab (`?tab=`), so
  // in-page links to `?tab=diff` / `?tab=sign` and the strip stay in sync.
  const tabParam = searchParams?.get("tab") ?? null
  const tab: DetailTab = isTab(tabParam) ? tabParam : DEFAULT_TAB
  const basePath =
    pathname || `/workspaces/${ws}/projects/${p}/revisions/${id}`
  const hrefForTab = useCallback(
    (next: DetailTab) =>
      next === DEFAULT_TAB ? basePath : `${basePath}?tab=${next}`,
    [basePath],
  )
  const onTabChange = useCallback(
    (value: string) => {
      if (!isTab(value) || value === tab) return
      router.replace(hrefForTab(value), { scroll: false })
    },
    [hrefForTab, router, tab],
  )
  const [signOpen, setSignOpen] = useState(false)
  const [rejectOpen, setRejectOpen] = useState(false)
  const [rollbackOpen, setRollbackOpen] = useState(false)
  // Task I: the dialog either records an approval or approves AND applies.
  const [signMode, setSignMode] = useState<"approve" | "approve-and-apply">(
    "approve",
  )
  const [emergencyOpen, setEmergencyOpen] = useState(false)
  const [emergencyReason, setEmergencyReason] = useState("")

  const detailKey = ["revision", ws, p, id]
  const listKey = ["revisions", ws, p]

  const detailQ = useQuery<Revision>({
    queryKey: detailKey,
    queryFn: () => api.revisions.get(ws, p, id),
    retry: false,
  })

  const effective = useEffectiveActions({
    kind: "project",
    id: project.project_id,
  })
  const allowed = effective.actions
  const can = (action: Action): boolean => !!allowed?.has(action)
  // Emergency rollback is Owner-only. `useEffectiveActions` echoes the
  // backend's PascalCase role string (e.g. `WorkspaceOwner`, `TenantOwner`)
  // — there is no `ProjectOwner` role today (project membership tops out at
  // `ProjectAdmin`), so an Owner at the project scope is always a cascaded
  // workspace/tenant Owner. Match `*Owner` suffix exactly; admins/editors
  // are explicitly excluded.
  const isOwner = !!effective.role && /Owner$/.test(effective.role)
  // Accept the fine-grained action, falling back to the coarse push action.
  const canRead = can("ProjectRevisionRead") || can("ProjectRevisionPush")
  const canApprove =
    can("ProjectRevisionApprove") || can("ProjectRevisionPush")
  const canApply = can("ProjectRevisionApply") || can("ProjectRevisionPush")
  const canReject =
    can("ProjectRevisionReject") || can("ProjectRevisionPush")
  const canRollback =
    can("ProjectRevisionRollback") || can("ProjectRevisionPush")
  // N25: separation of duties — the proposer may not approve their own
  // revision. `submitted_by` is an actor pseudonym; we only know it is OURS
  // when this browser learned it (see `lib/revision-proposer.ts`), so this
  // is a pre-emptive courtesy — the server check stays authoritative.
  // U3 (R-6): the server now resolves the proposer's email (same tenant
  // only), which makes this exact when present; the learned-pseudonym
  // fallback still covers rows without one.
  const proposerEmail = detailQ.data?.submitted_by_display?.trim().toLowerCase()
  const isProposer =
    (!!proposerEmail && !!user?.email && proposerEmail === user.email.trim().toLowerCase()) ||
    isMyPseudonym(user?.email, detailQ.data?.submitted_by)
  const proposerBlockedReason = isProposer ? PROPOSER_BLOCKED_REASON : null
  const approverHint = whoCanApprove(project.approval_threshold_role)

  // The approve ceremony (canonical-bytes fetch → POST /approve, inline
  // error mapping) is owned by `SignApproveDialog`. The dialog closes itself
  // and reports success via `onApproved`, where we surface the toast and let
  // its own query invalidation advance the revision row to `approved`.
  const applyM = useMutation<unknown, Error, void, MutationContextApply>({
    mutationFn: () => api.revisions.apply(ws, p, id),
    onMutate: async () => {
      await queryClient.cancelQueries({ queryKey: detailKey })
      await queryClient.cancelQueries({ queryKey: listKey })
      const prevDetail = queryClient.getQueryData<Revision>(detailKey)
      const prevList = queryClient.getQueryData<Revision[]>(listKey)
      if (prevDetail) {
        queryClient.setQueryData<Revision>(detailKey, {
          ...prevDetail,
          state: "live",
          is_live: true,
        })
      }
      if (prevList) {
        const next = prevList.map((r): Revision => {
          if (r.revision_id === id) {
            return { ...r, state: "live", is_live: true }
          }
          if (r.is_live) {
            return { ...r, state: "superseded", is_live: false }
          }
          return r
        })
        queryClient.setQueryData<Revision[]>(listKey, next)
      }
      return { prevDetail, prevList }
    },
    onError: (err, _vars, ctx) => {
      if (ctx?.prevDetail) queryClient.setQueryData(detailKey, ctx.prevDetail)
      if (ctx?.prevList) queryClient.setQueryData(listKey, ctx.prevList)
      toast.error(err.message || "Apply failed")
    },
    onSuccess: () => {
      toast.success("Revision applied")
    },
    onSettled: () => {
      void queryClient.invalidateQueries({ queryKey: detailKey })
      void queryClient.invalidateQueries({ queryKey: listKey })
    },
  })

  // F-21: advance a `validating` revision via the simulate/dry-run endpoint.
  // On success the backend flips the row to `awaiting_approval` (or surfaces
  // validation issues). No optimistic write — the state transition is
  // server-authoritative and `onSettled` re-fetches.
  const simulateM = useMutation<
    import("@/lib/types").RevisionSimulationReport,
    Error,
    void
  >({
    mutationFn: () => api.revisions.simulate(ws, p, id),
    onError: (err) => toast.error(err.message || "Simulate failed"),
    onSuccess: (report) => {
      if (report.validation_issues.length > 0) {
        toast.warning(
          `Validation found ${report.validation_issues.length} issue${
            report.validation_issues.length === 1 ? "" : "s"
          }`,
        )
      } else {
        toast.success("Validated — ready for approval")
      }
    },
    onSettled: () => {
      void queryClient.invalidateQueries({ queryKey: detailKey })
      void queryClient.invalidateQueries({ queryKey: listKey })
    },
  })

  // UX-13: Reject and Roll back are confirmed in `ConfirmActionDialog` with
  // a required reason (recorded with the action). The dialog awaits
  // `mutateAsync`, shows a failure inline and only closes on success — so
  // no error toast here.
  const rejectM = useMutation<unknown, Error, string>({
    mutationFn: (reason) => api.revisions.reject(ws, p, id, { reason }),
    onSuccess: () => toast.success("Revision rejected"),
    onSettled: () => {
      void queryClient.invalidateQueries({ queryKey: detailKey })
      void queryClient.invalidateQueries({ queryKey: listKey })
    },
  })

  // POLR-1: rollback is revert-as-forward — the server creates a NEW
  // revert-revision (state → live) and returns its `new_revision_id`. Surface
  // it and navigate to the freshly-created revert row so the operator lands on
  // what is now live, not the demoted revision they rolled back from.
  const rollbackM = useMutation<RollbackResponse, Error, string>({
    mutationFn: (reason) => api.revisions.rollback(ws, p, id, reason),
    onSuccess: (resp) => {
      const shortSeq = resp.new_revision_id.slice(0, 8)
      toast.success(`Rolled back · Revision #${shortSeq} created`)
      router.push(
        `/workspaces/${ws}/projects/${p}/revisions/${resp.new_revision_id}`,
      )
    },
    onSettled: () => {
      void queryClient.invalidateQueries({ queryKey: detailKey })
      void queryClient.invalidateQueries({ queryKey: listKey })
    },
  })

  // Z53: Owner-only emergency rollback. Server creates a new revert-revision
  // (state → live) and demotes this row to a terminal `emergency_rolled_back`
  // (or equivalent) — `onSettled` re-invalidates so the cache catches up.
  const emergencyRollbackM = useMutation<RollbackResponse, Error, string>({
    mutationFn: (reason) => api.revisions.emergencyRollback(ws, p, id, reason),
    onSuccess: (resp) => {
      const shortSeq = resp.new_revision_id.slice(0, 8)
      toast.success(`Rolled back · Revision #${shortSeq} created`)
      setEmergencyOpen(false)
      setEmergencyReason("")
      router.push(
        `/workspaces/${ws}/projects/${p}/revisions/${resp.new_revision_id}`,
      )
    },
    onError: (err) => {
      toast.error(err.message || "Emergency rollback failed")
    },
    onSettled: () => {
      void queryClient.invalidateQueries({ queryKey: detailKey })
      void queryClient.invalidateQueries({ queryKey: listKey })
    },
  })

  // ── render branches ───────────────────────────────────────────────────
  if (detailQ.isLoading || allowed === undefined) {
    return <RevisionDetailSkeleton />
  }

  if (allowed && !canRead) {
    return (
      <AccessDeniedPanel
        reason="Your role does not allow viewing this revision."
        scopeLabel={`Project: ${project.name}`}
      />
    )
  }

  if (detailQ.isError || !detailQ.data) {
    const msg = detailQ.error instanceof Error ? detailQ.error.message : ""
    const is404 = /404|not\s*found/i.test(msg)
    return (
      <div
        className="space-y-3"
        data-testid="revision-detail-error"
      >
        <h1 className="text-lg font-medium">
          {is404 ? "Revision not found" : "Failed to load revision"}
        </h1>
        <p className="text-sm text-muted-foreground">
          {is404
            ? "This revision id does not exist or you do not have access to it."
            : msg || "An unexpected error occurred."}
        </p>
        <Link
          href={`/workspaces/${ws}/projects/${p}/revisions`}
          className={cn(buttonVariants({ variant: "outline", size: "sm" }))}
        >
          <ArrowLeft className="size-3.5" />
          Back to revisions
        </Link>
      </div>
    )
  }

  const rev = detailQ.data
  const diffHref = hrefForTab("diff")
  const approveHref = hrefForTab("sign")
  const parentHref = rev.parent_revision_id
    ? `/workspaces/${ws}/projects/${p}/revisions/${rev.parent_revision_id}`
    : null
  // Use the wire truth only. The backend now folds in the real two-person
  // gate and never reports `met:true` for a revision that still needs a
  // distinct approver, so a vacuous `have>=need` (which lets need=0 pass)
  // would re-introduce the very governance lie this fix removes.
  const quorumMet = rev.quorum.met
  // W5-T8: the server's approve-and-apply hint is the one source of truth for
  // "this caller's approval completes the quorum" — for the proposer it is
  // set only when the gated low-risk self-approval passes. Every proposer
  // block (row, Signature-tab panel, sign dialog) keys off this one flag.
  const selfApprovable = !!rev.approve_and_apply?.available
  const submittedDate = formatDate(rev.submitted_at)
  const stateChangedDate = formatDate(rev.state_changed_at)

  const nextStep = nextStepFor(rev, approverHint, stateChangedDate, isProposer && selfApprovable)

  const proposerLine = (
    <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-meta text-fg-secondary">
      <span>
        Proposed by{" "}
        <strong
          className="font-medium text-foreground"
          data-testid="revision-detail-proposer"
          title={rev.submitted_by_display ? pseudonymLabel(rev.submitted_by) : undefined}
        >
          {rev.source_system === "rollback" && !rev.submitted_by_display
            ? "a rollback"
            : operatorLabel(rev.submitted_by, rev.submitted_by_display)}
        </strong>
      </span>
      <span aria-hidden>·</span>
      <code className="font-mono text-meta text-fg-secondary">
        {rev.revision_id.slice(0, 12)}…
      </code>
      <span aria-hidden>·</span>
      <span>{submittedDate}</span>
      {parentHref && (
        <>
          <span aria-hidden>·</span>
          <span>
            based on{" "}
            <Link href={parentHref} className="hover:underline">
              #{rev.parent_revision_id?.slice(0, 8)}
            </Link>
          </span>
        </>
      )}
    </div>
  )

  const tabStrip = (
    <Tabs value={tab} onValueChange={onTabChange}>
      <TabsList variant="line" aria-label="Revision views">
        <TabsTrigger value="summary" data-testid="revision-tab-summary">
          Summary
        </TabsTrigger>
        <TabsTrigger value="diff" data-testid="revision-tab-diff">
          <GitBranch />
          Diff
        </TabsTrigger>
        <TabsTrigger value="sign" data-testid="revision-tab-sign">
          <Fingerprint />
          Signature
        </TabsTrigger>
      </TabsList>
    </Tabs>
  )

  return (
    <section
      data-testid="revision-detail-page"
      data-tab={tab}
      className="space-y-6"
    >
      <PageHeader
        testId="revision-detail-hero"
        eyebrow={`Revision #${rev.seq}`}
        title={rev.title || `Revision ${rev.revision_id.slice(0, 8)}`}
        status={
          <span className="flex flex-wrap items-center gap-2">
            <StateChip state={rev.state} size="lg" isLive={rev.is_live} />
            <AccessChangeChip value={rev.access_change} />
          </span>
        }
        meta={proposerLine}
        tabs={tabStrip}
      />

      {/* Action row — the only place state transitions fire. */}
      <div
        data-testid="revision-action-row"
        className="flex flex-wrap items-center gap-2"
      >
        <ActionRow
          rev={rev}
          tab={tab}
          quorumMet={quorumMet}
          canApprove={canApprove}
          proposerBlockedReason={proposerBlockedReason}
          approverHint={approverHint}
          canApply={canApply}
          canReject={canReject}
          canRollback={canRollback}
          canSimulate={canRead}
          isApproving={false}
          isApplying={applyM.isPending}
          isRejecting={rejectM.isPending}
          isRollingBack={rollbackM.isPending}
          isSimulating={simulateM.isPending}
          onOpenSign={() => {
            setSignMode("approve")
            setSignOpen(true)
          }}
          approveAndApplyAvailable={selfApprovable}
          onOpenApproveAndApply={() => {
            setSignMode("approve-and-apply")
            setSignOpen(true)
          }}
          onSimulate={() => simulateM.mutate()}
          onApply={() => applyM.mutate()}
          onReject={() => setRejectOpen(true)}
          onRollback={() => setRollbackOpen(true)}
          diffHref={diffHref}
          approveHref={approveHref}
          stateChangedDate={stateChangedDate}
        />
        {/* Z53: Owner-only emergency rollback. Visible on revisions that
            have already been applied or are currently live (and the
            `rolling_out` interim state if/when it lands on the wire). */}
        {isOwner &&
          (rev.state === "applied" ||
            rev.state === "live" ||
            (rev.state as string) === "rolling_out") && (
            <Button
              variant="destructive"
              size="sm"
              onClick={() => setEmergencyOpen(true)}
              disabled={emergencyRollbackM.isPending}
              data-testid="revision-action-emergency-rollback"
            >
              <AlertTriangle className="size-4" />
              Emergency rollback
            </Button>
          )}
      </div>

      {tab === "summary" && (
        <div
          role="tabpanel"
          data-testid="revision-tabpanel-summary"
          className="space-y-6"
        >
          {/* Who must act — one line, state-driven. */}
          <p
            data-testid="revision-next-step"
            data-kind={nextStep.kind}
            className={cn(
              "flex items-center gap-2 text-body",
              nextStep.kind === "waiting"
                ? "text-[var(--status-warn-fg)]"
                : nextStep.kind === "done"
                  ? "text-[var(--status-ok-fg)]"
                  : "text-fg-secondary",
            )}
          >
            {nextStep.kind === "waiting" ? (
              <Clock className="size-4 shrink-0" aria-hidden />
            ) : nextStep.kind === "done" ? (
              <CheckCircle2 className="size-4 shrink-0" aria-hidden />
            ) : (
              <CircleDashed className="size-4 shrink-0" aria-hidden />
            )}
            <span>{nextStep.text}</span>
          </p>

          {/* Task I: what the change does — semantic summary first, then the
              unified Cedar diff (CedarPolicy revisions only). */}
          {rev.access_change != null && !rev.posture_change && (
            <CedarReviewCard wsId={ws} projectId={p} revisionId={id} />
          )}

          {/* Task J (J-3): a governance-posture switch — one readable line plus
              its direction (Observe widens, Enforce narrows). */}
          {rev.posture_change && (
            <Card className="bg-card" data-testid="revision-posture-card">
              <CardContent className="py-4">
                <PostureChangeLine change={rev.posture_change} />
              </CardContent>
            </Card>
          )}

          {/* Lifecycle rail */}
          <Card className="bg-card">
            <CardContent className="py-6">
              <LifecycleRail state={rev.state} proposedVia={rev.proposed_via} />
            </CardContent>
          </Card>

          {/* Detail grid */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="lg:col-span-2 space-y-6">
              <ChangesSummaryPanel rev={rev} diffHref={diffHref} />
            </div>
            <div className="space-y-6">
              {shouldShowLiveOnDevices(rev) && (
                <LiveOnDevicesPanel
                  wsId={ws}
                  projectId={p}
                  revisionId={id}
                  rev={rev}
                />
              )}
              <QuorumPanel rev={rev} selfApprovable={isProposer && selfApprovable} />
              <DetailsCard rev={rev} parentHref={parentHref} />
            </div>
          </div>
        </div>
      )}

      {tab === "diff" && (
        <div role="tabpanel" data-testid="revision-tabpanel-diff">
          <RevisionDiffPanel wsId={ws} projectId={p} revisionId={id} embedded />
        </div>
      )}

      {tab === "sign" && (
        <div role="tabpanel" data-testid="revision-tabpanel-sign">
          {/* W4P-T5: the proposer can't sign their own revision — the panel
              disables Sign & approve up front instead of failing after the
              ceremony. The who-can-sign hint lives on the action row's
              proposer-blocked line, which shows on every tab.
              Exception (same as SignApproveDialog below): when the server
              says approve-and-apply is available, it has already proved this
              caller's approval completes the quorum — for the proposer that
              is the gated self-approval, which the plain POST /approve also
              accepts — so the panel is not blocked then. */}
          <RevisionApprovePanel
            wsId={ws}
            projectId={p}
            revisionId={id}
            embedded
            blockedReason={selfApprovable ? null : proposerBlockedReason}
          />
        </div>
      )}

      {/* UX-13: Reject — terminal, so it asks first and records why. */}
      <ConfirmActionDialog
        open={rejectOpen}
        onOpenChange={setRejectOpen}
        title={`Reject revision #${rev.seq}?`}
        consequence={[
          "This revision is closed for good; it can't be approved or applied later.",
          "The policy that is live today stays in place.",
        ]}
        confirmLabel="Reject revision"
        tone="danger"
        requireReason={{ placeholder: "Why is this change being rejected? Shown to the proposer and kept in the audit log." }}
        applies="now"
        pending={rejectM.isPending}
        onConfirm={(reason) => rejectM.mutateAsync(reason ?? "")}
        testId="revision-reject-dialog"
      />

      {/* UX-13: Roll back — mirrors Emergency rollback: reason required. */}
      <ConfirmActionDialog
        open={rollbackOpen}
        onOpenChange={setRollbackOpen}
        title={`Roll back revision #${rev.seq}?`}
        consequence={[
          "The previous live revision is restored as a new revision and goes live right away.",
          "Nothing is deleted — this revision stays in the history as rolled back.",
        ]}
        confirmLabel="Roll back"
        tone="danger"
        requireReason={{ placeholder: "Why are you rolling this back? Kept in the audit log." }}
        applies="now"
        pending={rollbackM.isPending}
        onConfirm={(reason) => rollbackM.mutateAsync(reason ?? "")}
        testId="revision-rollback-dialog"
      />

      <SignApproveDialog
        open={signOpen}
        onOpenChange={setSignOpen}
        wsId={ws}
        projectId={p}
        revisionId={id}
        seq={rev.seq}
        // Task I / W5-T8: when the server says approve-and-apply is
        // available it already proved this caller's approval completes the
        // quorum (for the proposer: the gated self-approval, which the plain
        // POST /approve also runs) — no proposer block in EITHER mode, so the
        // plain-approve dialog matches the Signature-tab panel.
        blockedReason={selfApprovable ? null : proposerBlockedReason}
        blockedHint={selfApprovable || !proposerBlockedReason ? null : approverHint}
        mode={signMode}
        onApproveAndApply={(outcome) => {
          void queryClient.invalidateQueries({ queryKey: detailKey })
          void queryClient.invalidateQueries({ queryKey: listKey })
          if (outcome.kind === "applied") {
            toast.success(
              outcome.response.self_approved
                ? "Self-approved and applied"
                : "Approved and applied",
            )
          } else {
            toast.error(
              `Approved but not applied (${outcome.error.replace(/_/g, " ")}). Open the revision to see why.`,
            )
          }
        }}
        onApproved={() => {
          toast.success("Approval recorded")
          void queryClient.invalidateQueries({ queryKey: detailKey })
          void queryClient.invalidateQueries({ queryKey: listKey })
        }}
      />

      {/* Z53: Emergency rollback confirmation. Reason is mandatory — it's
          forwarded to the audit row so the operator's "why" is recoverable
          in any future post-mortem. */}
      <AlertDialog
        open={emergencyOpen}
        onOpenChange={(o) => {
          if (emergencyRollbackM.isPending) return
          setEmergencyOpen(o)
          if (!o) setEmergencyReason("")
        }}
      >
        <AlertDialogContent data-testid="emergency-rollback-dialog">
          <AlertDialogHeader>
            <AlertDialogTitle>
              Emergency rollback Revision #{rev.seq}
            </AlertDialogTitle>
            <AlertDialogDescription>
              This will atomically revert the agent to the previous live
              revision. Audit-logged. Cannot be undone except by another
              revision.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <div className="space-y-2">
            <Label htmlFor="emergency-rollback-reason">Reason</Label>
            <Input
              id="emergency-rollback-reason"
              data-testid="emergency-rollback-reason-input"
              value={emergencyReason}
              onChange={(e) => setEmergencyReason(e.target.value)}
              placeholder="Why is this rollback necessary?"
              disabled={emergencyRollbackM.isPending}
              autoFocus
            />
          </div>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={emergencyRollbackM.isPending}>
              Cancel
            </AlertDialogCancel>
            <AlertDialogAction
              data-testid="emergency-rollback-confirm"
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
              disabled={
                emergencyReason.trim().length === 0 ||
                emergencyRollbackM.isPending
              }
              onClick={(e) => {
                // Prevent base-ui from auto-closing the dialog before the
                // mutation settles; we close explicitly in onSuccess.
                e.preventDefault()
                emergencyRollbackM.mutate(emergencyReason.trim())
              }}
            >
              {emergencyRollbackM.isPending ? "Rolling back…" : "Roll back"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

    </section>
  )
}

// ── Action row component ────────────────────────────────────────────────────

interface ActionRowProps {
  rev: Revision
  /**
   * Active detail tab. The row hides affordances that would only point back
   * at the view already on screen: "Review diff" on the Diff tab, and the
   * sign/approve entry points on the Signature tab (the embedded signing
   * panel owns that flow there — two signing buttons on one view is one too
   * many).
   */
  tab: DetailTab
  quorumMet: boolean
  canApprove: boolean
  /** N25: set when the signed-in operator proposed this revision. */
  proposerBlockedReason?: string | null
  /** N25: who can approve instead (project approval threshold role). */
  approverHint?: string
  canApply: boolean
  canReject: boolean
  canRollback: boolean
  canSimulate: boolean
  isApproving: boolean
  isApplying: boolean
  isRejecting: boolean
  isRollingBack: boolean
  isSimulating: boolean
  onOpenSign: () => void
  /** Task I: server says this caller's approval completes quorum + may apply. */
  approveAndApplyAvailable?: boolean
  onOpenApproveAndApply?: () => void
  onSimulate: () => void
  onApply: () => void
  onReject: () => void
  onRollback: () => void
  diffHref: string
  approveHref: string
  stateChangedDate: string
}

/**
 * W5-T8: shown to the proposer when the server reports approve-and-apply
 * available. For the submitter that flag is set only after
 * `evaluate_self_approval_gate` passes (revisions.rs
 * `predict_approval_completes_quorum`), and the plain `POST /approve` runs
 * the same gate — so BOTH Sign & approve and Approve & apply record a gated
 * self-approval. The gate only admits low-risk changes, hence "low-risk".
 */
const SELF_APPROVE_AVAILABLE_HINT = "You can self-approve this low-risk revision."

function ActionRow({
  rev,
  tab,
  quorumMet,
  canApprove,
  proposerBlockedReason = null,
  approverHint,
  canApply,
  canReject,
  canRollback,
  canSimulate,
  isApproving,
  isApplying,
  isRejecting,
  isRollingBack,
  isSimulating,
  onOpenSign,
  approveAndApplyAvailable = false,
  onOpenApproveAndApply,
  onSimulate,
  onApply,
  onReject,
  onRollback,
  diffHref,
  approveHref,
  stateChangedDate,
}: ActionRowProps) {
  // On the Diff tab the "Review diff" link would point at the page already
  // on screen, so it is dropped there. Same for the signing entry points on
  // the Signature tab (see `showSignActions`).
  const showSignActions = tab !== "sign"
  const reviewDiffBtn = tab === "diff" ? null : (
    <Link
      href={diffHref}
      data-testid="revision-action-review-diff"
      className={cn(buttonVariants({ variant: "outline", size: "sm" }))}
    >
      <GitBranch className="size-4" />
      Review diff
    </Link>
  )

  // F-21: a `validating` (or interim `simulating`) revision was a console
  // dead-end — the backend supports a simulate/dry-run that advances it to
  // `awaiting_approval`, but there was no UI affordance. Surface a Simulate
  // button so the operator can drive the whole push → validate → approve flow
  // without dropping to the API.
  if (rev.state === "validating" || rev.state === "simulating") {
    return (
      <>
        <Button
          onClick={onSimulate}
          disabled={!canSimulate || isSimulating}
          size="sm"
          data-testid="revision-action-simulate"
          title={
            !canSimulate
              ? "You don't have permission to simulate revisions"
              : undefined
          }
        >
          <FlaskConical className="size-4" />
          {isSimulating ? "Simulating…" : "Simulate & validate"}
        </Button>
        {reviewDiffBtn}
      </>
    )
  }

  if (rev.state === "awaiting_approval") {
    const blocked = !!proposerBlockedReason
    // W4P-T5: the who-must-act line for a blocked proposer renders on every
    // tab — the Signature tab drops the row's signing buttons, but the
    // proposer still needs to know they can't sign and who can.
    const proposerBlockedStatus = blocked ? (
      <span
        role="status"
        data-testid="revision-action-proposer-blocked"
        className="basis-full text-meta text-amber-700 dark:text-amber-300"
      >
        {proposerBlockedReason}
        {approverHint ? ` ${approverHint}` : ""}
      </span>
    ) : null
    // Task I: one-step "Approve & apply" when the server predicts this
    // approval completes the quorum and the caller may also apply.
    if (approveAndApplyAvailable && onOpenApproveAndApply) {
      // W5-T8: for the proposer this branch means the self-approval gate
      // already passed, and plain approval runs that same gate — so the plain
      // Sign & approve stays enabled and the true line says so. It renders on
      // every tab (like the proposer-blocked line), so Summary, Diff and
      // Signature tell the proposer the same story.
      const selfApproveHint = blocked ? (
        <span
          role="status"
          data-testid="revision-action-self-approve-hint"
          className="basis-full text-meta text-muted-foreground"
        >
          {SELF_APPROVE_AVAILABLE_HINT}
        </span>
      ) : null
      return (
        <>
          {showSignActions && (
            <>
              <Button
                onClick={onOpenApproveAndApply}
                disabled={isApproving}
                size="sm"
                data-testid="revision-action-approve-and-apply"
              >
                <ShieldCheck className="size-4" />
                Approve &amp; apply
              </Button>
              {/* Fix round 1: the plain approve stays available alongside. */}
              <Button
                variant="outline"
                onClick={onOpenSign}
                disabled={!canApprove || isApproving}
                size="sm"
                data-testid="revision-action-sign-approve"
                title={
                  !canApprove
                    ? "You don't have permission to sign revisions"
                    : undefined
                }
              >
                <Fingerprint className="size-4" />
                Sign &amp; approve
              </Button>
            </>
          )}
          {selfApproveHint}
          {reviewDiffBtn}
          <span className="flex-1" />
          <Button
            variant="ghost"
            size="sm"
            onClick={onReject}
            disabled={!canReject || isRejecting}
            data-testid="revision-action-reject"
            className="text-rose-600 hover:text-rose-700"
          >
            Reject
          </Button>
        </>
      )
    }
    return (
      <>
        {showSignActions && (
          <>
            <Button
              onClick={onOpenSign}
              disabled={!canApprove || isApproving || blocked}
              size="sm"
              data-testid="revision-action-sign-approve"
              aria-disabled={!canApprove || isApproving || blocked}
              title={
                blocked
                  ? proposerBlockedReason ?? undefined
                  : !canApprove
                    ? "You don't have permission to sign revisions"
                    : undefined
              }
            >
              <Fingerprint className="size-4" />
              Sign &amp; approve
            </Button>
          </>
        )}
        {proposerBlockedStatus}
        {reviewDiffBtn}
        {showSignActions && (
          <Link
            href={approveHref}
            data-testid="revision-action-open-signing"
            className={cn(buttonVariants({ variant: "ghost", size: "sm" }))}
          >
            Open Signature tab
            <ArrowRight className="size-3.5" />
          </Link>
        )}
        <span className="flex-1" />
        <Button
          variant="ghost"
          size="sm"
          onClick={onReject}
          disabled={!canReject || isRejecting}
          data-testid="revision-action-reject"
          className="text-rose-600 hover:text-rose-700"
          title={
            !canReject
              ? "You don't have permission to reject revisions"
              : undefined
          }
        >
          Reject
        </Button>
      </>
    )
  }

  if (rev.state === "approved") {
    return (
      <>
        <Button
          onClick={onApply}
          disabled={!canApply || !quorumMet || isApplying}
          size="sm"
          data-testid="revision-action-apply"
          title={
            !canApply
              ? "You don't have permission to apply revisions"
              : !quorumMet
                ? "Quorum not met"
                : undefined
          }
        >
          <ShieldCheck className="size-4" />
          Apply revision
        </Button>
        {reviewDiffBtn}
      </>
    )
  }

  // `applied` and `rolling_out` are both transient mid-apply states —
  // the bundle is shipping but not yet serving as `live`. Render the same
  // pulsing "Applying…" chip for both.
  if (rev.state === "applied" || rev.state === "rolling_out") {
    return (
      <>
        <span
          className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/30 bg-amber-500/10 px-2.5 py-1 text-xs font-medium text-amber-700 dark:text-amber-300"
          data-testid="revision-applying-chip"
        >
          <span
            aria-hidden
            className="inline-block size-1.5 rounded-full bg-amber-500 animate-pulse"
          />
          Applying…
        </span>
        {reviewDiffBtn}
      </>
    )
  }

  if (rev.state === "live") {
    return (
      <>
        <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-xs font-medium text-emerald-700 dark:text-emerald-300">
          <span
            aria-hidden
            className="inline-block size-1.5 rounded-full bg-emerald-500 animate-pulse"
          />
          Live since {stateChangedDate}
        </span>
        {reviewDiffBtn}
        <span className="flex-1" />
        <Button
          variant="ghost"
          size="sm"
          onClick={onRollback}
          disabled={!canRollback || isRollingBack}
          data-testid="revision-action-rollback"
          className="text-rose-600 hover:text-rose-700"
          title={
            !canRollback
              ? "You don't have permission to roll back revisions"
              : undefined
          }
        >
          Roll back
        </Button>
      </>
    )
  }

  // Terminal or pre-approval states — read-only.
  return <>{reviewDiffBtn}</>
}

function RevisionDetailSkeleton() {
  return (
    <div
      className="space-y-6"
      data-testid="revision-detail-loading"
    >
      <div className="space-y-3">
        <Skeleton className="h-4 w-48" />
        <Skeleton className="h-8 w-2/3" />
        <Skeleton className="h-4 w-1/2" />
      </div>
      <Skeleton className="h-10 w-full" />
      <Skeleton className="h-32 w-full" />
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <Skeleton className="h-48 w-full lg:col-span-2" />
        <Skeleton className="h-48 w-full" />
      </div>
    </div>
  )
}

type NextStep = { kind: "waiting" | "done" | "info"; text: string }

/**
 * "Who must act" in one sentence, from the wire state + quorum. Waiting
 * states name the role that can move it; terminal states say so.
 *
 * W5-T8: `selfApprovable` — the viewer proposed it and the server cleared
 * them for the gated low-risk self-approval — makes the awaiting line say
 * they can sign it themselves, so it never reads as "only someone else can".
 */
function nextStepFor(
  rev: Revision,
  approverHint: string,
  stateChangedDate: string,
  selfApprovable = false,
): NextStep {
  const state = rev.state as string
  switch (state) {
    case "draft":
      return { kind: "info", text: "Not yet submitted for review." }
    case "invalid":
      return {
        kind: "info",
        text: "Failed validation. It can't be approved; fix the policy and propose it again.",
      }
    case "validating":
    case "simulating":
      return {
        kind: "waiting",
        text: "Needs validation before anyone can approve it — run Simulate & validate.",
      }
    case "awaiting_approval": {
      const missing = Math.max(0, rev.quorum.need - rev.quorum.have)
      const count =
        missing <= 1 ? "one more approval" : `${missing} more approvals`
      if (selfApprovable) {
        const others = approverHint.trim()
        return {
          kind: "waiting",
          text: others
            ? `Needs ${count} — you can self-approve it, or ${others.charAt(0).toLowerCase()}${others.slice(1)}`
            : `Needs ${count} — you can self-approve it.`,
        }
      }
      return {
        kind: "waiting",
        text: `Needs ${count}. ${approverHint}`.trim(),
      }
    }
    case "approved":
      return {
        kind: "waiting",
        text: "Approved — an operator with apply rights can make it live.",
      }
    case "applied":
    case "rolling_out":
      return { kind: "waiting", text: "Applying — rolling out to devices now." }
    case "live":
      return {
        kind: "done",
        text: `Live since ${stateChangedDate}. Nothing to do.`,
      }
    case "rejected":
      return { kind: "info", text: "Rejected — closed, nothing to do." }
    case "superseded":
      return { kind: "info", text: "Superseded by a newer revision — nothing to do." }
    case "rolled_back":
    case "emergency_rolled_back":
      return { kind: "info", text: "Rolled back — closed, nothing to do." }
    case "expired":
      return { kind: "info", text: "Expired before it was approved — propose it again if still needed." }
    case "cancelled":
      return { kind: "info", text: "Cancelled — closed, nothing to do." }
    default:
      return { kind: "info", text: "No action needed right now." }
  }
}

function formatDate(iso: string): string {
  try {
    return new Date(iso).toLocaleDateString(undefined, {
      year: "numeric",
      month: "short",
      day: "numeric",
    })
  } catch {
    return iso
  }
}

/**
 * Quorum panel.
 *
 * Renders the approval-quorum snapshot for one revision:
 *   - Title row with a "Met" badge (emerald) ONLY when the wire reports
 *     `quorum.met` — never derived locally. The backend now folds in the
 *     real two-person gate (`require_two_person` + recorded SOD-valid
 *     decisions) and never reports `met:true` for an awaiting/rejected
 *     revision, so we render `met` faithfully.
 *   - "<have> / <need> approvers" with a segmented progress bar
 *   - U3 (R-1): a plain caption for the approval flow that actually ran
 *     (`quorum.approval_path`); "needs another approver" only while the
 *     revision is awaiting approval, and never for a proposer the server
 *     cleared to self-approve (W5-T8 — they get "you can self-approve")
 *   - The approver list (one row per distinct signer)
 *
 * Source data comes from `Revision.quorum` (`RevisionWire::quorum`) and
 * `Revision.approvers` (`RevisionWire::approvers`, the distinct SOD-valid
 * signers, REVISIONS-QUORUM-TRUTH fix 2). The submitter is excluded
 * server-side EXCEPT a gated low-risk shell self-approval (Task D), which is
 * listed with `self_approved: true` and badged.
 */
"use client"

import { CheckCircle2, UserCheck } from "lucide-react"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { cn } from "@/lib/utils"
import type { Revision } from "@/lib/types"
import {
  approvalPathCopy,
  effectiveApprovalPath,
  operatorLabel,
  pseudonymLabel,
} from "./approval-path"

/** Compact relative-time label for an ISO timestamp. */
function relativeSignedAt(ts: string): string {
  const d = new Date(ts)
  if (isNaN(d.getTime())) return ts
  const diffS = Math.floor((Date.now() - d.getTime()) / 1000)
  if (diffS < 60) return `${diffS}s ago`
  if (diffS < 3600) return `${Math.floor(diffS / 60)}m ago`
  if (diffS < 86400) return `${Math.floor(diffS / 3600)}h ago`
  return d.toLocaleDateString(undefined, { month: "short", day: "numeric" })
}

/** Humanize the attestation-class discriminant for display. */
function attestationLabel(cls: string): string {
  switch (cls) {
    case "server_attested":
      return "server attested"
    case "client_attested":
      return "client attested"
    case "break_glass":
      return "break-glass"
    default:
      return cls.replace(/_/g, " ")
  }
}

/**
 * Task D badge: the submitter approved their own change through the gated
 * low-risk shell self-approval (single-operator mode). Audited server-side.
 */
export function SelfApprovedBadge({ testId = "revision-self-approved-badge" }: { testId?: string }) {
  return (
    <span
      data-testid={testId}
      title="Approved by the person who proposed it — allowed only for low-risk shell command additions while single-operator self-approval is on. Audited."
      className="inline-flex shrink-0 items-center border border-dashed px-1.5 py-px text-meta font-medium"
      style={{ color: "var(--audit-outcome-flag)", borderColor: "var(--audit-outcome-flag)" }}
    >
      self-approved
    </span>
  )
}

export function QuorumPanel({
  rev,
  selfApprovable = false,
}: {
  rev: Revision
  /**
   * W5-T8: the viewer proposed this revision and the server cleared them for
   * the gated low-risk self-approval (`approve_and_apply.available`). The
   * pending caption then says so instead of claiming someone else must sign.
   */
  selfApprovable?: boolean
}) {
  const q = rev.quorum
  // U3 (R-1): render the approval flow the server says actually ran. `met`
  // is the wire truth (never derived locally); the caption comes from the
  // approval path so a live fast-path / tightening revision never reads as
  // "needs another approver".
  const met = q.met
  const copy = approvalPathCopy(rev, { selfApprovable })
  const path = effectiveApprovalPath(rev)
  const segments = Math.max(q.need, 1)
  const filled = Math.max(0, Math.min(q.have, segments))
  const approvers = rev.approvers ?? []
  const pending = path === "pending" && rev.state === "awaiting_approval"

  return (
    <Card data-testid="revision-quorum-panel" data-approval-path={path} className="bg-card">
      <CardHeader className="flex flex-row items-center justify-between gap-4 pb-3">
        <CardTitle className="text-sm font-medium flex items-center gap-2">
          Approval
        </CardTitle>
        {met && (
          <span
            data-testid="revision-quorum-met-badge"
            className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-meta font-medium text-emerald-700 dark:text-emerald-300"
          >
            <CheckCircle2 className="size-3" />
            {path === "fast_path" ? copy.label : "Met"}
          </span>
        )}
      </CardHeader>
      <CardContent className="space-y-4">
        {copy.showCount && (
          <>
            <div className="flex items-baseline gap-2">
              <span className="text-2xl font-semibold tabular-nums">
                <span className={met ? "text-emerald-600 dark:text-emerald-400" : ""}>{q.have}</span>
                <span className="text-fg-secondary text-sm"> / {q.need} approvers</span>
              </span>
            </div>
            <div
              className="flex w-full gap-1"
              role="progressbar"
              aria-valuemin={0}
              aria-valuemax={segments}
              aria-valuenow={filled}
              aria-label="Approvals recorded"
            >
              {Array.from({ length: segments }).map((_, i) => (
                <span
                  key={i}
                  className={cn(
                    "flex-1 h-2 rounded-sm border",
                    i < filled
                      ? "bg-emerald-500/80 border-emerald-500/60"
                      : "bg-muted/20 border-border",
                  )}
                />
              ))}
            </div>
          </>
        )}
        {pending ? (
          <p
            data-testid="revision-quorum-needs-approver"
            className="text-xs text-amber-700 dark:text-amber-300"
          >
            {copy.detail}
          </p>
        ) : (
          <p
            data-testid="revision-quorum-path-detail"
            className={cn(
              "text-xs",
              copy.tone === "rejected"
                ? "text-rose-700 dark:text-rose-300"
                : "text-muted-foreground",
            )}
          >
            {copy.detail}
          </p>
        )}

        {/* Approver list — who actually signed (SOD-valid, distinct). */}
        <div className="space-y-1.5" data-testid="revision-quorum-approvers">
          {approvers.length === 0 ? (
            path === "pending" ? (
              <p className="text-xs text-muted-foreground">No approvals yet.</p>
            ) : path === "fast_path" ? (
              <p className="text-xs text-muted-foreground">
                Applied by{" "}
                <span className="font-mono text-foreground">
                  {operatorLabel(rev.submitted_by, rev.submitted_by_display)}
                </span>
                .
              </p>
            ) : null
          ) : (
            <ul className="space-y-1.5">
              {approvers.map((a) => (
                <li
                  key={a.approver_pseudonym_id}
                  data-testid={`revision-quorum-approver-${a.approver_pseudonym_id}`}
                  className="flex items-center gap-2 text-xs text-muted-foreground"
                >
                  <UserCheck className="size-3.5 shrink-0 text-emerald-600 dark:text-emerald-400" />
                  <span className="truncate">
                    Signed by{" "}
                    <span
                      className="font-mono text-foreground"
                      title={a.approver_display ? pseudonymLabel(a.approver_pseudonym_id) : undefined}
                    >
                      {operatorLabel(a.approver_pseudonym_id, a.approver_display)}
                    </span>{" "}
                    · {attestationLabel(a.attestation_class)} ·{" "}
                    {relativeSignedAt(a.signed_at)}
                  </span>
                  {a.self_approved && <SelfApprovedBadge />}
                </li>
              ))}
            </ul>
          )}
        </div>
      </CardContent>
    </Card>
  )
}

/**
 * U3 (R-1): how a revision was (or will be) approved, in plain words.
 *
 * The server names the approval flow that actually ran
 * (`quorum.approval_path`, `ApprovalPath` in `routes/revisions.rs`). The
 * console renders from that instead of inferring "needs another approver"
 * from `have/need/met`, which used to tell an operator that a LIVE
 * tightening change still needed a second approver.
 *
 * Older wires without `approval_path` fall back to a state-based guess that
 * never shows "needs another approver" on a revision past the approval step.
 */
import type { Revision, RevisionApprovalPath } from "@/lib/types"

const PENDING_STATES = new Set(["draft", "validating", "simulating", "awaiting_approval"])
const NOT_APPLIED_STATES = new Set(["invalid", "expired", "cancelled"])

/** The approval path to render, from the wire or a safe fallback. */
export function effectiveApprovalPath(rev: Pick<Revision, "state" | "quorum" | "approvers" | "source_system">): RevisionApprovalPath {
  const wire = rev.quorum?.approval_path
  if (wire) return wire
  if (PENDING_STATES.has(rev.state)) return "pending"
  if (rev.state === "rejected") return "rejected"
  if (NOT_APPLIED_STATES.has(rev.state)) return "not_applied"
  if (rev.source_system === "rollback") return "rollback"
  const approvers = rev.approvers ?? []
  if (approvers.some((a) => !a.self_approved)) return "two_person"
  if (approvers.some((a) => a.self_approved)) return "self_approved"
  if (rev.quorum?.met && rev.quorum.need === 0) return "no_approval_required"
  return "unrecorded"
}

/** True when the change can only restrict what the agent may do. */
export function isTighteningChange(rev: Pick<Revision, "access_change" | "posture_change" | "changes">): boolean {
  if (rev.posture_change) return rev.posture_change.classification === "narrows"
  if (rev.access_change) return rev.access_change === "narrows"
  const c = rev.changes
  return !!c && c.narrowed > 0 && c.widened === 0
}

export type ApprovalTone = "met" | "pending" | "neutral" | "rejected"

export interface ApprovalPathCopy {
  tone: ApprovalTone
  /** Short label for list rows and badges. */
  label: string
  /** One plain sentence for the quorum panel. */
  detail: string
  /** Whether the "<have> / <need> approvers" counter is meaningful. */
  showCount: boolean
}

export interface ApprovalPathCopyOptions {
  /**
   * W5-T8: the viewer is the proposer AND the server reports their approval
   * completes the quorum (`approve_and_apply.available` — the gated low-risk
   * self-approval). The pending caption then says they can sign it
   * themselves instead of "someone other than the proposer must approve".
   */
  selfApprovable?: boolean
}

/** Plain-language copy for a revision's approval path. */
export function approvalPathCopy(
  rev: Pick<
    Revision,
    "state" | "quorum" | "approvers" | "source_system" | "access_change" | "posture_change" | "changes"
  >,
  opts: ApprovalPathCopyOptions = {},
): ApprovalPathCopy {
  const q = rev.quorum
  const path = effectiveApprovalPath(rev)
  const selfApprovable = !!opts.selfApprovable
  switch (path) {
    case "pending": {
      const waiting = rev.state === "awaiting_approval"
      if (q.need > 0) {
        const missing = Math.max(q.need - q.have, 0)
        const detail = !waiting
          ? "Not yet submitted for approval — it is still being checked."
          : selfApprovable
            ? `Needs ${missing <= 1 ? "one more approval" : `${missing} more approvals`} (${q.have}/${q.need}). You can self-approve this low-risk revision, or another approver can sign.`
            : `Needs ${missing === 1 ? "another approver" : `${missing} more approvers`} (${q.have}/${q.need}). Someone other than the proposer must approve before this revision can be applied.`
        return {
          tone: "pending",
          label: `${q.have}/${q.need} approvals`,
          detail,
          showCount: true,
        }
      }
      return {
        tone: "pending",
        label: "Awaiting approval",
        detail: !waiting
          ? "Not yet submitted for approval — it is still being checked."
          : selfApprovable
            ? "Waiting for an approval. You can self-approve this low-risk revision, or someone with the approver role can approve it."
            : "Waiting for someone with the approver role to approve it before it can be applied.",
        showCount: false,
      }
    }
    case "rejected":
      return { tone: "rejected", label: "Rejected", detail: "Rejected — this revision will not be applied.", showCount: false }
    case "not_applied":
      return {
        tone: "neutral",
        label: "Not applied",
        detail: "This revision ended before it was approved, so it was never applied.",
        showCount: false,
      }
    case "two_person":
      return {
        tone: "met",
        label: q.need > 0 ? `${q.have}/${q.need} approved` : "Approved",
        detail: "Approved by someone other than the proposer.",
        showCount: q.need > 0,
      }
    case "self_approved":
      return {
        tone: "met",
        label: "Self-approved",
        detail:
          "Approved by the proposer — allowed only for low-risk shell command additions while single-operator self-approval is on. Audited.",
        showCount: false,
      }
    case "fast_path":
      return isTighteningChange(rev)
        ? {
            tone: "met",
            label: "Tightening",
            detail:
              "Tightening change — applied without a second approver by design. Changes that only restrict what the agent can do don't need a second sign-off.",
            showCount: false,
          }
        : {
            tone: "met",
            label: "Applied directly",
            detail:
              "Applied directly by the proposer — no second approver was required for this change under the approval settings in force at the time.",
            showCount: false,
          }
    case "rollback":
      return {
        tone: "met",
        label: "Rollback",
        detail: "Rollback — authorised by the operator who started it, and audit-logged.",
        showCount: false,
      }
    case "no_approval_required":
      return {
        tone: "met",
        label: "Not required",
        detail: "No second approver was required — two-person approval was off for this change.",
        showCount: false,
      }
    case "approval_rules":
      return q.met
        ? { tone: "met", label: `${q.have}/${q.need} approved`, detail: "All required approver roles signed.", showCount: true }
        : {
            tone: "neutral",
            label: "Applied",
            detail: "Applied. Not every approver role in the manifest's approval rules has a recorded sign-off.",
            showCount: true,
          }
    case "unrecorded":
    default:
      return {
        tone: "neutral",
        label: "No record",
        detail: "Applied — no approval record was found for this revision.",
        showCount: false,
      }
  }
}

/** `op-<first 8 hex>` — the privacy-safe pseudonym label. */
export function pseudonymLabel(pseudonymId: string): string {
  return `op-${pseudonymId.replace(/-/g, "").slice(0, 8)}`
}

/**
 * R-6: the operator label — the email resolved server-side (same tenant
 * only) or the pseudonym when it could not be resolved.
 */
export function operatorLabel(pseudonymId: string, display?: string | null): string {
  const d = display?.trim()
  return d ? d : pseudonymLabel(pseudonymId)
}

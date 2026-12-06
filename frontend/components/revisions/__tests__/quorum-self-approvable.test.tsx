/**
 * W5-T8 fix round — a proposer the server cleared for the gated low-risk
 * self-approval (`approve_and_apply.available`) must not be told "someone
 * other than the proposer must approve". Default callers keep the old copy.
 */
import { render, screen } from "@testing-library/react"
import { describe, expect, it } from "vitest"

import { QuorumPanel } from "../quorum-panel"
import { approvalPathCopy } from "../approval-path"
import type { Revision } from "@/lib/types"

function rev(over: Partial<Revision>): Revision {
  return {
    revision_id: "r1", parent_revision_id: "r0", tenant_id: "t", agent_id: "a", state: "awaiting_approval",
    manifest_hash_hex: "", printer_version: 1, binding_mode: "orchestrator",
    submitted_by: "8e478c28-0000-0000-0000-000000000000",
    submitted_at: "2026-10-09T00:00:00Z", state_changed_at: "2026-10-09T00:00:00Z",
    is_live: false, governing_revision_id: null, source_system: null, source_commit_sha: null,
    proposed_via: "console", seq: 9, title: "Add shell command",
    quorum: { have: 0, need: 1, met: false, approval_path: "pending" },
    changes: { widened: 1, narrowed: 0, neutral: 0 }, access_change: "widens",
    approvers: [],
    ...over,
  } as Revision
}

describe("quorum panel — self-approvable proposer", () => {
  it("says the proposer can self-approve instead of requiring someone else", () => {
    render(<QuorumPanel rev={rev({})} selfApprovable />)
    const caption = screen.getByTestId("revision-quorum-needs-approver")
    expect(caption).toHaveTextContent(
      "Needs one more approval (0/1). You can self-approve this low-risk revision, or another approver can sign.",
    )
    expect(screen.getByTestId("revision-quorum-panel")).not.toHaveTextContent(/Someone other than the proposer/i)
  })

  it("keeps the 'someone other than the proposer' caption by default", () => {
    render(<QuorumPanel rev={rev({})} />)
    expect(screen.getByTestId("revision-quorum-needs-approver")).toHaveTextContent(
      "Needs another approver (0/1). Someone other than the proposer must approve",
    )
  })

  it("need=0 waiting copy also names self-approval when cleared", () => {
    const r = rev({ quorum: { have: 0, need: 0, met: false, approval_path: "pending" } })
    expect(approvalPathCopy(r, { selfApprovable: true }).detail).toMatch(/You can self-approve/)
    expect(approvalPathCopy(r).detail).not.toMatch(/self-approve/)
  })

  it("self-approvable never changes copy for a revision past the approval step", () => {
    const r = rev({ state: "live", is_live: true, quorum: { have: 1, need: 1, met: true, approval_path: "two_person" } })
    expect(approvalPathCopy(r, { selfApprovable: true })).toEqual(approvalPathCopy(r))
  })
})

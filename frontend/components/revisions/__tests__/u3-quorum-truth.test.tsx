/**
 * U3 (R-1 / R-6) — the quorum panel renders the approval flow that actually
 * ran. A LIVE tightening change applied without a second approver must
 * never read "Needs another approver … before it can be applied", and
 * operators show by email when the server resolved one.
 */
import { render, screen } from "@testing-library/react"
import { describe, expect, it } from "vitest"

import { QuorumPanel } from "../quorum-panel"
import { approvalPathCopy, effectiveApprovalPath, operatorLabel } from "../approval-path"
import type { Revision } from "@/lib/types"

function rev(over: Partial<Revision>): Revision {
  return {
    revision_id: "r1", parent_revision_id: "r0", tenant_id: "t", agent_id: "a", state: "live",
    manifest_hash_hex: "", printer_version: 1, binding_mode: "orchestrator",
    submitted_by: "8e478c28-0000-0000-0000-000000000000",
    submitted_at: "2026-10-09T00:00:00Z", state_changed_at: "2026-10-09T00:00:00Z",
    is_live: true, governing_revision_id: null, source_system: null, source_commit_sha: null,
    proposed_via: "console", seq: 9, title: "Edit agent: governance_posture",
    quorum: { have: 0, need: 0, met: true, approval_path: "fast_path" },
    changes: { widened: 0, narrowed: 1, neutral: 0 }, access_change: "narrows",
    posture_change: { to: "enforce", classification: "narrows", summary: "Switches to Enforce" },
    approvers: [],
    ...over,
  } as Revision
}

describe("approval path copy", () => {
  it("live posture-strengthening fast path reads as a by-design tightening change", () => {
    render(<QuorumPanel rev={rev({})} />)
    const panel = screen.getByTestId("revision-quorum-panel")
    expect(panel).toHaveTextContent("Tightening change — applied without a second approver by design")
    expect(panel).not.toHaveTextContent(/needs another approver/i)
    expect(panel).not.toHaveTextContent(/No approvals yet/i)
    expect(screen.getByTestId("revision-quorum-met-badge")).toBeInTheDocument()
  })

  it("a live revision on an older wire (no approval_path, met=false) never says it needs an approver", () => {
    render(<QuorumPanel rev={rev({ quorum: { have: 0, need: 1, met: false } })} />)
    const panel = screen.getByTestId("revision-quorum-panel")
    expect(panel).not.toHaveTextContent(/needs another approver/i)
    expect(panel).not.toHaveTextContent(/before this revision can be applied/i)
    expect(screen.queryByTestId("revision-quorum-needs-approver")).not.toBeInTheDocument()
  })

  it("an awaiting revision still says it needs another approver", () => {
    render(
      <QuorumPanel
        rev={rev({ state: "awaiting_approval", is_live: false, quorum: { have: 0, need: 1, met: false, approval_path: "pending" } })}
      />,
    )
    expect(screen.getByTestId("revision-quorum-needs-approver")).toHaveTextContent("Needs another approver (0/1)")
    expect(screen.queryByTestId("revision-quorum-met-badge")).not.toBeInTheDocument()
  })

  it("a widening fast-path change says it was applied directly, not 'tightening'", () => {
    const r = rev({ access_change: "widens", posture_change: null, changes: { widened: 1, narrowed: 0, neutral: 0 } })
    expect(approvalPathCopy(r).detail).toMatch(/^Applied directly by the proposer/)
  })

  it("self-approved and two-person flows show who signed, by email when resolved", () => {
    render(
      <QuorumPanel
        rev={rev({
          access_change: "widens",
          posture_change: null,
          quorum: { have: 1, need: 1, met: true, approval_path: "two_person" },
          approvers: [
            { approver_pseudonym_id: "11111111-2222-0000-0000-000000000000", attestation_class: "client_attested",
              signed_at: "2026-10-09T00:00:00Z", approver_display: "approver@example.com" },
            { approver_pseudonym_id: "33333333-4444-0000-0000-000000000000", attestation_class: "server_attested",
              signed_at: "2026-10-09T00:00:00Z" },
          ],
        })}
      />,
    )
    const panel = screen.getByTestId("revision-quorum-panel")
    expect(panel).toHaveTextContent("Approved by someone other than the proposer")
    expect(panel).toHaveTextContent("approver@example.com")
    expect(panel).toHaveTextContent("op-33333333")
    expect(panel).toHaveTextContent("1 / 1 approvers")
  })

  it("falls back by state when the wire lacks approval_path", () => {
    expect(effectiveApprovalPath(rev({ state: "awaiting_approval", quorum: { have: 0, need: 1, met: false } }))).toBe("pending")
    expect(effectiveApprovalPath(rev({ state: "rejected", quorum: { have: 0, need: 1, met: false } }))).toBe("rejected")
    expect(effectiveApprovalPath(rev({ quorum: { have: 0, need: 0, met: true } }))).toBe("no_approval_required")
    expect(effectiveApprovalPath(rev({ quorum: { have: 0, need: 1, met: false } }))).toBe("unrecorded")
    expect(effectiveApprovalPath(rev({ source_system: "rollback", quorum: { have: 1, need: 1, met: true } }))).toBe("rollback")
  })

  it("operator labels prefer the resolved email and fall back to the pseudonym", () => {
    expect(operatorLabel("8e478c28-0000-0000-0000-000000000000", "ops@example.com")).toBe("ops@example.com")
    expect(operatorLabel("8e478c28-0000-0000-0000-000000000000", undefined)).toBe("op-8e478c28")
    expect(operatorLabel("8e478c28-0000-0000-0000-000000000000", "  ")).toBe("op-8e478c28")
  })
})

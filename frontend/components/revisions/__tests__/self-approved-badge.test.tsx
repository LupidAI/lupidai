/**
 * Task H — revisions surface the Task D `self_approved` approver flag as a
 * badge in the quorum panel.
 */
import { render, screen } from "@testing-library/react"
import { describe, expect, it } from "vitest"

import { QuorumPanel } from "../quorum-panel"
import type { Revision } from "@/lib/types"

function rev(selfApproved: boolean): Revision {
  return {
    revision_id: "r1", parent_revision_id: null, tenant_id: "t", agent_id: "a", state: "applied",
    manifest_hash_hex: "", printer_version: 1, binding_mode: "", submitted_by: "u", submitted_at: "2026-10-07T00:00:00Z",
    state_changed_at: "2026-10-07T00:00:00Z", is_live: true, governing_revision_id: null, source_system: null,
    source_commit_sha: null, proposed_via: "console", seq: 1, title: "Allow commands",
    quorum: { have: 1, need: 1, met: true },
    approvers: [{ approver_pseudonym_id: "p-1", attestation_class: "server_attested", signed_at: "2026-10-07T00:00:00Z", self_approved: selfApproved }],
    changes: { widened: 1, narrowed: 0, neutral: 0 },
  } as Revision
}

describe("self-approved badge", () => {
  it("shows for a gated self-approval", () => {
    render(<QuorumPanel rev={rev(true)} />)
    expect(screen.getByTestId("revision-self-approved-badge")).toHaveTextContent("self-approved")
  })
  it("is absent for a normal second-approver decision", () => {
    render(<QuorumPanel rev={rev(false)} />)
    expect(screen.queryByTestId("revision-self-approved-badge")).not.toBeInTheDocument()
  })
})

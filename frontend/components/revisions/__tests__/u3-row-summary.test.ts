/**
 * U3 (R-5) — list rows carry the semantic summary of a Cedar change
 * ("Adds 2 commands for sre-agent-device: journalctl (Low), …"), not the
 * generic "Policy change · widens access".
 */
import { describe, expect, it } from "vitest"

import { revisionSummaryLine } from "../revision-summary"
import type { CedarSemanticDiff, Revision } from "@/lib/types"

const DEV = "21a252e1-0000-0000-0000-000000000000"

const semantic = {
  added_permits: [
    {
      principal: `Agent::"${DEV}"`, principal_agent_id: DEV, conditional: false, resource_constrained: false,
      modifies_existing: false,
      actions: [
        { action: "tool:bash:journalctl", tier: "low", tier_source: "catalog", hard_floor: false, all_commands: false },
        { action: "tool:bash:systemctl:status", tier: "low", tier_source: "catalog", hard_floor: false, all_commands: false },
      ],
    },
  ],
  removed_permits: [], added_forbids: [], removed_forbids: [], changed_other: 0,
  widens: true, narrows: false, classification: "widens", label: "widens access", parse_error: null,
} as unknown as CedarSemanticDiff

const base = { posture_change: null, access_change: "widens" } as unknown as Revision

describe("revisionSummaryLine — semantic", () => {
  it("renders the semantic summary with agent names", () => {
    expect(revisionSummaryLine({ ...base, semantic }, { [DEV]: "sre-agent-device" })).toBe(
      "Adds 2 commands for sre-agent-device: journalctl (Low), systemctl status (Low)",
    )
  })

  it("falls back to the short agent id without a name", () => {
    expect(revisionSummaryLine({ ...base, semantic })).toBe(
      "Adds 2 commands for agent 21a252e1: journalctl (Low), systemctl status (Low)",
    )
  })

  it("keeps the direction line on wires without a semantic diff", () => {
    expect(revisionSummaryLine(base)).toBe("Policy change · widens access")
  })
})

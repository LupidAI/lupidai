/**
 * U2 (R-5 / R-6 / X-4) — revision summaries use agent names, list rows get a
 * plain summary line, and the "widen" counter reads grammatically.
 */
import { render, screen } from "@testing-library/react"
import { describe, expect, it } from "vitest"

import {
  AgentNamesProvider,
  CedarSemanticSummary,
  summarySentence,
} from "../cedar-semantic-summary"
import { revisionSummaryLine, widenNote } from "../revision-summary"
import type { CedarSemanticDiff, Revision } from "@/lib/types"

const AGENT = "21a252e1-0000-0000-0000-000000000000"
const sem: CedarSemanticDiff = {
  added_permits: [{
    principal: `Agentum::Agent::"${AGENT}"`, principal_agent_id: AGENT,
    conditional: false, resource_constrained: false, modifies_existing: true,
    actions: [{ action: "tool:bash:journalctl", tier: "low", tier_source: "catalog", hard_floor: false, all_commands: false }],
  }],
  removed_permits: [], added_forbids: [], removed_forbids: [],
  changed_other: 0, widens: true, narrows: false,
  classification: "widens", label: "widens access", parse_error: null,
}

describe("agent names in the semantic summary", () => {
  it("uses the agent name when known, the short id otherwise", () => {
    expect(summarySentence(sem, { [AGENT]: "device:lupid-local-agent" })).toBe(
      "This change adds 1 command for device:lupid-local-agent: journalctl (Low).",
    )
    expect(summarySentence(sem)).toContain("for agent 21a252e1")
  })
  it("CedarSemanticSummary reads names from AgentNamesProvider", () => {
    render(
      <AgentNamesProvider names={{ [AGENT]: "device:lupid-local-agent" }}>
        <CedarSemanticSummary semantic={sem} />
      </AgentNamesProvider>,
    )
    expect(screen.getByTestId("semantic-summary-sentence")).toHaveTextContent("for device:lupid-local-agent")
  })
})

describe("list summary line + widen note", () => {
  const base = { title: "Revision e9ad58f6", seq: 5, posture_change: null } as unknown as Revision
  it("gives a Cedar change without a posture switch a readable line", () => {
    expect(revisionSummaryLine({ ...base, access_change: "widens" } as Revision)).toBe("Policy change · widens access")
    expect(revisionSummaryLine({ ...base, access_change: "narrows" } as Revision)).toBe("Policy change · narrows access")
    expect(revisionSummaryLine({ ...base, access_change: null } as Revision)).toBeNull()
  })
  it("leaves posture switches to PostureChangeLine", () => {
    const posture = { ...base, access_change: "narrows", posture_change: { to: "enforce", classification: "narrows", summary: "x" } } as Revision
    expect(revisionSummaryLine(posture)).toBeNull()
  })
  it("pluralises the widen note", () => {
    expect(widenNote(1)).toBe("1 rule widens the policy scope — review carefully before signing.")
    expect(widenNote(3)).toBe("3 rules widen the policy scope — review carefully before signing.")
  })
})

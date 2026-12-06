/**
 * W4-T1 — the plain-language policy summary: statement scan + grouping into
 * Allowed / Blocked / Needs approval, and the card that renders it.
 */
import { fireEvent, render, screen } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"

import {
  EffectiveAccessCard,
  accessLabel,
  conditionalLabel,
  parseCedarRules,
  summarizeAccess,
} from "@/components/policies/effective-access-card"

const AGENT = "7cad6a4c-a3e3-48b8-b5bd-8c67db72fcf4"

const DEFAULT_POLICY = `// endpoint default — installed at project create.
//
// Permits LLM-layer actions only.

permit (
    principal == Agentum::Agent::"${AGENT}",
    action in [
        Agentum::Action::"prompt",
        Agentum::Action::"tool",
        Agentum::Action::"mcp"
    ],
    resource
);

// Shell tools: every command of a permitted shell tool runs.
permit (
    principal == Agentum::Agent::"${AGENT}",
    action in [
        Agentum::Action::"tool:bash:*",
        Agentum::Action::"tool:Bash:*"
    ],
    resource
);

@advice("require_hitl:approvals=1,timeout=600")
permit (
    principal == Agentum::Agent::"${AGENT}",
    action == Agentum::Action::"tool:bash:kubectl:delete",
    resource
);

forbid (
    principal == Agentum::Agent::"${AGENT}",
    action in [Agentum::Action::"tool:bash:*"],
    resource
)
when {
    context has floor && context.floor.containsAny(["sensitive_path"])
};
`

describe("parseCedarRules", () => {
  it("finds every statement with its effect, actions, line and annotations", () => {
    const rules = parseCedarRules(DEFAULT_POLICY)
    expect(rules).toHaveLength(4)
    expect(rules[0]).toMatchObject({ effect: "permit", actions: ["prompt", "tool", "mcp"], line: 5, conditional: false, requiresApproval: false })
    expect(rules[1]).toMatchObject({ effect: "permit", actions: ["tool:bash:*", "tool:Bash:*"], line: 16 })
    expect(rules[2]).toMatchObject({ effect: "permit", actions: ["tool:bash:kubectl:delete"], requiresApproval: true, line: 26 })
    expect(rules[3]).toMatchObject({ effect: "forbid", actions: ["tool:bash:*"], conditional: true, line: 32 })
  })

  it("ignores statements inside comments and reads an unconstrained action as *", () => {
    const rules = parseCedarRules(`// permit(principal, action, resource);\nforbid(principal, action, resource);`)
    expect(rules).toEqual([
      { effect: "forbid", actions: ["*"], line: 2, conditional: false, requiresApproval: false },
    ])
  })
})

describe("summarizeAccess", () => {
  it("groups by effect and approval, collapsing duplicate ids by exact (case-sensitive) id", () => {
    const s = summarizeAccess(parseCedarRules(DEFAULT_POLICY))
    expect(s.ruleCount).toBe(4)
    // `tool:Bash:*` (Claude Code's Bash) is a different Cedar action from `tool:bash:*`.
    expect(s.allowed.map((e) => e.action)).toEqual(["prompt", "tool", "mcp", "tool:bash:*", "tool:Bash:*"])
    expect(s.needsApproval.map((e) => e.action)).toEqual(["tool:bash:kubectl:delete"])
    expect(s.blocked.map((e) => e.action)).toEqual(["tool:bash:*"])
    expect(s.blocked[0].conditional).toBe(true)
    expect(s.blocked[0].label).toBe("Some commands via bash — when conditions match")
  })

  it("lets an unconditional rule outrank a conditional one for the same id", () => {
    const s = summarizeAccess(parseCedarRules(`permit(principal, action == Agentum::Action::"tool:bash:*", resource) when { context.x };
permit(principal, action == Agentum::Action::"tool:bash:*", resource);`))
    expect(s.allowed).toHaveLength(1)
    expect(s.allowed[0]).toMatchObject({ conditional: false, line: 2, label: "Any command (via bash)" })
  })

  it("softens umbrella labels for conditional rules", () => {
    expect(conditionalLabel("Any command (via bash)")).toBe("Some commands via bash — when conditions match")
    expect(conditionalLabel("Any kubectl command (via bash)")).toBe("Some kubectl commands via bash — when conditions match")
    expect(conditionalLabel("Any action")).toBe("Some actions — when conditions match")
    expect(conditionalLabel("kubectl delete (via bash)")).toBe("kubectl delete (via bash) — when conditions match")
  })

  it("labels actions in plain language", () => {
    expect(accessLabel("*")).toBe("Any action")
    expect(accessLabel("prompt")).toBe("Send prompts to the model")
    expect(accessLabel("tool:bash:*")).toBe("Any command (via bash)")
    expect(accessLabel("tool:bash:kubectl:delete")).toBe("kubectl delete (via bash)")
    expect(accessLabel("http.get")).toBe("Read a web page")
  })
})

describe("EffectiveAccessCard", () => {
  it("renders the three groups with a rule count and jumps to the Cedar line", () => {
    const onView = vi.fn()
    render(<EffectiveAccessCard text={DEFAULT_POLICY} onViewInCedar={onView} />)
    expect(screen.getByTestId("effective-access-rule-count")).toHaveTextContent("4 rules")
    expect(screen.getByTestId("effective-access-allowed")).toHaveTextContent("Send prompts to the model")
    // Conditional forbid: never the same words as the unconditional permit (UX-23).
    const blocked = screen.getByTestId("effective-access-blocked")
    expect(blocked).not.toHaveTextContent("Any command (via bash)")
    expect(screen.getByTestId("effective-access-blocked-conditional")).toHaveTextContent("Blocked when…")
    expect(blocked).toHaveTextContent("Some commands via bash — when conditions match")
    expect(screen.getByTestId("effective-access-allowed")).toHaveTextContent("Any command (via bash)")
    expect(screen.queryByTestId("effective-access-allowed-conditional")).not.toBeInTheDocument()
    expect(screen.getByTestId("effective-access-approval")).toHaveTextContent("kubectl delete (via bash)")
    fireEvent.click(screen.getByTestId("effective-access-jump-tool:bash:kubectl:delete"))
    expect(onView).toHaveBeenCalledWith(26)
    fireEvent.click(screen.getByTestId("effective-access-view-cedar"))
    expect(onView).toHaveBeenCalledWith()
  })

  it("says so when there are no rules, and never reads an unparseable policy as empty", () => {
    const { rerender } = render(<EffectiveAccessCard text="" />)
    expect(screen.getByTestId("effective-access-empty")).toHaveTextContent("Nothing is allowed")
    rerender(<EffectiveAccessCard text={`permit( principal, action, resource`} />)
    expect(screen.getByTestId("effective-access-unreadable")).toBeInTheDocument()
  })

  it("tells the reader when the summary comes from unsaved changes", () => {
    render(<EffectiveAccessCard text={DEFAULT_POLICY} isDraft />)
    expect(screen.getByTestId("effective-access-card")).toHaveTextContent("unsaved changes")
  })
})

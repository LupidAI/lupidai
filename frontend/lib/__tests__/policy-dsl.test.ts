/**
 * OPEN-08 — policy-dsl HITL advice + capability-condition compilation.
 *
 * Asserts the client-side Cedar preview emits the canonical wire forms:
 *   - `@advice("require_hitl")` / `@advice("require_hitl:approvals=N,timeout=S")`
 *   - `when { principal.capabilities.contains("...") }`
 * and that validation enforces "HITL only on forbid" + capability char safety.
 */
import { describe, it, expect } from "vitest"

import { compileClientSide, simulateLocally } from "@/lib/policy-dsl"
import type { DeclarativePolicySpec, DeclarativeRule } from "@/lib/types"

function spec(rules: DeclarativeRule[]): DeclarativePolicySpec {
  return { agent_id: "agent-1", rules }
}

describe("policy-dsl HITL advice", () => {
  it("emits a bare @advice(require_hitl) prefix on a forbid rule with no config", () => {
    const r = compileClientSide(
      spec([
        {
          kind: "http",
          permit: false,
          method: "POST",
          host: "api.example.com",
          require_approval: true,
        },
      ]),
    )
    expect(r.ok).toBe(true)
    expect(r.cedar).toContain('@advice("require_hitl")')
    expect(r.cedar.indexOf('@advice("require_hitl")')).toBeLessThan(
      r.cedar.indexOf("forbid("),
    )
  })

  it("emits approvals+timeout params in @advice when configured", () => {
    const r = compileClientSide(
      spec([
        {
          kind: "http",
          permit: false,
          method: "*",
          host: "api.example.com",
          require_approval: true,
          approval_config: { required_approvals: 2, timeout_seconds: 120 },
        },
      ]),
    )
    expect(r.ok).toBe(true)
    expect(r.cedar).toContain('@advice("require_hitl:approvals=2,timeout=120")')
  })

  it("rejects require_approval on a permit rule", () => {
    const r = compileClientSide(
      spec([
        {
          kind: "http",
          permit: true,
          method: "GET",
          host: "api.example.com",
          require_approval: true,
        },
      ]),
    )
    expect(r.ok).toBe(false)
    expect(r.issues[0].message).toMatch(/forbid/)
  })
})

describe("policy-dsl capability gate", () => {
  it("emits principal.capabilities.contains in a when clause", () => {
    const r = compileClientSide(
      spec([
        {
          kind: "http",
          permit: true,
          method: "GET",
          host: "api.example.com",
          capability_required: "web_search",
        },
      ]),
    )
    expect(r.ok).toBe(true)
    expect(r.cedar).toContain('principal.capabilities.contains("web_search")')
    expect(r.cedar).toContain("when {")
  })

  it("rejects a capability key with unsafe characters", () => {
    const r = compileClientSide(
      spec([
        {
          kind: "mcp_tool",
          permit: true,
          tool: "send_email",
          capability_required: 'bad"quote',
        },
      ]),
    )
    expect(r.ok).toBe(false)
    expect(r.issues[0].message).toMatch(/capability_required/)
  })

  it("treats a capability-gated rule as an optimistic match in the simulator", () => {
    const decision = simulateLocally(
      spec([
        {
          kind: "http",
          permit: true,
          method: "GET",
          host: "api.example.com",
          capability_required: "web_search",
        },
      ]),
      { action: "http.get", resource: "api.example.com" },
    )
    expect(decision.outcome).toBe("Allow")
  })
})

describe("policy-dsl simulator HITL note", () => {
  it("annotates a matched HITL forbid as an escalation rather than a hard deny", () => {
    const decision = simulateLocally(
      spec([
        {
          kind: "http",
          permit: false,
          method: "GET",
          host: "api.example.com",
          require_approval: true,
        },
      ]),
      { action: "http.get", resource: "api.example.com" },
    )
    expect(decision.outcome).toBe("Deny")
    expect(decision.reason).toMatch(/HITL escalation required/)
  })
})

/**
 * POLR-7 — template-first authoring parity.
 *
 * Each parameterized template materialises into `DeclarativeRule`s that compile
 * to Cedar via the EXISTING DSL (`compileClientSide`). These tests pin the
 * compiled Cedar so a template can never silently emit something the DSL
 * round-trip doesn't already cover (the assessment's "underused DSL" finding).
 */
import { describe, it, expect } from "vitest"

import { compileClientSide } from "@/lib/policy-dsl"
import {
  POLICY_TEMPLATES,
  findTemplate,
  type PolicyTemplateParams,
} from "@/lib/policy-templates"

const AGENT = "agent-1"

function compileTemplate(id: string, params: PolicyTemplateParams) {
  const tpl = findTemplate(id)
  if (!tpl) throw new Error(`template ${id} not found`)
  return compileClientSide({ agent_id: AGENT, rules: tpl.build(params) })
}

describe("policy-templates → DSL parity", () => {
  it("exposes the four starter templates", () => {
    expect(POLICY_TEMPLATES.map((t) => t.id)).toEqual([
      "require-hitl-tool",
      "allow-capability-scope",
      "deny-tool",
      "forbid-action-hitl",
    ])
  })

  it("'require human approval for a tool' emits a forbid MCP rule with require_hitl advice", () => {
    const r = compileTemplate("require-hitl-tool", {
      tool: "send_email",
      approvals: "2",
      timeout: "120",
    })
    expect(r.ok).toBe(true)
    expect(r.cedar).toContain('@advice("require_hitl:approvals=2,timeout=120")')
    expect(r.cedar).toContain("forbid(")
    expect(r.cedar).toContain('Agentum::Action::"mcp.tool.call"')
    expect(r.cedar).toContain('Agentum::Resource::"send_email"')
    // HITL advice annotates the forbid effect.
    expect(r.cedar.indexOf('@advice("require_hitl')).toBeLessThan(
      r.cedar.indexOf("forbid("),
    )
  })

  it("'require human approval' emits a bare require_hitl when no params are filled", () => {
    const r = compileTemplate("require-hitl-tool", { tool: "delete_account" })
    expect(r.ok).toBe(true)
    expect(r.cedar).toContain('@advice("require_hitl")')
    expect(r.cedar).not.toContain("approvals=")
  })

  it("'allow a capability for a scope' emits a capability contains() gate", () => {
    const r = compileTemplate("allow-capability-scope", {
      capability: "web_search",
      trust: "verified",
    })
    expect(r.ok).toBe(true)
    expect(r.cedar).toContain("permit(")
    expect(r.cedar).toContain('principal.capabilities.contains("web_search")')
    expect(r.cedar).toContain('context.user.trust == "verified"')
  })

  it("'allow a capability' drops the trust clause when scope is left blank", () => {
    const r = compileTemplate("allow-capability-scope", { capability: "web_search" })
    expect(r.ok).toBe(true)
    expect(r.cedar).toContain('principal.capabilities.contains("web_search")')
    expect(r.cedar).not.toContain("context.user.trust")
  })

  it("'deny a tool' emits a plain forbid MCP rule with no advice", () => {
    const r = compileTemplate("deny-tool", { tool: "shell.exec" })
    expect(r.ok).toBe(true)
    expect(r.cedar).toContain("forbid(")
    expect(r.cedar).toContain('Agentum::Resource::"shell.exec"')
    expect(r.cedar).not.toContain("@advice")
  })

  it("'forbid an action with HITL' emits a forbid HTTP rule with require_hitl advice", () => {
    const r = compileTemplate("forbid-action-hitl", {
      method: "POST",
      approvals: "1",
    })
    expect(r.ok).toBe(true)
    expect(r.cedar).toContain('@advice("require_hitl:approvals=1")')
    expect(r.cedar).toContain("forbid(")
    expect(r.cedar).toContain('Agentum::Action::"http.post"')
  })

  it("ignores non-positive / non-integer approval params (no bad advice params)", () => {
    const r = compileTemplate("require-hitl-tool", {
      tool: "x",
      approvals: "0",
      timeout: "abc",
    })
    expect(r.ok).toBe(true)
    // Both params coerced away → bare advice.
    expect(r.cedar).toContain('@advice("require_hitl")')
  })

  it("every template's default build compiles cleanly with its required params", () => {
    const fills: Record<string, PolicyTemplateParams> = {
      "require-hitl-tool": { tool: "t" },
      "allow-capability-scope": { capability: "cap.x" },
      "deny-tool": { tool: "t" },
      "forbid-action-hitl": { method: "*" },
    }
    for (const tpl of POLICY_TEMPLATES) {
      const r = compileClientSide({ agent_id: AGENT, rules: tpl.build(fills[tpl.id]) })
      expect(r.ok, `${tpl.id} should compile`).toBe(true)
      expect(r.cedar.length).toBeGreaterThan(0)
    }
  })
})

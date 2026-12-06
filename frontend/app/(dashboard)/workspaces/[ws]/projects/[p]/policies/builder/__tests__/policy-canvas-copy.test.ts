/**
 * W4-T2 — plain-sentence rule copy and the bound-count sentence (UX-42).
 * Pure helpers; no React Flow needed.
 */
import { describe, expect, it } from "vitest"
import type { DeclarativeRule } from "@/lib/types"
import { boundSummary, isApprovalRule, ruleSentence, ruleSentenceParts } from "@/components/policy-canvas"

describe("ruleSentence", () => {
  it("reads as a sentence for HTTP rules", () => {
    const r: DeclarativeRule = { kind: "http", permit: false, method: "POST", host: "*", path_like: null, when_user: null }
    expect(ruleSentence(r)).toBe("Block POST requests to any host")
    const g: DeclarativeRule = { kind: "http", permit: true, method: "GET", host: "api.example.com", path_like: "/orders/*", when_user: null }
    expect(ruleSentence(g)).toBe("Allow GET requests to api.example.com under /orders/*")
    expect(ruleSentenceParts(g).filter((p) => p.literal).map((p) => p.text)).toEqual(["api.example.com", "/orders/*"])
  })
  it("reads as a sentence for MCP and any-action rules", () => {
    expect(ruleSentence({ kind: "mcp_tool", permit: false, server: null, tool: "send_email", when_user: null }))
      .toBe("Block calls to the tool send_email on any MCP server")
    expect(ruleSentence({ kind: "mcp_tool", permit: true, server: "github", tool: "*", when_user: null }))
      .toBe("Allow calls to any tool on github")
    expect(ruleSentence({ kind: "all_actions", permit: true, when_user: null }))
      .toBe("Allow every action on every resource")
  })
  it("says 'Ask for approval' — never 'Block' — for a forbid rule with approval on", () => {
    const h: DeclarativeRule = { kind: "http", permit: false, method: "GET", host: "api.example.com", path_like: null, when_user: null, require_approval: true }
    expect(ruleSentence(h)).toBe("Ask for approval before GET requests to api.example.com")
    expect(isApprovalRule(h)).toBe(true)
    expect(ruleSentence({ kind: "mcp_tool", permit: false, server: null, tool: "send_email", when_user: null, require_approval: true }))
      .toBe("Ask for approval before calls to the tool send_email on any MCP server")
    expect(ruleSentence({ kind: "all_actions", permit: false, when_user: null, require_approval: true }))
      .toBe("Ask for approval before every action on every resource")
    // Approval is only meaningful on forbid; a permit rule stays "Allow".
    const p: DeclarativeRule = { kind: "http", permit: true, method: "GET", host: "*", path_like: null, when_user: null, require_approval: true }
    expect(ruleSentence(p)).toBe("Allow GET requests to any host")
    expect(isApprovalRule(p)).toBe(false)
  })
})

describe("boundSummary", () => {
  it("fixes the '1 raw block bind this agent' copy", () => {
    expect(boundSummary(0, 1)).toBe("1 raw block bound to this agent")
    expect(boundSummary(2, 1)).toBe("2 rules and 1 raw block bound to this agent")
    expect(boundSummary(1, 0)).toBe("1 rule bound to this agent")
    expect(boundSummary(0, 0)).toBe("No rules bound yet")
  })
})

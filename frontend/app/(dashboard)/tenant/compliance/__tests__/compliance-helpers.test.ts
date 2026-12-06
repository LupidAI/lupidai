import { describe, expect, it } from "vitest"

import { categoryIntent, controlIntent, pctIntent } from "@/components/compliance/compliance-status"
import { formatRetentionDays } from "@/components/compliance/compliance-profile-summary"
import { labelArcPath } from "@/components/compliance/control-crosswalk-constellation"
import { escapeHtml, renderPrintHtml } from "@/components/compliance/print-report"
import { gapFixFor, plainRecommendation } from "@/components/compliance/top-gaps"
import type { AgentGap } from "@/lib/types"

describe("compliance status scale", () => {
  it("maps percentages onto Met / Partial / Not met", () => {
    expect(pctIntent(80)).toBe("ok")
    expect(pctIntent(79.9)).toBe("warn")
    expect(pctIntent(50)).toBe("warn")
    expect(pctIntent(49)).toBe("danger")
    expect(pctIntent(undefined)).toBe("neutral")
  })
  it("maps control and category statuses", () => {
    expect(controlIntent("pass")).toBe("ok")
    expect(controlIntent("partial")).toBe("warn")
    expect(controlIntent("fail")).toBe("danger")
    expect(controlIntent("not_assessable")).toBe("neutral")
    expect(categoryIntent("warning", 100)).toBe("warn")
    expect(categoryIntent(undefined, 90)).toBe("ok")
  })
})

describe("crosswalk label arcs", () => {
  it("runs clockwise on the top half and counter-clockwise on the bottom half", () => {
    // Top: -120° → -60°, sweep flag 1.
    expect(labelArcPath((-2 * Math.PI) / 3, -Math.PI / 3, 100)).toMatch(/ 0 0 1 /)
    // Bottom: 60° → 120°, reversed with sweep flag 0 so text stays upright.
    expect(labelArcPath(Math.PI / 3, (2 * Math.PI) / 3, 100)).toMatch(/ 0 0 0 /)
  })
})

describe("top gaps", () => {
  const agent = (id: string, tools: boolean): AgentGap => ({
    agent_id: id,
    agent_name: `agent ${id}`,
    status: "active",
    audit_trail: true,
    policy_enforced: true,
    revocation_ready: true,
    hitl_configured: true,
    data_classified: true,
    tools_declared: tools,
    overall_score: 0,
    recommendations: [],
  })
  it("sends data classification to its tenant settings page", () => {
    expect(gapFixFor("data_classification", [])).toEqual({
      label: "Set up data classes",
      href: "/tenant/settings/classifications",
    })
  })
  it("sends per-agent gaps to the first agent missing it", () => {
    const fix = gapFixFor("tool_declaration", [agent("a", true), agent("b", false), agent("c", false)])
    expect(fix?.href).toBe("/agents/b")
    expect(fix?.note).toBe("+1 more agent")
    expect(gapFixFor("tool_declaration", [agent("a", true)])).toBeNull()
  })
  it("reads snake_case field names as words", () => {
    expect(plainRecommendation("Add declared_tools and data_classes.")).toBe("Add declared tools and data classes.")
  })
})

describe("profile + print helpers", () => {
  it("formats retention", () => {
    expect(formatRetentionDays(365)).toBe("1 year")
    expect(formatRetentionDays(2555)).toBe("7 years")
    expect(formatRetentionDays(90)).toBe("90 days")
    expect(formatRetentionDays(undefined)).toBeNull()
  })
  it("escapes everything it prints", () => {
    expect(escapeHtml(`<a href="x">&'`)).toBe("&lt;a href=&quot;x&quot;&gt;&amp;&#39;")
    const html = renderPrintHtml({ title: "<script>", sections: [{ heading: "H", bullets: ["<b>"] }] })
    expect(html).not.toContain("<script>")
    expect(html).toContain("&lt;b&gt;")
  })
})

/**
 * W6P-T3 — compliance: one gap count, names not principal ids, a scoped
 * agent count, and crosswalk labels that meet AA on every arc colour.
 */
import { readFileSync } from "node:fs"
import { join } from "node:path"

import { fireEvent, render, screen, within } from "@testing-library/react"
import { afterEach, describe, expect, it, vi } from "vitest"

import type { AgentGap, FrameworkMappingResponse, GovernanceCategoryScore, GovernanceScore } from "@/lib/types"

import type { ComplianceIntent } from "../compliance-status"
import {
  ControlCrosswalkConstellation,
  blendOver,
  contrastRatio,
  fitCategoryLabel,
  parseColor,
  pickLabelInk,
} from "../control-crosswalk-constellation"
import { OperatorBrief } from "../operator-brief"
import { ScoreGaugeVertical, scoredAgentsCaption } from "../score-gauge-vertical"
import { TopGaps, agentDisplayName, gapFixFor, gapSummarySentence, listLabels, topGapCategories } from "../top-gaps"

vi.mock("next/link", () => ({
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  default: ({ href, children, ...rest }: any) => (
    <a href={typeof href === "string" ? href : "#"} {...rest}>
      {children}
    </a>
  ),
}))

const cat = (
  id: string,
  label: string,
  status: GovernanceCategoryScore["status"],
  coverage: number,
): GovernanceCategoryScore => ({
  id,
  label,
  score: coverage / 10,
  max_score: 10,
  status,
  coverage_pct: coverage,
  details: {} as GovernanceCategoryScore["details"],
  recommendations: [],
})

const SCORE: GovernanceScore = {
  score: 75,
  grade: "C",
  computed_at: "2026-11-19T00:00:00Z",
  window_days: 30,
  total_active_agents: 3,
  frameworks_mapped: [],
  categories: [
    cat("audit_trail", "Audit Trail", "pass", 100),
    cat("policy_enforcement", "Policy Enforcement", "warning", 75),
    cat("revocation_capability", "Revocation Capability", "pass", 100),
    cat("human_oversight", "Human Oversight", "pass", 100),
    cat("error_handling", "Error Handling", "pass", 100),
    cat("data_classification", "Data Classification", "fail", 0),
    cat("tool_declaration", "Tool Declaration", "fail", 0),
  ],
}

const MAPPING: FrameworkMappingResponse = {
  governance_score: 75,
  computed_at: "2026-11-19T00:00:00Z",
  frameworks: [
    {
      framework_id: "eu_ai",
      framework_name: "EU AI Act",
      compliance_pct: 85,
      controls: [
        {
          control_id: "EU-1",
          control_name: "Logging",
          status: "pass",
          mapped_categories: ["audit_trail", "tool_declaration"],
          evidence: [],
          validation_level: "direct",
          platform_evidence: "",
        },
      ],
    },
  ],
}

const agent = (id: string, name: string, tools: boolean): AgentGap => ({
  agent_id: id,
  agent_name: name,
  status: "active",
  audit_trail: true,
  policy_enforced: false,
  revocation_ready: true,
  hitl_configured: true,
  data_classified: false,
  tools_declared: tools,
  overall_score: 40,
  recommendations: [],
})

describe("one gap list for the brief and Top gaps", () => {
  it("the header sentence names the same categories, and the same count, as the card", () => {
    const gaps = topGapCategories(SCORE)
    expect(gaps.map((g) => g.id)).toEqual(["data_classification", "tool_declaration", "policy_enforcement"])
    expect(gapSummarySentence(gaps)).toBe(
      "3 categories are below threshold: Data Classification, Tool Declaration and Policy Enforcement.",
    )

    render(
      <>
        <OperatorBrief score={SCORE} mapping={undefined} river={undefined} />
        <TopGaps score={SCORE} agents={[]} />
      </>,
    )
    const brief = screen.getByTestId("compliance-operator-brief")
    const card = screen.getByTestId("compliance-top-gaps")
    const rows = within(card).getAllByTestId(/^compliance-gap-[a-z_]+$/)
    expect(brief).toHaveTextContent(`${rows.length} categories are below threshold`)
    for (const row of rows) {
      const label = SCORE.categories.find((c) => `compliance-gap-${c.id}` === row.dataset.testid)?.label
      expect(label).toBeTruthy()
      expect(brief).toHaveTextContent(label as string)
    }
    expect(within(card).getByText(String(rows.length))).toBeInTheDocument()
  })

  it("phrases one, two and many gaps", () => {
    expect(gapSummarySentence([])).toBe("Every category meets its threshold.")
    expect(gapSummarySentence(topGapCategories({ ...SCORE, categories: [SCORE.categories[5]] }))).toBe(
      "1 category is below threshold: Data Classification.",
    )
    expect(listLabels(["A", "B"])).toBe("A and B")
    expect(listLabels(["A", "B", "C", "D", "E"])).toBe("A, B, C and 2 more")
  })
})

describe("names, not principal ids", () => {
  it("strips device:/sdk: prefixes from the gap link", () => {
    const fix = gapFixFor("tool_declaration", [agent("a1", "device:lupid-ep-1", false), agent("a2", "sdk:bot", false)])
    expect(fix?.label).toBe("Declare tools for lupid-ep-1")
    expect(fix?.href).toBe("/agents/a1")
    expect(fix?.note).toBe("+1 more agent")
    expect(agentDisplayName({ agent_name: "" })).toBe("this agent")
  })

  it("renders no raw principal id in Top gaps", () => {
    render(<TopGaps score={SCORE} agents={[agent("a1", "device:lupid-ep-1", false)]} />)
    const card = screen.getByTestId("compliance-top-gaps")
    expect(card.textContent).not.toMatch(/device:|sdk:/)
    expect(screen.getByTestId("compliance-gap-policy_enforcement-link")).toHaveTextContent("Add a policy for lupid-ep-1")
  })
})

describe("scoped agent count", () => {
  it("says the count is agents active in the window", () => {
    expect(scoredAgentsCaption(3, 30)).toBe("Scored on 3 agents active in the last 30 days")
    expect(scoredAgentsCaption(1, 1)).toBe("Scored on 1 agent active in the last day")
    render(<ScoreGaugeVertical score={SCORE} />)
    expect(screen.getByTestId("compliance-score-agents")).toHaveTextContent(
      "Scored on 3 agents active in the last 30 days",
    )
  })
})

// The real palettes, read from globals.css (light = `:root`, dark = `.dark`).
type Palette = { status: Record<ComplianceIntent, string>; foreground: string; card: string }
function readPalettes(): Record<"light" | "dark", Palette> {
  const css = readFileSync(join(__dirname, "../../../app/globals.css"), "utf8")
  const block = (selector: RegExp) => {
    const m = selector.exec(css)
    if (!m) throw new Error(`no ${selector}`)
    return css.slice(m.index, css.indexOf("\n}", m.index))
  }
  const value = (src: string, name: string) => {
    const v = new RegExp(`--${name}:\\s*(#[0-9A-Fa-f]{3,6})`).exec(src)?.[1]
    if (!v) throw new Error(`no --${name}`)
    return v
  }
  const palette = (src: string): Palette => ({
    status: {
      ok: value(src, "status-ok-fg"),
      warn: value(src, "status-warn-fg"),
      danger: value(src, "status-danger-fg"),
      // --status-neutral-fg is var(--fg-tertiary).
      neutral: value(src, "fg-tertiary"),
    },
    foreground: value(src, "foreground"),
    card: value(src, "card"),
  })
  return { light: palette(block(/^:root \{/m)), dark: palette(block(/^\.dark \{/m)) }
}

describe("crosswalk label contrast", () => {
  const AA = 4.5
  const palettes = readPalettes()
  const intents: ComplianceIntent[] = ["ok", "warn", "danger", "neutral"]
  const inkColor = (p: Palette, bg: string) => p[pickLabelInk(bg, p)]

  for (const theme of ["light", "dark"] as const) {
    it(`meets AA on every arc colour in the ${theme} theme, active or faded`, () => {
      const p = palettes[theme]
      for (const intent of intents) {
        for (const opacity of [1, 0.35]) {
          const seen = blendOver(p.status[intent], p.card, opacity)
          const ratio = contrastRatio(inkColor(p, seen), seen)
          expect(ratio, `${theme}/${intent}@${opacity}: ${inkColor(p, seen)} on ${seen}`).toBeGreaterThanOrEqual(AA)
        }
      }
    })
  }

  it("dark-theme arcs get dark ink; light-theme arcs get light ink", () => {
    expect(pickLabelInk(palettes.dark.status.ok, palettes.dark)).toBe("card")
    expect(pickLabelInk(palettes.light.status.ok, palettes.light)).toBe("card")
    expect(parseColor(palettes.dark.card)?.every((c) => c < 64)).toBe(true)
    expect(parseColor(palettes.light.card)?.every((c) => c > 230)).toBe(true)
    // Unknown colours fall back to the page text token.
    expect(pickLabelInk(null, palettes.dark)).toBe("foreground")
  })

  it("parses hex and rgb()", () => {
    expect(parseColor("#fff")).toEqual([255, 255, 255])
    expect(parseColor("rgb(10, 20, 30)")).toEqual([10, 20, 30])
    expect(parseColor("oklch(0.5 0.1 20)")).toBeNull()
  })

  it("wraps a long name onto two lines rather than shrinking it below 10px", () => {
    expect(fitCategoryLabel("Audit Trail", 130)).toEqual({ lines: ["Audit Trail"], fontSize: 13 })
    const long = fitCategoryLabel("Revocation Capability", 120)
    expect(long.lines).toEqual(["Revocation", "Capability"])
    expect(long.fontSize).toBeGreaterThanOrEqual(10)
  })
})

describe("crosswalk chart", () => {
  afterEach(() => {
    document.documentElement.removeAttribute("style")
  })

  it("writes each category on its band in the higher-contrast ink, and reports selection", () => {
    // Give jsdom the dark theme's live tokens.
    const p = readPalettes().dark
    const root = document.documentElement
    for (const intent of ["ok", "warn", "danger", "neutral"] as const) {
      root.style.setProperty(`--status-${intent}-fg`, p.status[intent])
    }
    root.style.setProperty("--foreground", p.foreground)
    root.style.setProperty("--card", p.card)

    const onSelect = vi.fn()
    render(<ControlCrosswalkConstellation score={SCORE} mapping={MAPPING} onCategorySelect={onSelect} showLegend={false} />)
    for (const c of SCORE.categories) {
      const arc = screen.getByTestId(`crosswalk-category-${c.id}`)
      const label = arc.querySelector('[data-slot="category-label"]') as SVGGElement
      expect(label).not.toBeNull()
      const intent = arc.getAttribute("data-intent") as ComplianceIntent
      const ink = label.dataset.ink as "foreground" | "card"
      expect(ink).toBe(pickLabelInk(p.status[intent], p))
      expect(contrastRatio(p[ink], p.status[intent])).toBeGreaterThanOrEqual(4.5)
      expect((label.querySelector("text") as SVGTextElement).style.fill).toBe(`var(--${ink})`)
    }
    const tool = screen.getByTestId("crosswalk-category-tool_declaration")
    expect(tool).toHaveAttribute("role", "button")
    fireEvent.click(tool)
    expect(onSelect).toHaveBeenCalledWith("tool_declaration")
    fireEvent.keyDown(tool, { key: "Enter" })
    expect(onSelect).toHaveBeenCalledTimes(2)
    expect(screen.queryByTestId("compliance-crosswalk-legend")).toBeNull()
  })

  it("exposes the chart as a group when its arcs are interactive, an img otherwise", () => {
    const { container, rerender } = render(
      <ControlCrosswalkConstellation score={SCORE} mapping={MAPPING} onCategorySelect={() => {}} />,
    )
    const svg = container.querySelector("svg[aria-label^='Control crosswalk']") as SVGSVGElement
    expect(svg).toHaveAttribute("role", "group")
    expect(screen.getAllByRole("button").length).toBeGreaterThan(0)
    rerender(<ControlCrosswalkConstellation score={SCORE} mapping={MAPPING} />)
    expect(svg).toHaveAttribute("role", "img")
  })

  it("announces the selected category as pressed, ignoring hover highlight", () => {
    render(
      <ControlCrosswalkConstellation
        score={SCORE}
        mapping={MAPPING}
        onCategorySelect={() => {}}
        highlightCategoryId="audit_trail"
        selectedCategoryId="tool_declaration"
      />,
    )
    expect(screen.getByTestId("crosswalk-category-tool_declaration")).toHaveAttribute("aria-pressed", "true")
    expect(screen.getByTestId("crosswalk-category-audit_trail")).toHaveAttribute("aria-pressed", "false")
  })

  it("draws the focus outline outside the band that fades", () => {
    render(
      <ControlCrosswalkConstellation
        score={SCORE}
        mapping={MAPPING}
        onCategorySelect={() => {}}
        highlightCategoryId="tool_declaration"
      />,
    )
    const other = screen.getByTestId("crosswalk-category-audit_trail")
    const band = other.querySelector('[data-slot="band"]') as SVGGElement
    expect(band.style.opacity).toBe("0.35")
    const ring = other.querySelector('[data-slot="focus-ring"]') as SVGPathElement
    expect(ring).not.toBeNull()
    expect(band.contains(ring)).toBe(false)
    expect(other.getAttribute("class")).toContain("focus-visible:[&_path[data-slot=focus-ring]]:stroke-ring")
  })

  it("shows the legend under the chart by default", () => {
    render(<ControlCrosswalkConstellation score={SCORE} mapping={MAPPING} />)
    expect(screen.getByTestId("compliance-crosswalk-legend")).toBeInTheDocument()
    expect(screen.getByTestId("crosswalk-category-audit_trail")).not.toHaveAttribute("role")
  })
})

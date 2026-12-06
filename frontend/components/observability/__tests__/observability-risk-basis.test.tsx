import { describe, it, expect } from "vitest"
import { readFileSync } from "node:fs"
import { join } from "node:path"

// W6P-T5 — the posture risk band must say what it measures, so "Healthy"
// next to denied decisions in the chart isn't read as a contradiction.
describe("observability page risk band basis", () => {
  const src = readFileSync(join(__dirname, "../page/observability-page.tsx"), "utf8")
  it("renders a basis caption inside the risk band, next to RiskHeader", () => {
    const band = src.slice(src.indexOf('data-testid="observability-risk"'))
    const header = band.indexOf("<RiskHeader")
    const caption = band.indexOf('data-testid="observability-risk-basis"')
    expect(header).toBeGreaterThan(-1)
    expect(caption).toBeGreaterThan(header)
    expect(band.slice(caption, caption + 400)).toMatch(/Denied\s+decisions show in the chart and under Signal/)
  })
})

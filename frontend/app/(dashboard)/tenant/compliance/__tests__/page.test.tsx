/**
 * W6-T4 — compliance dashboard (UX-59).
 *
 *   1. Lead: score gauge, Top gaps (deep links), framework matrix; profile is
 *      read-only with a "Change" link; no API-path copy; "Breach investigation".
 *   2. The crosswalk is a collapsed "Explore crosswalk"; its arcs use the same
 *      Met / Partial / Not met scale as the matrix, with full category names.
 *   3. One "Reports & evidence" flow: framework → scope → window → format.
 */
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { AgentGap, FrameworkMappingResponse, GovernanceScore, TenantSettingsRecord } from "@/lib/types"

const SCORE: GovernanceScore = {
  score: 75,
  grade: "C",
  computed_at: "2026-11-19T00:00:00Z",
  window_days: 30,
  total_active_agents: 2,
  frameworks_mapped: ["soc2", "eu_ai"],
  categories: [
    {
      id: "audit_trail",
      label: "Audit Trail",
      score: 20,
      max_score: 20,
      status: "pass",
      coverage_pct: 100,
      details: {},
      recommendations: [],
      satisfied_control_ids: ["SOC2-CC7.2"],
    },
    {
      id: "policy_enforcement",
      label: "Policy Enforcement",
      score: 15,
      max_score: 20,
      status: "warning",
      coverage_pct: 75,
      details: {},
      recommendations: ["Generate some traffic."],
    },
    {
      id: "data_classification",
      label: "Data Classification",
      score: 0,
      max_score: 10,
      status: "fail",
      coverage_pct: 0,
      details: {},
      recommendations: ["Add data_classes at registration."],
    },
    {
      id: "tool_declaration",
      label: "Tool Declaration",
      score: 0,
      max_score: 10,
      status: "fail",
      coverage_pct: 0,
      details: {},
      recommendations: ["Add declared_tools at registration."],
    },
  ],
}

const ctrl = (id: string, status: "pass" | "partial" | "fail", cats: string[]) => ({
  control_id: id,
  control_name: `Control ${id}`,
  status,
  mapped_categories: cats,
  evidence: [],
  validation_level: "direct" as const,
  platform_evidence: "Measured from audit events.",
})

const MAPPING: FrameworkMappingResponse = {
  governance_score: 75,
  computed_at: "2026-11-19T00:00:00Z",
  frameworks: [
    {
      framework_id: "eu_ai",
      framework_name: "EU AI Act",
      compliance_pct: 85,
      controls: [ctrl("EU-1", "pass", ["audit_trail"]), ctrl("EU-2", "pass", ["policy_enforcement"])],
    },
    {
      framework_id: "soc2",
      framework_name: "SOC 2 Type II",
      compliance_pct: 62,
      controls: [ctrl("SOC2-CC6.1", "pass", ["policy_enforcement"]), ctrl("SOC2-CC7.2", "partial", ["audit_trail"])],
    },
    {
      framework_id: "owasp",
      framework_name: "OWASP Top 10 for LLM Applications",
      compliance_pct: 30,
      controls: [ctrl("LLM01", "fail", ["tool_declaration"])],
    },
  ],
}

const AGENTS: AgentGap[] = [
  {
    agent_id: "agent-1",
    agent_name: "billing-bot",
    status: "active",
    audit_trail: true,
    policy_enforced: false,
    revocation_ready: true,
    hitl_configured: false,
    data_classified: false,
    tools_declared: false,
    overall_score: 45,
    recommendations: [],
  },
  {
    agent_id: "agent-2",
    agent_name: "support-bot",
    status: "active",
    audit_trail: true,
    policy_enforced: true,
    revocation_ready: true,
    hitl_configured: false,
    data_classified: false,
    tools_declared: false,
    overall_score: 50,
    recommendations: [],
  },
]

const SETTINGS = {
  tenant_id: "t-1",
  compliance_profile: "standard",
  effective_compliance_profile: "standard",
  effective_compliance_framework: "SOC 2 Type II",
  effective_compliance_description: "Default SOC 2 baseline.",
  effective_retention_hot_days: 365,
  effective_retention_cold_days: 2555,
  effective_required_audit_fields: ["a", "b", "c"],
  effective_required_alerts: ["x"],
  effective_control_ids: ["SOC2-CC6.1", "SOC2-CC7.2"],
  masking_mode_degraded: true,
  effective_compliance_warnings: [
    { code: "mode_degraded", message: "Masking is degraded to redact.", severity: "warning" },
  ],
} as unknown as TenantSettingsRecord

const governanceScore = vi.fn()
const frameworkMapping = vi.fn()
const agentGaps = vi.fn()
const evidenceRiver = vi.fn()
const governanceReport = vi.fn()
const soc2 = vi.fn()
const pciDss = vi.fn()
const hipaa = vi.fn()
const report = vi.fn()
const reportBlob = vi.fn()
const settingsGet = vi.fn()

vi.mock("@/lib/api", () => ({
  api: {
    tenant: {
      compliance: {
        governanceScore: (...a: unknown[]) => governanceScore(...a),
        frameworkMapping: (...a: unknown[]) => frameworkMapping(...a),
        agentGaps: (...a: unknown[]) => agentGaps(...a),
        evidenceRiver: (...a: unknown[]) => evidenceRiver(...a),
        governanceReport: (...a: unknown[]) => governanceReport(...a),
        soc2: (...a: unknown[]) => soc2(...a),
        pciDss: (...a: unknown[]) => pciDss(...a),
        hipaa: (...a: unknown[]) => hipaa(...a),
        report: (...a: unknown[]) => report(...a),
        reportBlob: (...a: unknown[]) => reportBlob(...a),
      },
    },
    tenantSettings: { get: (...a: unknown[]) => settingsGet(...a) },
  },
}))

vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({ user: { tenant_id: "t-1", email: "a@b.c", role: "admin" }, isAdmin: true, isLoading: false }),
}))

vi.mock("next/link", () => ({
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  default: ({ href, children, ...rest }: any) => (
    <a href={typeof href === "string" ? href : "#"} {...rest}>
      {children}
    </a>
  ),
}))

const printDocument = vi.fn()
const downloadJson = vi.fn()
const downloadBlob = vi.fn()
vi.mock("@/components/compliance/print-report", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/components/compliance/print-report")>()
  return {
    ...actual,
    printDocument: (...a: unknown[]) => printDocument(...a),
    downloadJson: (...a: unknown[]) => downloadJson(...a),
    downloadBlob: (...a: unknown[]) => downloadBlob(...a),
  }
})

// Static import (after the hoisted mocks): loading the page's module graph
// takes ~3s solo and far longer under the full parallel suite. A dynamic
// import inside `renderPage` charged that to the first test, which then hit
// the 20s timeout in the full run only. Imported here, it happens while the
// file is collected, outside any test's timeout.
import CompliancePage from "@/app/(dashboard)/tenant/compliance/page"

async function renderPage() {
  const Page = CompliancePage
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <Page />
    </QueryClientProvider>,
  )
}

async function pickOption(triggerTestId: string, name: RegExp | string) {
  fireEvent.click(screen.getByTestId(triggerTestId))
  const option = await screen.findByRole("option", { name })
  option.focus()
  fireEvent.keyDown(option, { key: "Enter" })
  await waitFor(() => expect(screen.queryByRole("listbox")).toBeNull())
}

beforeEach(() => {
  for (const m of [governanceScore, frameworkMapping, agentGaps, evidenceRiver, governanceReport, soc2, pciDss, hipaa, report, reportBlob, settingsGet, printDocument, downloadJson, downloadBlob]) {
    m.mockReset()
  }
  governanceScore.mockResolvedValue(SCORE)
  frameworkMapping.mockResolvedValue(MAPPING)
  agentGaps.mockResolvedValue({ agents: AGENTS, total: 2, window_days: 30, computed_at: "" })
  evidenceRiver.mockResolvedValue({ window_days: 30, bucket_seconds: 86_400, buckets: [], drift_events: [] })
  settingsGet.mockResolvedValue(SETTINGS)
})

describe("Compliance dashboard — lead", () => {
  it("leads with the score, top gaps (deep-linked) and the framework matrix", async () => {
    await renderPage()

    expect(screen.getByRole("heading", { level: 1, name: "Compliance" })).toBeInTheDocument()
    expect(await screen.findByTestId("compliance-score-gauge")).toHaveAttribute("data-intent", "warn")

    const gaps = await screen.findByTestId("compliance-top-gaps")
    // Worst first, passing categories left out.
    const rows = within(gaps).getAllByTestId(/^compliance-gap-[a-z_]+$/)
    expect(rows.map((r) => r.getAttribute("data-testid"))).toEqual([
      "compliance-gap-data_classification",
      "compliance-gap-tool_declaration",
      "compliance-gap-policy_enforcement",
    ])
    expect(screen.getByTestId("compliance-gap-data_classification-link")).toHaveAttribute(
      "href",
      "/tenant/settings/classifications",
    )
    await waitFor(() =>
      expect(screen.getByTestId("compliance-gap-tool_declaration-link")).toHaveAttribute("href", "/agents/agent-1"),
    )
    expect(screen.getByTestId("compliance-gap-tool_declaration-link")).toHaveTextContent("Declare tools for billing-bot")
    expect(within(gaps).getByText("+1 more agent")).toBeInTheDocument()
    // Only agent-1 lacks a policy.
    expect(screen.getByTestId("compliance-gap-policy_enforcement-link")).toHaveAttribute("href", "/agents/agent-1")
    // snake_case in backend advice reads as words.
    expect(within(gaps).getByText("Add data classes at registration.")).toBeInTheDocument()

    expect(await screen.findByTestId("compliance-framework-eu_ai")).toBeInTheDocument()
    expect(screen.getByTestId("compliance-framework-matrix")).toHaveTextContent("1/3 met")
  })

  it("shows the profile read-only with a Change link and no API-path copy", async () => {
    const { container } = await renderPage()
    const panel = await screen.findByTestId("compliance-profile-panel")
    await within(panel).findByText("Default SOC 2 baseline.")
    expect(within(panel).getByText("1 year")).toBeInTheDocument()
    expect(within(panel).getByText("7 years")).toBeInTheDocument()
    expect(screen.getByTestId("compliance-profile-picker")).toBeInTheDocument()
    expect(screen.getByTestId("compliance-profile-change")).toHaveAttribute("href", "/tenant/settings/compliance")
    expect(screen.queryByTestId("compliance-profile-select")).toBeNull()
    expect(screen.getByTestId("masking-mode-degraded-banner")).toBeInTheDocument()
    expect(screen.getByTestId("compliance-warnings")).toHaveTextContent("Masking is degraded to redact.")

    const text = container.textContent ?? ""
    expect(text).not.toMatch(/POST \/|\/compliance\/evidence-pack|ControlSpec|crypto-shred/)
  })

  it("labels the window 'Last 30 days' and links Breach investigation", async () => {
    await renderPage()
    expect(screen.getByTestId("compliance-window")).toHaveTextContent("Last 30 days")
    expect(screen.getByTestId("compliance-breach-link")).toHaveTextContent("Breach investigation")
    expect(screen.getByTestId("compliance-breach-link")).toHaveAttribute(
      "href",
      "/tenant/compliance/breach-investigation",
    )
    await pickOption("compliance-window", "Last 90 days")
    await waitFor(() => expect(governanceScore).toHaveBeenLastCalledWith(90))
  })

  it("renders the empty state when no agents are active", async () => {
    governanceScore.mockResolvedValue({ ...SCORE, total_active_agents: 0 })
    await renderPage()
    expect(await screen.findByTestId("compliance-empty")).toBeInTheDocument()
    expect(screen.queryByTestId("compliance-framework-matrix")).toBeNull()
  })
})

describe("Compliance dashboard — Explore crosswalk", () => {
  it("is collapsed by default and its arcs agree with the matrix", async () => {
    await renderPage()
    const card = await screen.findByTestId("compliance-crosswalk")
    expect(card).toHaveAttribute("data-state", "closed")
    fireEvent.click(screen.getByTestId("compliance-crosswalk-toggle"))
    expect(card).toHaveAttribute("data-state", "open")

    await screen.findByTestId("compliance-crosswalk-chart")
    for (const fw of MAPPING.frameworks) {
      const arc = screen.getByTestId(`crosswalk-framework-${fw.framework_id}`)
      const matrixCard = screen.getByTestId(`compliance-framework-${fw.framework_id}`)
      expect(arc.getAttribute("data-intent")).toBe(matrixCard.getAttribute("data-intent"))
      // The arc fill is a status token, not a bespoke hex.
      const fill = arc.querySelector('[data-slot="arc-fill"]') as SVGPathElement
      expect(fill.style.fill).toBe(`var(--status-${arc.getAttribute("data-intent")}-fg)`)
    }
    expect(screen.getByTestId("crosswalk-framework-eu_ai")).toHaveAttribute("data-intent", "ok")
    expect(screen.getByTestId("crosswalk-framework-soc2")).toHaveAttribute("data-intent", "warn")
    expect(screen.getByTestId("crosswalk-framework-owasp")).toHaveAttribute("data-intent", "danger")
    expect(screen.getByTestId("crosswalk-category-data_classification")).toHaveAttribute("data-intent", "danger")

    // Full category names, no three-letter sigils.
    const chart = screen.getByTestId("compliance-crosswalk-chart")
    expect(within(chart).getByText("Data Classification")).toBeInTheDocument()
    expect(within(chart).getByText("Policy Enforcement")).toBeInTheDocument()
    expect(within(chart).queryByText("DAT")).toBeNull()
  })

  it("hovering a category in the score list shows its readout", async () => {
    await renderPage()
    fireEvent.mouseEnter(await screen.findByTestId("compliance-score-category-policy_enforcement"))
    expect(screen.getByTestId("compliance-category-readout")).toHaveTextContent("Policy Enforcement")
    expect(screen.getByTestId("compliance-category-readout")).toHaveTextContent("Partial")
  })
})

describe("Compliance dashboard — Reports & evidence", () => {
  it("is the only report flow", async () => {
    await renderPage()
    expect(await screen.findAllByTestId("compliance-reports")).toHaveLength(1)
    expect(screen.queryByText(/Traditional Framework Reports/i)).toBeNull()
    expect(screen.queryByText(/^Audit Evidence$/)).toBeNull()
    expect(screen.queryByText(/Governance Compliance Report$/)).toBeNull()
  })

  it("generates an All-governance PDF summary for the chosen scope and window", async () => {
    governanceReport.mockResolvedValue({
      report_id: "rep-1",
      generated_at: "2026-11-19T00:00:00Z",
      scope: "agent",
      scope_detail: "Agent billing-bot",
      window_days: 14,
      governance_score: SCORE,
      framework_mappings: MAPPING.frameworks,
      agent_gaps: [],
      summary: {
        total_agents: 1,
        agents_compliant: 0,
        agents_at_risk: 1,
        top_gaps: ["Tool Declaration (1 agent)"],
        frameworks_passing: 1,
        frameworks_total: 3,
      },
    })
    await renderPage()
    await screen.findByTestId("compliance-reports")

    await pickOption("compliance-report-scope", "One agent")
    expect(screen.getByTestId("compliance-report-generate")).toBeDisabled()
    fireEvent.change(screen.getByTestId("compliance-report-scope-id"), { target: { value: "agent-1" } })
    await pickOption("compliance-report-window", "Last 14 days")
    fireEvent.click(screen.getByTestId("compliance-report-generate"))

    await waitFor(() =>
      expect(governanceReport).toHaveBeenCalledWith({ windowDays: 14, scope: "agent", scopeId: "agent-1" }),
    )
    const result = await screen.findByTestId("compliance-report-result")
    await within(result).findByText("Tool Declaration (1 agent)")

    fireEvent.click(screen.getByTestId("compliance-report-download-pdf"))
    expect(printDocument).toHaveBeenCalledTimes(1)
    const doc = printDocument.mock.calls[0][0] as { title: string; sections: { heading: string }[] }
    expect(doc.title).toBe("Governance compliance report")
    expect(doc.sections.map((s) => s.heading)).toContain("Frameworks")

    fireEvent.click(screen.getByTestId("compliance-report-download-json"))
    expect(downloadJson).toHaveBeenCalledWith(expect.objectContaining({ report_id: "rep-1" }), "rep-1.json")
  })

  it("framework reports fix scope and window, and call the framework endpoint", async () => {
    soc2.mockResolvedValue({
      generated_at: "2026-11-19T00:00:00Z",
      period_start: "2025-11-19T00:00:00Z",
      period_end: "2026-11-19T00:00:00Z",
      window_days: 365,
      sections: [
        { control_id: "CC6.1", control_name: "Access", status: "pass", evidence: [], findings: [] },
        { control_id: "CC7.2", control_name: "Monitoring", status: "fail", evidence: [], findings: ["gap"] },
      ],
    })
    await renderPage()
    await screen.findByTestId("compliance-reports")
    await pickOption("compliance-report-source", "SOC 2 Type II")

    expect(screen.getByTestId("compliance-report-window")).toHaveTextContent("Last 12 months")
    expect(screen.getByTestId("compliance-report-window")).toBeDisabled()
    expect(screen.getByTestId("compliance-report-scope")).toBeDisabled()

    fireEvent.click(screen.getByTestId("compliance-report-generate"))
    await waitFor(() => expect(soc2).toHaveBeenCalledTimes(1))
    const result = await screen.findByTestId("compliance-report-framework-soc2")
    expect(result).toHaveTextContent("1/2 controls passed")
    expect(screen.getByTestId("compliance-report-period")).toHaveTextContent(/2025.*2026/)
    fireEvent.click(screen.getByTestId("compliance-report-download-pdf"))
    const doc = printDocument.mock.calls[0][0] as { title: string; subtitle?: string }
    expect(doc.title).toBe("SOC 2 Type II compliance report")
    expect(doc.subtitle).toMatch(/^Covers .*2025.*2026/)
  })

  it("HIPAA reports label their six-year lookback and state the period covered", async () => {
    hipaa.mockResolvedValue({
      generated_at: "2026-11-19T00:00:00Z",
      period_start: "2020-11-20T00:00:00Z",
      period_end: "2026-11-19T00:00:00Z",
      window_days: 2190,
      sections: [{ control_id: "164.312(b)", control_name: "Audit controls", status: "pass", evidence: [], findings: [] }],
    })
    await renderPage()
    await screen.findByTestId("compliance-reports")
    await pickOption("compliance-report-source", "HIPAA")

    expect(screen.getByTestId("compliance-report-window")).toHaveTextContent("Last 6 years")
    expect(screen.getByTestId("compliance-report-window")).not.toHaveTextContent("12 months")
    expect(screen.getByTestId("compliance-report-window-hint")).not.toHaveTextContent(/months|years/)

    fireEvent.click(screen.getByTestId("compliance-report-generate"))
    await waitFor(() => expect(hipaa).toHaveBeenCalledTimes(1))
    await screen.findByTestId("compliance-report-framework-hipaa")
    expect(screen.getByTestId("compliance-report-period")).toHaveTextContent(/2020.*2026/)
    fireEvent.click(screen.getByTestId("compliance-report-download-pdf"))
    const doc = printDocument.mock.calls[0][0] as { title: string; subtitle?: string }
    expect(doc.title).toBe("HIPAA compliance report")
    expect(doc.subtitle).toMatch(/^Covers .*2020.*2026/)
  })

  it("CSV evidence previews and downloads the audit slice for the window", async () => {
    report.mockResolvedValue({
      report_type: "access",
      generated_at: "",
      evidence: { summary: [{ event_type: "policy_decision", count: 4, avg_risk_score: 0.1 }], high_risk_events: [] },
    })
    reportBlob.mockResolvedValue(new Blob(["a,b\n"], { type: "text/csv" }))
    await renderPage()
    await screen.findByTestId("compliance-reports")
    await pickOption("compliance-report-format", "CSV evidence")
    await pickOption("compliance-report-evidence-type", /Access decisions/)

    expect(screen.getByTestId("compliance-report-source")).toHaveTextContent("Audit evidence")

    fireEvent.click(screen.getByTestId("compliance-report-generate"))
    await waitFor(() =>
      expect(report).toHaveBeenCalledWith(expect.objectContaining({ type: "access", format: "json" })),
    )
    const from = (report.mock.calls[0][0] as { from: string }).from
    const days = (Date.now() - new Date(from).getTime()) / 86_400_000
    expect(days).toBeGreaterThan(29.9)
    expect(days).toBeLessThan(30.1)
    await within(await screen.findByTestId("compliance-report-result")).findByText("4 events")

    fireEvent.click(screen.getByTestId("compliance-report-download-csv"))
    await waitFor(() =>
      expect(reportBlob).toHaveBeenCalledWith(expect.objectContaining({ type: "access", format: "csv" })),
    )
    await waitFor(() => expect(downloadBlob).toHaveBeenCalledTimes(1))
  })
})

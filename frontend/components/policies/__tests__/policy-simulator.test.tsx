import { fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import { TooltipProvider } from "@/components/ui/tooltip"
import type { Agent, PolicySimResult, PolicySimulateRequest } from "@/lib/types"

vi.mock("sonner", () => ({
  toast: { success: vi.fn(), error: vi.fn(), info: vi.fn(), warning: vi.fn() },
}))

const simulateMock = vi.fn()
const schemaHistoryMock = vi.fn()
const schemaMock = vi.fn()
const scopesMock = vi.fn()
const userTiersMock = vi.fn()

vi.mock("@/lib/api", () => ({
  api: {
    policies: { simulate: (...a: unknown[]) => simulateMock(...a) },
    agents: {
      schemaHistory: (...a: unknown[]) => schemaHistoryMock(...a),
      schema: (...a: unknown[]) => schemaMock(...a),
      scopes: (...a: unknown[]) => scopesMock(...a),
    },
    userTiers: { get: (...a: unknown[]) => userTiersMock(...a) },
  },
}))

import {
  PolicySimulator,
  describeMatch,
  verdictOf,
  type PolicySimulatorProps,
} from "@/components/policies/policy-simulator"

const AGENTS = [
  { agent_id: "agent-1", name: "billing-bot" },
  { agent_id: "agent-2", name: "support-bot" },
] as unknown as Agent[]

function renderSim(props: Partial<PolicySimulatorProps> = {}) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } } })
  const all: PolicySimulatorProps = {
    workspaceId: "ws-1",
    projectId: "proj-1",
    tenantId: "tenant-1",
    agentId: "agent-1",
    agents: AGENTS,
    ...props,
  }
  const ui = (p: PolicySimulatorProps): ReactNode => (
    <QueryClientProvider client={qc}>
      <TooltipProvider>
        <PolicySimulator {...p} />
      </TooltipProvider>
    </QueryClientProvider>
  )
  const r = render(ui(all))
  return { ...r, rerenderWith: (next: Partial<PolicySimulatorProps>) => r.rerender(ui({ ...all, ...next })) }
}

async function pickAction(optionId: string) {
  fireEvent.click(screen.getByTestId("sim-action-select"))
  fireEvent.keyDown(await screen.findByTestId(`sim-action-option-${optionId}`), { key: "Enter" })
  await waitFor(() => expect(screen.queryByTestId(`sim-action-option-${optionId}`)).not.toBeInTheDocument())
}

function lastBody(): PolicySimulateRequest {
  return simulateMock.mock.calls[simulateMock.mock.calls.length - 1][2] as PolicySimulateRequest
}

beforeEach(() => {
  vi.clearAllMocks()
  schemaHistoryMock.mockResolvedValue({ entries: [{ applied_at: "2026-01-01T00:00:00Z" }] })
  schemaMock.mockResolvedValue({ scoping_dimension: "customer_id" })
  scopesMock.mockResolvedValue({
    entries: [
      { value: "acme.com", metadata: { display_name: "Acme" }, first_seen_at: "", last_seen_at: "", event_count: 3 },
      { value: "old.io", metadata: {}, first_seen_at: "", last_seen_at: "", event_count: 1, archived_at: "2026-01-01" },
    ],
  })
  userTiersMock.mockResolvedValue({ user_tier_vocab: ["free", "enterprise"] })
  simulateMock.mockResolvedValue({ outcome: "Allow", rule_id: "policy0" } satisfies PolicySimResult)
})

describe("PolicySimulator — the question as a sentence", () => {
  it("runs a plain-language question and shows a large Allowed verdict with the rule in words", async () => {
    renderSim()
    const sentence = screen.getByTestId("sim-sentence")
    expect(within(sentence).getByText("Can")).toBeInTheDocument()
    expect(screen.getByTestId("sim-agent-select")).toHaveTextContent("billing-bot")

    await pickAction("http.get")
    expect(screen.getByTestId("sim-action-select")).toHaveTextContent("Read a web page")
    fireEvent.change(screen.getByLabelText("Resource"), { target: { value: "api.stripe.com" } })
    fireEvent.change(screen.getByTestId("sim-principal-customer-id"), { target: { value: "acme.com" } })
    fireEvent.change(screen.getByTestId("sim-principal-user-tier"), { target: { value: "enterprise" } })
    fireEvent.click(screen.getByRole("button", { name: /run simulation/i }))

    const verdict = await screen.findByTestId("sim-verdict")
    expect(verdict).toHaveAttribute("data-verdict", "allowed")
    expect(screen.getByTestId("sim-verdict-badge")).toHaveTextContent("Allowed")
    expect(screen.getByText("Request permitted")).toBeInTheDocument()
    expect(screen.getByTestId("sim-verdict-sentence")).toHaveTextContent(
      "billing-bot can read a web page on api.stripe.com (as customer acme.com, enterprise tier).",
    )
    expect(screen.getByTestId("sim-verdict-rule")).toHaveTextContent("A permit rule in the saved policy allows this.")
    expect(within(verdict).getByText("Tested against: Saved policy")).toBeInTheDocument()

    expect(simulateMock).toHaveBeenCalledWith("ws-1", "proj-1", {
      agent_id: "agent-1",
      action: "http.get",
      resource: "api.stripe.com",
      context: { customer_id: "acme.com", user_tier: "enterprise" },
    })
  })

  it("describes the run that produced the verdict, not later edits, and restores customer/tier from history", async () => {
    renderSim()
    await pickAction("http.get")
    fireEvent.change(screen.getByLabelText("Resource"), { target: { value: "api.stripe.com" } })
    fireEvent.change(screen.getByTestId("sim-principal-customer-id"), { target: { value: "acme.com" } })
    fireEvent.change(screen.getByTestId("sim-principal-user-tier"), { target: { value: "enterprise" } })
    fireEvent.click(screen.getByRole("button", { name: /run simulation/i }))
    await screen.findByTestId("sim-verdict")
    const first = "billing-bot can read a web page on api.stripe.com (as customer acme.com, enterprise tier)."
    expect(screen.getByTestId("sim-verdict-sentence")).toHaveTextContent(first)

    // Editing the principal fields without re-running leaves the verdict text alone.
    fireEvent.change(screen.getByTestId("sim-principal-customer-id"), { target: { value: "globex.io" } })
    fireEvent.change(screen.getByTestId("sim-principal-user-tier"), { target: { value: "" } })
    expect(screen.getByTestId("sim-verdict-sentence")).toHaveTextContent(first)

    // A second run with the new fields.
    fireEvent.click(screen.getByRole("button", { name: /run simulation/i }))
    await waitFor(() =>
      expect(screen.getByTestId("sim-verdict-sentence")).toHaveTextContent(
        "billing-bot can read a web page on api.stripe.com (as customer globex.io).",
      ),
    )

    // Restoring the first run from history restores its customer and tier too.
    fireEvent.click(screen.getByRole("button", { name: /history \(2\)/i }))
    const entries = screen.getAllByRole("button", { name: /read a web page on api\.stripe\.com/i })
    fireEvent.click(entries[entries.length - 1])
    expect(screen.getByTestId("sim-verdict-sentence")).toHaveTextContent(first)
    expect(screen.getByTestId("sim-principal-customer-id")).toHaveValue("acme.com")
    expect(screen.getByTestId("sim-principal-user-tier")).toHaveValue("enterprise")
  })

  it("offers customer and tier suggestions without requiring them", async () => {
    renderSim()
    await waitFor(() => expect(document.querySelectorAll("#sim-customer-options option")).toHaveLength(1))
    expect(document.querySelector("#sim-customer-options option")).toHaveAttribute("value", "acme.com")
    await waitFor(() =>
      expect(Array.from(document.querySelectorAll("#sim-tier-options option")).map(o => o.getAttribute("value"))).toEqual([
        "free",
        "enterprise",
      ]),
    )
    expect(scopesMock).toHaveBeenCalledWith("agent-1", "customer_id", { limit: 50 })
    // No context at all when customer / tier / capabilities are blank.
    await pickAction("mcp.tool.call")
    fireEvent.change(screen.getByLabelText("Resource"), { target: { value: "search_issues" } })
    fireEvent.click(screen.getByRole("button", { name: /run simulation/i }))
    await screen.findByTestId("sim-verdict")
    expect(lastBody()).toEqual({ agent_id: "agent-1", action: "mcp.tool.call", resource: "search_issues" })
  })

  it("says Blocked and why — a forbid rule, or the default deny", async () => {
    simulateMock.mockResolvedValueOnce({ outcome: "Deny", rule_id: "policy2" })
    renderSim()
    await pickAction("http.delete")
    fireEvent.change(screen.getByLabelText("Resource"), { target: { value: "api.stripe.com" } })
    fireEvent.click(screen.getByRole("button", { name: /run simulation/i }))
    await screen.findByText("Request blocked")
    expect(screen.getByTestId("sim-verdict-badge")).toHaveTextContent("Blocked")
    expect(screen.getByTestId("sim-verdict-badge")).toHaveAttribute("data-intent", "danger")
    expect(screen.getByTestId("sim-verdict-sentence")).toHaveTextContent("billing-bot can't delete data on a website on api.stripe.com.")
    expect(screen.getByTestId("sim-verdict-rule")).toHaveTextContent("A forbid rule in the saved policy blocks this.")

    simulateMock.mockResolvedValueOnce({ outcome: "Deny" })
    fireEvent.click(screen.getByRole("button", { name: /run simulation/i }))
    await waitFor(() =>
      expect(screen.getByTestId("sim-verdict-rule")).toHaveTextContent("No rule allows this, so it is blocked by default."),
    )
  })

  it("says Needs approval when a require_hitl rule decides", async () => {
    simulateMock.mockResolvedValueOnce({ outcome: "Deny", rule_id: "policy1", advice: ["require_hitl:approvals=2,timeout=300"] })
    renderSim()
    await pickAction("tool:write")
    fireEvent.change(screen.getByLabelText("Resource"), { target: { value: "create_ticket" } })
    fireEvent.click(screen.getByRole("button", { name: /run simulation/i }))
    await screen.findByText("Request needs approval")
    expect(screen.getByTestId("sim-verdict-badge")).toHaveTextContent("Needs approval")
    expect(screen.getByTestId("sim-verdict-badge")).toHaveAttribute("data-intent", "pending")
    expect(screen.getByTestId("sim-verdict-rule")).toHaveTextContent(
      "A rule asks a person to approve this before it runs (2 approvals · times out after 5 min).",
    )
    expect(screen.getByTestId("sim-result-advice")).toHaveTextContent("require_hitl:approvals=2,timeout=300")
  })

  it("names an @id rule from the saved policy in plain words", async () => {
    simulateMock.mockResolvedValueOnce({ outcome: "Deny", rule_id: "no-deletes" })
    renderSim({
      savedPolicyText: [
        "permit (principal, action, resource);",
        '@id("no-deletes")',
        'forbid (principal, action == Agentum::Action::"http.delete", resource);',
      ].join("\n"),
    })
    await pickAction("http.delete")
    fireEvent.change(screen.getByLabelText("Resource"), { target: { value: "api.stripe.com" } })
    fireEvent.click(screen.getByRole("button", { name: /run simulation/i }))
    await waitFor(() =>
      expect(screen.getByTestId("sim-verdict-rule")).toHaveTextContent("Rule “no-deletes” (line 3) blocks: delete data on a website."),
    )
  })
})

describe("PolicySimulator — raw request, draft toggle, agent", () => {
  it("keeps the raw fields behind 'Edit raw request' and mirrors them in the sentence", async () => {
    renderSim()
    const raw = screen.getByTestId("sim-raw-request")
    expect(raw.tagName).toBe("DETAILS")
    expect(raw).not.toHaveAttribute("open")
    // Raw action id → the sentence picker shows its plain label.
    fireEvent.change(screen.getByLabelText("Action"), { target: { value: "http.post" } })
    expect(screen.getByTestId("sim-action-select")).toHaveTextContent("Send data to a website")
    // A custom id still reads in words.
    fireEvent.change(screen.getByLabelText("Action"), { target: { value: "tool:Bash:git" } })
    expect(screen.getByTestId("sim-action-select")).toHaveTextContent("git (via Bash)")
    fireEvent.change(screen.getByTestId("sim-principal-capabilities"), { target: { value: "cap.http, cap.mcp" } })
    fireEvent.change(screen.getByLabelText("Resource"), { target: { value: "repo" } })
    expect(JSON.parse(screen.getByTestId("sim-raw-preview").textContent ?? "{}")).toEqual({
      agent_id: "agent-1",
      action: "tool:Bash:git",
      resource: "repo",
      context: { capabilities: ["cap.http", "cap.mcp"] },
    })
    // Quick picks still set the raw id.
    fireEvent.click(within(raw).getByRole("button", { name: "mcp.tool.call" }))
    expect(screen.getByLabelText("Action")).toHaveValue("mcp.tool.call")
  })

  it("renders 'Test my draft' disabled and never sends the draft", async () => {
    renderSim({ draftText: "forbid (principal, action, resource);", canTestDraft: true })
    expect(screen.getByTestId("simulator-scope-note")).toHaveTextContent("Tested against: Saved policy")
    const toggle = screen.getByRole("switch", { name: "Test my draft" })
    expect(toggle).toHaveAttribute("aria-disabled", "true")
    fireEvent.click(toggle)
    await pickAction("http.get")
    fireEvent.change(screen.getByLabelText("Resource"), { target: { value: "x.com" } })
    fireEvent.click(screen.getByRole("button", { name: /run simulation/i }))
    await screen.findByTestId("sim-verdict")
    expect(lastBody().policy_source).toBeUndefined()
    expect(screen.getByTestId("simulator-scope-note")).toHaveTextContent("Saved policy")
  })

  it("lets the operator pick another agent, and follows the edited agent when it changes", async () => {
    const { rerenderWith } = renderSim()
    fireEvent.click(screen.getByTestId("sim-agent-select"))
    fireEvent.keyDown(await screen.findByTestId("sim-agent-option-agent-2"), { key: "Enter" })
    await waitFor(() => expect(screen.getByTestId("sim-agent-select")).toHaveTextContent("support-bot"))
    await pickAction("http.get")
    fireEvent.change(screen.getByLabelText("Resource"), { target: { value: "x.com" } })
    fireEvent.click(screen.getByRole("button", { name: /run simulation/i }))
    await screen.findByTestId("sim-verdict")
    expect(lastBody().agent_id).toBe("agent-2")
    expect(screen.getByTestId("sim-verdict-sentence")).toHaveTextContent("support-bot can read a web page on x.com.")

    rerenderWith({ agentId: "agent-1" })
    // Same prop as before → no change; a different edited agent resets it.
    rerenderWith({ agentId: "agent-2" })
    rerenderWith({ agentId: "agent-1" })
    await waitFor(() => expect(screen.getByTestId("sim-agent-select")).toHaveTextContent("billing-bot"))
  })

  it("shows the empty state when there is no agent", () => {
    renderSim({ agentId: "" })
    expect(screen.getByText("Select an agent to simulate.")).toBeInTheDocument()
  })
})

describe("verdictOf / describeMatch", () => {
  it("classifies outcomes", () => {
    expect(verdictOf({ outcome: "Allow" })).toBe("allowed")
    expect(verdictOf({ outcome: "Deny" })).toBe("blocked")
    expect(verdictOf({ outcome: "Deny", advice: ["require_hitl"] })).toBe("approval")
    expect(verdictOf({ outcome: "Deny", advice: ["require_hitl_typo"] })).toBe("blocked")
  })

  it("explains a structural deny with a reason", () => {
    expect(describeMatch({ outcome: "Deny", reason: "tool not declared" })).toBe("Blocked before any policy rule applied.")
  })
})

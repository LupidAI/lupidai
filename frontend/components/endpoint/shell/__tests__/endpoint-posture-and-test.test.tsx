/**
 * Task H — EndpointPostureCard (current posture, pending-approval surface,
 * write call) and TestCommandBox (per-command breakdown, draft vs live,
 * unanalyzable + base-shell notes, staging).
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({ role: "admin", isLoading: false, isAdmin: true, isOwner: false, isSuperAdmin: false, user: { tenant_id: "t1" } }),
}))
vi.mock("next/link", () => ({
  default: ({ href, children, ...rest }: { href: string; children: ReactNode }) => (
    <a href={href} {...rest}>{children}</a>
  ),
}))
vi.mock("sonner", () => ({ toast: { success: vi.fn(), info: vi.fn(), error: vi.fn() } }))
const getById = vi.fn()
const update = vi.fn()
const revList = vi.fn()
const simulate = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    agents: { getById: (...a: unknown[]) => getById(...a), update: (...a: unknown[]) => update(...a) },
    revisions: { list: (...a: unknown[]) => revList(...a) },
    endpointCommands: { simulate: (...a: unknown[]) => simulate(...a) },
  },
}))

import { EndpointPostureCard } from "../endpoint-posture-card"
import { TestCommandBox } from "../test-command-box"

function wrap(node: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return render(<QueryClientProvider client={qc}>{node}</QueryClientProvider>)
}

beforeEach(() => {
  getById.mockReset().mockResolvedValue({ agent_id: "a1", governance_posture: "enforce" })
  revList.mockReset().mockResolvedValue([])
  update.mockReset()
  simulate.mockReset()
})

describe("EndpointPostureCard", () => {
  it("shows the current posture and the one-line meaning of Observe", async () => {
    wrap(<EndpointPostureCard wsId="w1" pId="p1" agentId="a1" />)
    await waitFor(() => expect(screen.getByTestId("endpoint-posture-current")).toHaveTextContent("Enforce"))
    expect(screen.getByTestId("endpoint-posture-observe")).toHaveTextContent(/Policy denies don't block/)
    expect(screen.getByTestId("endpoint-posture-enforce")).toBeDisabled()
  })

  it("keeps the Observe option to one line and puts the exceptions in an info popover (#27)", async () => {
    wrap(<EndpointPostureCard wsId="w1" pId="p1" agentId="a1" />)
    await waitFor(() => expect(screen.getByTestId("endpoint-posture-current")).toHaveTextContent("Enforce"))
    const observe = screen.getByTestId("endpoint-posture-observe")
    expect(observe).not.toHaveTextContent(/suspended or deactivated/)
    expect(observe).not.toHaveTextContent(/24 hours/)
    expect(screen.queryByTestId("endpoint-posture-info-content")).toBeNull()

    fireEvent.click(screen.getByRole("button", { name: "About Observe and Enforce" }))
    const info = await screen.findByTestId("endpoint-posture-info-content")
    expect(info).toHaveTextContent(/suspended or deactivated agent stays blocked/)
    expect(info).toHaveTextContent(/falls back to Enforce if the engine can't sync for 24 hours/)
  })

  it("titles the card in sentence case, with no uppercase eyebrow (#27)", async () => {
    wrap(<EndpointPostureCard wsId="w1" pId="p1" agentId="a1" />)
    const title = screen.getByRole("heading", { name: "Posture" })
    expect(title.className).not.toMatch(/\buppercase\b/)
    expect(screen.getByTestId("endpoint-posture-card").querySelector(".uppercase")).toBeNull()
  })

  it("surfaces a queued posture change and locks the toggle", async () => {
    getById.mockResolvedValue({ agent_id: "a1", governance_posture: "enforce",
      pending_posture_change: { revision_id: "r9", to: "observe", state: "awaiting_approval" } })
    wrap(<EndpointPostureCard wsId="w1" pId="p1" agentId="a1" />)
    expect(await screen.findByTestId("endpoint-posture-pending")).toBeInTheDocument()
    expect(screen.getByTestId("endpoint-posture-observe")).toBeDisabled()
  })

  it("requests the switch through the agent update route", async () => {
    update.mockResolvedValue({ outcome: "queued_awaiting_approval", revision_id: "r1" })
    wrap(<EndpointPostureCard wsId="w1" pId="p1" agentId="a1" />)
    await waitFor(() => expect(screen.getByTestId("endpoint-posture-observe")).toBeEnabled())
    fireEvent.click(screen.getByTestId("endpoint-posture-observe"))
    await waitFor(() => expect(update).toHaveBeenCalledWith("w1", "p1", "a1", { governance_posture: "observe" }))
  })
})

const simResult = {
  overall: "deny",
  base_action: { action: "tool:bash", verdict: "allow" },
  commands: [
    { action: "tool:bash:kubectl:get", bin: "kubectl", verb: "get", verdict: "allow", tier: "low", tier_source: "catalog", hard_floor: false, catalog_example: "kubectl get" },
    { action: "tool:bash:grep", bin: "grep", verb: null, verdict: "deny", deny_kind: "default_deny", tier: "low", tier_source: "catalog", hard_floor: false, catalog_example: "grep" },
    { action: "tool:bash:curl", bin: "curl", verb: null, verdict: "deny", deny_kind: "hard_floor", tier: "high", tier_source: "catalog", hard_floor: true, catalog_example: "curl" },
  ],
  note: "Replays central Cedar + parser only.",
}

describe("TestCommandBox", () => {
  it("shows a per-command breakdown against the live policy", async () => {
    simulate.mockResolvedValue(simResult)
    wrap(<TestCommandBox wsId="w1" pId="p1" agentId="a1" />)
    fireEvent.change(screen.getByTestId("test-command-input"), { target: { value: "kubectl get pods | grep x" } })
    fireEvent.click(screen.getByTestId("test-command-run"))
    expect(await screen.findByTestId("test-command-overall")).toHaveAttribute("data-overall", "deny")
    expect(screen.getByTestId("test-command-row-tool:bash:grep")).toHaveTextContent("not allowed yet")
    expect(screen.getByTestId("test-command-row-tool:bash:curl")).toHaveTextContent("never allowed")
    expect(simulate).toHaveBeenCalledWith("w1", "p1", { agent_id: "a1", command: "kubectl get pods | grep x" })
  })

  it("tests against the draft when asked, and stages only default-denied catalogued commands", async () => {
    simulate.mockResolvedValue(simResult)
    const onStage = vi.fn()
    wrap(<TestCommandBox wsId="w1" pId="p1" agentId="a1" draftPolicy="permit(principal, action, resource);" onStage={onStage} />)
    fireEvent.click(screen.getByTestId("test-command-source-draft"))
    fireEvent.change(screen.getByTestId("test-command-input"), { target: { value: "grep x" } })
    fireEvent.click(screen.getByTestId("test-command-run"))
    await screen.findByTestId("test-command-breakdown")
    expect(simulate.mock.calls[0][2]).toMatchObject({ policy_source: "permit(principal, action, resource);" })
    expect(screen.queryByTestId("test-command-stage-tool:bash:curl")).not.toBeInTheDocument()
    fireEvent.click(screen.getByTestId("test-command-stage-tool:bash:grep"))
    expect(onStage).toHaveBeenCalledWith({ action: "tool:bash:grep", tier: "low", example: "grep" })
  })

  it("explains unanalyzable commands with plain language + a rewrite hint, not the old one-size-fits-all rephrase line (P-1)", async () => {
    simulate.mockResolvedValue({ overall: "deny", unanalyzable_reason: "unanalyzable shell command: `$` expansion in a word", base_action: { action: "tool:bash", verdict: "deny" }, commands: [] })
    wrap(<TestCommandBox wsId="w1" pId="p1" agentId="a1" />)
    fireEvent.change(screen.getByTestId("test-command-input"), { target: { value: "echo $(id)" } })
    fireEvent.click(screen.getByTestId("test-command-run"))
    const note = await screen.findByTestId("test-command-unanalyzable")
    expect(note).toHaveTextContent(/variable or command substitution/i)
    expect(screen.getByTestId("test-command-unanalyzable-hint")).toHaveTextContent(/pass the literal value/i)
  })

  it("gives the /proc path a specific answer instead of the generic syntax rephrase hint", async () => {
    simulate.mockResolvedValue({
      overall: "deny",
      unanalyzable_reason: "argument names /proc or a path under it (process environment / memory / fds)",
      base_action: { action: "tool:bash", verdict: "deny" }, commands: [],
    })
    wrap(<TestCommandBox wsId="w1" pId="p1" agentId="a1" />)
    fireEvent.change(screen.getByTestId("test-command-input"), { target: { value: "cat /proc/self/environ" } })
    fireEvent.click(screen.getByTestId("test-command-run"))
    const note = await screen.findByTestId("test-command-unanalyzable")
    expect(note).toHaveTextContent(/device or \/proc path/i)
    expect(note).not.toHaveTextContent(/backticks/i)
  })
})

describe("TestCommandBox — P-5 / R95-5 stale verdict", () => {
  it("drops the previous verdict when the input is edited or cleared", async () => {
    simulate.mockResolvedValue(simResult)
    wrap(<TestCommandBox wsId="w1" pId="p1" agentId="a1" />)
    const input = screen.getByTestId("test-command-input")
    fireEvent.change(input, { target: { value: "kubectl get pods | grep x" } })
    fireEvent.click(screen.getByTestId("test-command-run"))
    expect(await screen.findByTestId("test-command-result")).toBeInTheDocument()

    fireEvent.change(input, { target: { value: "ls" } })
    await waitFor(() => expect(screen.queryByTestId("test-command-result")).not.toBeInTheDocument())

    fireEvent.click(screen.getByTestId("test-command-run"))
    expect(await screen.findByTestId("test-command-result")).toBeInTheDocument()
    fireEvent.change(input, { target: { value: "" } })
    await waitFor(() => expect(screen.queryByTestId("test-command-result")).not.toBeInTheDocument())
  })
})

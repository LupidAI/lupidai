/**
 * W3-T6 — project Approvals page: honest empty state + name-led cards.
 *
 *   1. Add-on off, no rule → "No actions require approval yet", both setup
 *      CTAs with "Turn on the Approvals add-on" primary.
 *   1b. Add-on off + a rule (or an uncertain scan) → "Approvals add-on is
 *      off", add-on CTA only — never "Add an approval rule" (W3P-T5).
 *   2. Add-on on, no `require_hitl` policy → setup branch, add-rule CTA only.
 *   3. Add-on on + a `require_hitl` policy → success "No calls waiting".
 *   4. A pending request renders the agent NAME, never the raw UUID headline.
 */
import { render, screen, waitFor } from "@testing-library/react"
import { describe, it, expect, vi, beforeEach } from "vitest"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"

import type { Project } from "@/lib/types"

const WS = "ws-1"
const PROJECT = "proj-1"
const AGENT = "0f3c2b1a-9d8e-4f7a-b6c5-d4e3f2a1b0c9"

const project: Project = {
  project_id: PROJECT,
  workspace_id: WS,
  tenant_id: "t-1",
  name: "Proj",
  slug: "proj",
  archetype: "general" as Project["archetype"],
  agent_id: AGENT,
  created_at: "2026-06-01T00:00:00.000Z",
  updated_at: "2026-06-01T00:00:00.000Z",
}

const ctx = { addonEnabled: false }

vi.mock("@/contexts/project-context", () => ({
  useProjectContext: () => ({
    project,
    effectiveAddons: {
      addons: { "addon.policy.hitl": { enabled: ctx.addonEnabled } },
    },
  }),
}))

vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({
    role: "operator",
    isSuperAdmin: false,
    isOwner: false,
    isAdmin: false,
    isOperator: true,
    isViewer: true,
  }),
}))

// Approve/deny are gated on the approve-class action the decide route requires.
vi.mock("@/hooks/use-effective-actions", () => ({
  useEffectiveActions: () => ({
    actions: new Set(["ProjectHitlView", "ProjectRevisionApprove"]),
    isLoading: false,
    isError: false,
    role: "operator",
  }),
}))

vi.mock("@/hooks/use-hitl-sse", () => ({ useHitlSse: () => undefined }))
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

const hitlListMock = vi.fn()
const policiesListMock = vi.fn()
const getForAgentMock = vi.fn()
const agentsListMock = vi.fn()

vi.mock("@/lib/api", () => ({
  api: {
    hitl: {
      list: (...a: unknown[]) => hitlListMock(...a),
      decide: vi.fn(),
    },
    policies: {
      list: (...a: unknown[]) => policiesListMock(...a),
      getForAgent: (...a: unknown[]) => getForAgentMock(...a),
    },
    agents: { list: (...a: unknown[]) => agentsListMock(...a) },
  },
}))

import HitlPage from "../page"
import {
  ApprovalsEmptyState,
  approvalsSetupCase,
  type ApprovalsSetupState,
} from "@/components/approvals/approvals-empty-state"

function wrap(node: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, gcTime: 0 }, mutations: { retry: false } },
  })
  return <QueryClientProvider client={qc}>{node}</QueryClientProvider>
}

beforeEach(() => {
  ctx.addonEnabled = false
  hitlListMock.mockReset().mockResolvedValue({ requests: [] })
  policiesListMock.mockReset().mockResolvedValue({ policies: [{ name: `${AGENT}.cedar`, size_bytes: 10 }], total: 1 })
  getForAgentMock.mockReset().mockResolvedValue({ agent_id: AGENT, policy: 'permit(principal, action, resource);' })
  agentsListMock.mockReset().mockResolvedValue({ agents: [{ agent_id: AGENT, name: "billing-bot" }], total: 1, offset: 0, limit: 200 })
})

describe("project Approvals empty state", () => {
  it("add-on off → setup branch with both CTAs, add-on primary", async () => {
    render(wrap(<HitlPage />))
    const empty = await screen.findByTestId("approvals-empty")
    expect(empty).toHaveAttribute("data-branch", "setup")
    expect(empty).toHaveAttribute("data-setup-case", "addon-off-no-rule")
    expect(empty).toHaveAttribute("data-primary-action", "approvals-empty-enable-addon")
    expect(screen.getByText("No actions require approval yet")).toBeInTheDocument()
    // Primary renders first: turning the add-on on comes before adding a rule.
    expect(primaryButtonTestId(empty)).toBe("approvals-empty-enable-addon")
    expect(screen.getByTestId("approvals-empty-add-rule")).toHaveAttribute(
      "href",
      `/workspaces/${WS}/projects/${PROJECT}/policies/builder?requireApproval=1`,
    )
    expect(screen.getByTestId("approvals-empty-enable-addon")).toHaveAttribute(
      "href",
      `/workspaces/${WS}/projects/${PROJECT}/integrations`,
    )
  })

  it("add-on on but no policy requires approval → setup branch, add-rule only", async () => {
    ctx.addonEnabled = true
    render(wrap(<HitlPage />))
    const empty = await screen.findByTestId("approvals-empty")
    expect(empty).toHaveAttribute("data-branch", "setup")
    expect(empty).toHaveAttribute("data-setup-case", "no-rule")
    expect(empty).toHaveAttribute("data-primary-action", "approvals-empty-add-rule")
    expect(screen.getByText("No actions require approval yet")).toBeInTheDocument()
    expect(screen.getByTestId("approvals-empty-add-rule")).toBeInTheDocument()
    expect(screen.queryByTestId("approvals-empty-enable-addon")).not.toBeInTheDocument()
  })

  it("add-on off with a require_hitl policy → add-on only, never 'add a rule'", async () => {
    ctx.addonEnabled = false
    getForAgentMock.mockResolvedValue({
      agent_id: AGENT,
      policy: '@advice("require_hitl") permit(principal, action == Action::"tool:Bash:*", resource);',
    })
    render(wrap(<HitlPage />))
    const empty = await screen.findByTestId("approvals-empty")
    await waitFor(() => expect(empty).toHaveAttribute("data-setup-case", "addon-off"))
    expect(empty).toHaveAttribute("data-branch", "setup")
    expect(empty).toHaveAttribute("data-primary-action", "approvals-empty-enable-addon")
    // The title must not deny the rule the description names.
    expect(screen.getByText("Approvals add-on is off")).toBeInTheDocument()
    expect(screen.queryByText("No actions require approval yet")).not.toBeInTheDocument()
    expect(empty).toHaveTextContent("A policy asks for approval, but the Approvals add-on is off")
    expect(screen.queryByTestId("approvals-empty-add-rule")).not.toBeInTheDocument()
    expect(screen.getByTestId("approvals-empty-enable-addon")).toHaveAttribute(
      "href",
      `/workspaces/${WS}/projects/${PROJECT}/integrations`,
    )
    expect(primaryButtonTestId(empty)).toBe("approvals-empty-enable-addon")
  })

  it("add-on on and a require_hitl policy → clear branch", async () => {
    ctx.addonEnabled = true
    getForAgentMock.mockResolvedValue({
      agent_id: AGENT,
      policy: '@advice("require_hitl") permit(principal, action == Action::"tool:Bash:*", resource);',
    })
    render(wrap(<HitlPage />))
    const empty = await screen.findByTestId("approvals-empty")
    await waitFor(() => expect(empty).toHaveAttribute("data-branch", "clear"))
    expect(empty).toHaveAttribute("data-configured", "true")
    expect(screen.getByText("No calls waiting")).toBeInTheDocument()
    expect(screen.queryByTestId("approvals-empty-add-rule")).not.toBeInTheDocument()
    expect(screen.getByTestId("project-approvals-header-status")).toHaveTextContent("Queue clear")
  })

  it("ignores non-agent .cedar files when scanning for the rule", async () => {
    ctx.addonEnabled = true
    policiesListMock.mockResolvedValue({
      policies: [
        { name: "global-guardrails.cedar", size_bytes: 10 },
        { name: `${AGENT}.cedar`, size_bytes: 10 },
      ],
      total: 2,
    })
    getForAgentMock.mockImplementation((id: string) =>
      id === AGENT
        ? Promise.resolve({ agent_id: AGENT, policy: '@advice("require_hitl") permit(principal, action, resource);' })
        : Promise.reject(new Error("not an agent")),
    )
    render(wrap(<HitlPage />))
    const empty = await screen.findByTestId("approvals-empty")
    await waitFor(() => expect(empty).toHaveAttribute("data-configured", "true"))
    expect(getForAgentMock).toHaveBeenCalledTimes(1)
    expect(getForAgentMock).toHaveBeenCalledWith(AGENT)
  })

  it("does not claim 'no rule' when a policy fetch fails: neutral clear branch, no setup CTA", async () => {
    ctx.addonEnabled = true
    getForAgentMock.mockRejectedValue(new Error("policy store unavailable"))
    render(wrap(<HitlPage />))
    const empty = await screen.findByTestId("approvals-empty")
    expect(empty).toHaveAttribute("data-branch", "clear")
    expect(empty).toHaveAttribute("data-configured", "false")
    expect(empty.querySelector('[data-tone="success"]')).toBeNull()
    expect(screen.queryByText("No actions require approval yet")).not.toBeInTheDocument()
    expect(screen.queryByTestId("approvals-empty-add-rule")).not.toBeInTheDocument()
    const status = screen.getByTestId("project-approvals-header-status")
    expect(status).toHaveTextContent("Nothing waiting")
    expect(status).not.toHaveTextContent(/Queue clear|Not set up/)
  })

  it("does not claim 'no rule' when the policy list itself fails", async () => {
    ctx.addonEnabled = true
    policiesListMock.mockRejectedValue(new Error("list failed"))
    render(wrap(<HitlPage />))
    const empty = await screen.findByTestId("approvals-empty")
    expect(empty).toHaveAttribute("data-branch", "clear")
    expect(empty).toHaveAttribute("data-configured", "false")
    expect(screen.queryByTestId("approvals-empty-add-rule")).not.toBeInTheDocument()
  })

  it("add-on off with an uncertain scan → setup branch about the add-on only", async () => {
    ctx.addonEnabled = false
    getForAgentMock.mockRejectedValue(new Error("nope"))
    render(wrap(<HitlPage />))
    const empty = await screen.findByTestId("approvals-empty")
    expect(empty).toHaveAttribute("data-branch", "setup")
    expect(empty).toHaveTextContent("The Approvals add-on is off, so calls are not held.")
    expect(empty).not.toHaveTextContent(/add a rule/i)
    expect(empty).toHaveAttribute("data-setup-case", "addon-off")
    expect(empty).toHaveAttribute("data-primary-action", "approvals-empty-enable-addon")
    expect(screen.getByText("Approvals add-on is off")).toBeInTheDocument()
    expect(screen.queryByText("No actions require approval yet")).not.toBeInTheDocument()
    // Only the add-on action: the scan can't rule out an existing rule.
    expect(screen.queryByTestId("approvals-empty-add-rule")).not.toBeInTheDocument()
    expect(screen.getByTestId("approvals-empty-enable-addon")).toBeInTheDocument()
    expect(primaryButtonTestId(empty)).toBe("approvals-empty-enable-addon")
  })

  it("drops the status badge when the queue fails to load", async () => {
    ctx.addonEnabled = true
    hitlListMock.mockRejectedValue(new Error("queue down"))
    render(wrap(<HitlPage />))
    expect(await screen.findByText("Couldn't load approvals")).toBeInTheDocument()
    expect(screen.queryByTestId("project-approvals-header-status")).not.toBeInTheDocument()
    expect(screen.queryByTestId("approvals-empty")).not.toBeInTheDocument()
  })
})

/** The first action button EmptyState renders is the primary one. */
function primaryButtonTestId(root: HTMLElement): string | null {
  return root.querySelector('[data-slot="button"][data-testid]')?.getAttribute("data-testid") ?? null
}

describe("ApprovalsEmptyState setup sub-cases (title, description, actions agree)", () => {
  const base: Omit<ApprovalsSetupState, "addonEnabled" | "hasApprovalRule"> = {
    builderHref: "/builder",
    addonsHref: "/addons",
  }

  const cases: Array<{
    name: string
    setup: ApprovalsSetupState
    setupCase: string
    title: string
    description: RegExp
    actions: string[]
  }> = [
    {
      name: "add-on off, no rule",
      setup: { ...base, addonEnabled: false, hasApprovalRule: false },
      setupCase: "addon-off-no-rule",
      title: "No actions require approval yet",
      description: /Turn on the Approvals add-on and add a rule/,
      actions: ["approvals-empty-enable-addon", "approvals-empty-add-rule"],
    },
    {
      name: "add-on off, rule exists",
      setup: { ...base, addonEnabled: false, hasApprovalRule: true },
      setupCase: "addon-off",
      title: "Approvals add-on is off",
      description: /A policy asks for approval/,
      actions: ["approvals-empty-enable-addon"],
    },
    {
      name: "add-on off, uncertain scan",
      setup: { ...base, addonEnabled: false, hasApprovalRule: false, ruleCheckUncertain: true },
      setupCase: "addon-off",
      title: "Approvals add-on is off",
      description: /^The Approvals add-on is off, so calls are not held/,
      actions: ["approvals-empty-enable-addon"],
    },
    {
      name: "add-on off, rule exists and scan partial",
      setup: { ...base, addonEnabled: false, hasApprovalRule: true, ruleCheckUncertain: true },
      setupCase: "addon-off",
      title: "Approvals add-on is off",
      description: /A policy asks for approval/,
      actions: ["approvals-empty-enable-addon"],
    },
    {
      name: "add-on on, no rule",
      setup: { ...base, addonEnabled: true, hasApprovalRule: false },
      setupCase: "no-rule",
      title: "No actions require approval yet",
      description: /The Approvals add-on is on, but no policy/,
      actions: ["approvals-empty-add-rule"],
    },
  ]

  it.each(cases)("$name", ({ setup, setupCase, title, description, actions }) => {
    expect(approvalsSetupCase(setup)).toBe(setupCase)
    render(<ApprovalsEmptyState setup={setup} />)
    const empty = screen.getByTestId("approvals-empty")
    expect(empty).toHaveAttribute("data-branch", "setup")
    expect(empty).toHaveAttribute("data-setup-case", setupCase)
    expect(empty).toHaveAttribute("data-primary-action", actions[0])
    expect(empty.querySelector('[data-slot="empty-state-title"]')).toHaveTextContent(title)
    expect(empty.querySelector('[data-slot="empty-state-description"]')?.textContent).toMatch(description)
    const rendered = Array.from(empty.querySelectorAll('[data-slot="button"][data-testid]')).map((el) =>
      el.getAttribute("data-testid"),
    )
    expect(rendered).toEqual(actions)
    // A title that says the add-on is off never sits next to "add a rule".
    if (title === "Approvals add-on is off") {
      expect(empty).not.toHaveTextContent(/add (a|an approval) rule/i)
    }
  })
})

describe("project Approvals cards", () => {
  it("leads with the agent name, not the UUID, and keeps the decide test-ids", async () => {
    ctx.addonEnabled = true
    hitlListMock.mockResolvedValue({
      requests: [
        {
          request_id: "req-1",
          agent_id: AGENT,
          tenant_id: "t-1",
          project_id: PROJECT,
          action: "tool:Bash:rm",
          resource: "build/",
          context: { hitl_timeout_secs: 600, session_id: "sess-9", arguments: { cmd: "rm -rf build/" } },
          created_at: new Date().toISOString(),
          status: "pending",
        },
      ],
    })
    render(wrap(<HitlPage />))
    const card = await screen.findByTestId("approvals-hitl-req-1")
    await waitFor(() => expect(card).toHaveTextContent("billing-bot"))
    // The UUID is available on hover/copy only; it never leads the card.
    const heading = screen.getByTestId("approvals-hitl-agent-req-1")
    expect(heading.querySelector('[data-testid="entity-link-label"]')).toHaveTextContent("billing-bot")
    // Verbatim action: a single held call is never rendered as a pattern.
    expect(card).toHaveTextContent("wants to run tool:Bash:rm on build/")
    expect(screen.getByTestId("approvals-hitl-action-req-1")).toHaveTextContent("tool:Bash:rm")
    expect(screen.getByTestId("approvals-hitl-countdown-req-1")).toHaveTextContent(/left/)
    expect(screen.getByTestId("approvals-hitl-approve-req-1")).toBeInTheDocument()
    expect(screen.getByTestId("approvals-hitl-deny-req-1")).toBeInTheDocument()
    expect(screen.getByTestId("hitl-args-req-1")).toBeInTheDocument()
    expect(card).toHaveTextContent("sess-9")
  })
})

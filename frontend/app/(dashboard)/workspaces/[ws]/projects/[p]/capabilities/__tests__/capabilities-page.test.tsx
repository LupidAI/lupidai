/**
 * R34 — Capabilities tab RTL test.
 *
 * Mocks a 2-level capability tree (parent + child) and asserts:
 *   1. the tree renders both nodes,
 *   2. toggling a leaf fires the PUT with the right (dim, value, capId,
 *      enabled),
 *   3. a cascading parent toggle surfaces the cascade-confirm dialog with the
 *      descendant list from the response.
 */
import { render, screen, waitFor, fireEvent } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type {
  CapabilityListResponse,
  CapabilityToggleResponse,
  Project,
} from "@/lib/types"

// ── Mocks ────────────────────────────────────────────────────────────────────

const PROJECT: Project = {
  project_id: "proj-1",
  workspace_id: "ws-1",
  tenant_id: "11111111-1111-1111-1111-111111111111",
  name: "Acme Copilot",
  slug: "acme",
  archetype: "general" as Project["archetype"],
  agent_id: "agent-uuid-1",
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
  kind: "agent",
}

vi.mock("@/contexts/project-context", () => ({
  useProjectContext: () => ({ project: PROJECT, effectiveAddons: { addons: {} } }),
}))

vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({ isOperator: true, role: "operator", isLoading: false }),
}))

vi.mock("sonner", () => ({
  toast: { success: vi.fn(), error: vi.fn(), info: vi.fn() },
}))

const listForScopeMock = vi.fn()
const listDefaultsMock = vi.fn()
const toggleMock = vi.fn()
const resetMock = vi.fn()
const historyMock = vi.fn()
const scopesMock = vi.fn()
const agentGetMock = vi.fn()
const schemaMock = vi.fn()

vi.mock("@/lib/api", () => ({
  api: {
    capabilities: {
      listForScope: (...a: unknown[]) => listForScopeMock(...a),
      listDefaults: (...a: unknown[]) => listDefaultsMock(...a),
      toggle: (...a: unknown[]) => toggleMock(...a),
      resetOverride: (...a: unknown[]) => resetMock(...a),
      history: (...a: unknown[]) => historyMock(...a),
    },
    agents: {
      get: (...a: unknown[]) => agentGetMock(...a),
      schema: (...a: unknown[]) => schemaMock(...a),
      scopes: (...a: unknown[]) => scopesMock(...a),
    },
  },
}))

import CapabilitiesPage from "@/app/(dashboard)/workspaces/[ws]/projects/[p]/capabilities/page"

// ── Fixtures ───────────────────────────────────────────────────────────────

const SCOPED_LIST: CapabilityListResponse = {
  tenant_id: PROJECT.tenant_id,
  agent_name: "acme-copilot",
  scope: { dimension: "account_id", value: "acct-42" },
  capabilities: [
    {
      id: "cap.tools",
      parent_id: null,
      display: "Tools",
      description: "All tools",
      risk: "medium",
      customer_visible: true,
      default: "enabled",
      effective: true,
      override_value: null,
    },
    {
      id: "cap.tools.web_search",
      parent_id: "cap.tools",
      display: "Web search",
      description: "Browsing",
      risk: "low",
      customer_visible: true,
      default: "enabled",
      effective: true,
      override_value: null,
    },
  ],
}

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

beforeEach(() => {
  vi.clearAllMocks()
  agentGetMock.mockResolvedValue({ name: "acme-copilot", agent_id: PROJECT.agent_id })
  schemaMock.mockResolvedValue({ scoping_dimension: "account_id" })
  scopesMock.mockResolvedValue({
    entries: [{ value: "acct-42", metadata: { display_name: "Acme Corp" } }],
  })
  listDefaultsMock.mockResolvedValue({ ...SCOPED_LIST, scope: undefined })
  listForScopeMock.mockResolvedValue(SCOPED_LIST)
})

async function renderWithScope() {
  render(wrap(<CapabilitiesPage />))
  // R54 — the scope selector is now a Popover + cmdk combobox (not a native
  // <select>). Open it via the trigger, then pick the customer option.
  const trigger = await screen.findByTestId("capability-scope-trigger")
  fireEvent.click(trigger)
  // Wait for the scope options to load and pick the customer scope so toggles
  // become live (the selector fetches scope values via its own query).
  const option = await screen.findByTestId("capability-scope-option-acct-42")
  fireEvent.click(option)
  // Wait for the per-scope list to load (this is the render with canWrite=true,
  // not the read-only defaults render).
  await waitFor(() => expect(listForScopeMock).toHaveBeenCalled())
  await screen.findByTestId("capability-tree")
}

describe("CapabilitiesPage", () => {
  it("renders the 2-level capability tree", async () => {
    await renderWithScope()
    expect(screen.getByTestId("capability-node-cap.tools")).toBeInTheDocument()
    expect(
      screen.getByTestId("capability-node-cap.tools.web_search"),
    ).toBeInTheDocument()
  })

  it("toggling a leaf fires PUT with (dim, value, capId, enabled)", async () => {
    toggleMock.mockResolvedValue({
      new_effective_set: ["cap.tools"],
      side_effects: { descendants_now_effective_off: [], dependents_now_effective_off: [] },
      from_state: "enabled",
      to_state: "disabled",
    } satisfies CapabilityToggleResponse)

    await renderWithScope()
    // base-ui Switch root is `<span role="switch">` carrying the testid;
    // clicking it fires `onCheckedChange`.
    fireEvent.click(screen.getByTestId("capability-toggle-cap.tools.web_search"))

    await waitFor(() => expect(toggleMock).toHaveBeenCalledTimes(1))
    expect(toggleMock).toHaveBeenCalledWith(
      PROJECT.tenant_id,
      "acme-copilot",
      "account_id",
      "acct-42",
      "cap.tools.web_search",
      false, // leaf was effective ON → toggling sends enabled=false
    )
  })

  it("a cascading parent toggle surfaces the confirm dialog with the descendant list", async () => {
    toggleMock.mockResolvedValue({
      new_effective_set: [],
      side_effects: {
        descendants_now_effective_off: ["cap.tools.web_search"],
        dependents_now_effective_off: [],
      },
      from_state: "enabled",
      to_state: "disabled",
    } satisfies CapabilityToggleResponse)

    await renderWithScope()
    fireEvent.click(screen.getByTestId("capability-toggle-cap.tools"))

    const dialog = await screen.findByTestId("capability-cascade-dialog")
    expect(dialog).toBeInTheDocument()
    expect(
      screen.getByTestId("cascade-descendant-cap.tools.web_search"),
    ).toBeInTheDocument()
  })

  // ── POLR-2: capability-toggle 202 awaiting_approval envelope ───────────────

  it("a 200 applied_live toggle marks the cap applied (no pending badge)", async () => {
    toggleMock.mockResolvedValue({
      outcome: "applied_live",
      revision_id: "rev-applied-1",
      new_effective_set: ["cap.tools"],
      side_effects: {
        descendants_now_effective_off: [],
        dependents_now_effective_off: [],
      },
      from_state: "enabled",
      to_state: "disabled",
    })

    await renderWithScope()
    fireEvent.click(screen.getByTestId("capability-toggle-cap.tools.web_search"))

    await waitFor(() => expect(toggleMock).toHaveBeenCalledTimes(1))
    // No pending-approval badge — the change applied immediately.
    expect(
      screen.queryByTestId("capability-pending-approval-cap.tools.web_search"),
    ).not.toBeInTheDocument()
    expect(
      screen
        .getByTestId("capability-node-cap.tools.web_search")
        .getAttribute("data-pending-approval"),
    ).toBe("false")
  })

  it("a 202 queued_awaiting_approval toggle renders a pending state (not applied)", async () => {
    toggleMock.mockResolvedValue({
      outcome: "queued_awaiting_approval",
      revision_id: "rev-pending-abcdef12",
      scope_dimension: "account_id",
      scope_value: "acct-42",
      capability_id: "cap.tools.web_search",
      enabled: false,
      queued: true,
    })

    await renderWithScope()
    fireEvent.click(screen.getByTestId("capability-toggle-cap.tools.web_search"))

    await waitFor(() => expect(toggleMock).toHaveBeenCalledTimes(1))
    // The cap surfaces a "pending approval" badge carrying the revision id.
    const badge = await screen.findByTestId(
      "capability-pending-approval-cap.tools.web_search",
    )
    expect(badge).toBeInTheDocument()
    expect(badge.textContent).toContain("rev-pend")
    expect(
      screen
        .getByTestId("capability-node-cap.tools.web_search")
        .getAttribute("data-pending-approval"),
    ).toBe("true")
    // It did NOT open the cascade dialog (no applied cascade to confirm).
    expect(
      screen.queryByTestId("capability-cascade-dialog"),
    ).not.toBeInTheDocument()
  })
})

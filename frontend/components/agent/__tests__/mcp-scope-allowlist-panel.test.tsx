/**
 * US-8 / R5 — per-scope MCP allowlist panel unit tests.
 *
 * Asserts:
 *   1. The catalog renders with the `selected_for_scope` "In scope" chip.
 *   2. A non-granted server can never appear — the catalog IS the subset, so we
 *      only render what the backend returns; we assert the rendered universe
 *      equals the catalog and tool checkboxes are constrained to `tools`.
 *   3. Save issues the PUT with the correct payload shape (selected entries,
 *      per-server tool slice, scope + fence_mode) and invalidates the catalog.
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { McpCatalogResponse } from "@/lib/types"

vi.mock("sonner", () => ({
  toast: { success: vi.fn(), error: vi.fn(), info: vi.fn() },
}))

const catalogMock = vi.fn()
const setAccessMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    mcp: {
      catalog: (...a: unknown[]) => catalogMock(...a),
      setAccess: (...a: unknown[]) => setAccessMock(...a),
    },
  },
}))

// W6-T10: the panel reads the project kind from the project context.
const projectState: { kind: "agent" | "endpoint" } = { kind: "agent" }
vi.mock("@/contexts/project-context", () => ({
  useProjectContext: () => ({
    project: { workspace_id: "ws-1", project_id: "p-1", kind: projectState.kind },
    effectiveAddons: { addons: {} },
  }),
}))

import { McpScopeAllowlistPanel } from "@/components/agent/mcp-scope-allowlist-panel"

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: {
      queries: { retry: false, refetchOnWindowFocus: false, gcTime: 0 },
    },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

const CATALOG: McpCatalogResponse = {
  servers: [
    {
      server_id: "srv-github",
      name: "github",
      tools: ["create_issue", "list_repos"],
      selected_for_scope: true,
      scope_allowed_tools: ["create_issue"],
      url: "https://mcp.example/github",
      status: "active",
    },
    {
      server_id: "srv-slack",
      name: "slack",
      tools: ["post_message"],
      selected_for_scope: false,
      scope_allowed_tools: [],
      url: null,
      status: "active",
    },
  ],
}

/**
 * Open a base-ui Select by its trigger and commit an option. Base UI commits
 * on keyboard activation (a bare synthetic click in jsdom carries no pointer
 * type and is ignored).
 */
async function pickOption(triggerTestId: string, optionTestId: string) {
  fireEvent.click(screen.getByTestId(triggerTestId))
  const option = await screen.findByTestId(optionTestId)
  option.focus()
  fireEvent.keyDown(option, { key: "Enter" })
  await waitFor(() => expect(screen.queryByRole("listbox")).toBeNull())
}

beforeEach(() => {
  projectState.kind = "agent"
  catalogMock.mockReset()
  setAccessMock.mockReset()
  catalogMock.mockResolvedValue(CATALOG)
  setAccessMock.mockResolvedValue({
    scope_dimension: "customer",
    scope_value: "acme.com",
    entries: [],
  })
})

describe("McpScopeAllowlistPanel", () => {
  it("renders the catalog with the selected-for-scope chip", async () => {
    render(
      wrap(
        <McpScopeAllowlistPanel
          wsId="ws-1"
          pId="p-1"
          agentId="agent-1"
          initialScopeDimension="customer"
          initialScopeValue="acme.com"
          lockScope
        />,
      ),
    )

    await waitFor(() =>
      expect(screen.getByTestId("mcp-scope-catalog")).toBeInTheDocument(),
    )
    // Both catalog servers render — the catalog IS the agent-grant subset.
    expect(screen.getByTestId("mcp-scope-server-srv-github")).toBeInTheDocument()
    expect(screen.getByTestId("mcp-scope-server-srv-slack")).toBeInTheDocument()
    // github is selected_for_scope → the chip shows.
    expect(
      screen.getByTestId("mcp-scope-selected-chip-srv-github"),
    ).toBeInTheDocument()
    // slack is not → no chip.
    expect(
      screen.queryByTestId("mcp-scope-selected-chip-srv-slack"),
    ).not.toBeInTheDocument()

    // The selected server exposes exactly its granted tools as checkboxes.
    expect(
      screen.getByTestId("mcp-scope-tool-checkbox-srv-github-create_issue"),
    ).toBeInTheDocument()
    expect(
      screen.getByTestId("mcp-scope-tool-checkbox-srv-github-list_repos"),
    ).toBeInTheDocument()

    // The catalog was fetched for the pinned scope.
    expect(catalogMock).toHaveBeenCalledWith("ws-1", "p-1", "agent-1", {
      scope_dimension: "customer",
      scope_value: "acme.com",
    })
  })

  it("saves the PUT with the selected entries + tool slice + fence mode", async () => {
    render(
      wrap(
        <McpScopeAllowlistPanel
          wsId="ws-1"
          pId="p-1"
          agentId="agent-1"
          initialScopeDimension="customer"
          initialScopeValue="acme.com"
          lockScope
        />,
      ),
    )

    await waitFor(() =>
      expect(screen.getByTestId("mcp-scope-catalog")).toBeInTheDocument(),
    )

    // Select slack (adds it with all granted tools = ["post_message"]).
    fireEvent.click(screen.getByTestId("mcp-scope-server-checkbox-srv-slack"))
    // Flip fence mode to strict through the design-system Select.
    await pickOption("mcp-fence-mode-select", "mcp-fence-mode-option-strict")
    expect(screen.getByTestId("mcp-fence-mode-select")).toHaveTextContent(
      "Strict (deny non-allow-listed)",
    )

    // Save is enabled now (dirty).
    const saveBtn = screen.getByTestId("mcp-scope-save")
    expect(saveBtn).not.toBeDisabled()
    fireEvent.click(saveBtn)

    await waitFor(() => expect(setAccessMock).toHaveBeenCalledTimes(1))
    const [ws, p, agent, body] = setAccessMock.mock.calls[0]
    expect(ws).toBe("ws-1")
    expect(p).toBe("p-1")
    expect(agent).toBe("agent-1")
    expect(body.scope_dimension).toBe("customer")
    expect(body.scope_value).toBe("acme.com")
    expect(body.fence_mode).toBe("strict")
    // github stays selected with its existing slice; slack now selected w/ full grant.
    expect(body.entries).toEqual(
      expect.arrayContaining([
        { server_id: "srv-github", allowed_tools: ["create_issue"] },
        { server_id: "srv-slack", allowed_tools: ["post_message"] },
      ]),
    )
    expect(body.entries).toHaveLength(2)
  })

  it("uses design-system selects (not native <select>) with labelled, named fields", async () => {
    const { container } = render(
      wrap(<McpScopeAllowlistPanel wsId="ws-1" pId="p-1" agentId="agent-1" />),
    )

    expect(container.querySelector("select")).toBeNull()
    const scopeTrigger = screen.getByTestId("mcp-scope-dimension-select")
    expect(scopeTrigger.tagName).toBe("BUTTON")
    expect(scopeTrigger).toHaveTextContent("Customer")
    expect(screen.getByTestId("mcp-fence-mode-select")).toHaveTextContent("Off (no fence)")
    // Labels point at their controls.
    expect(screen.getByText("Scope")).toHaveAttribute("for", scopeTrigger.id)
    expect(screen.getByLabelText("Value")).toBe(screen.getByTestId("mcp-scope-value-input"))

    // Every form field carries an id or a name (DevTools form-field audit).
    await pickOption("mcp-scope-dimension-select", "mcp-scope-dimension-option-tier")
    expect(scopeTrigger).toHaveTextContent("Tier")
    expect(screen.getByTestId("mcp-scope-value-input")).toHaveAttribute("placeholder", "enterprise")
    for (const el of container.querySelectorAll("input, select, textarea")) {
      expect(el.getAttribute("id") || el.getAttribute("name")).toBeTruthy()
    }

    // The chosen dimension keys the catalog fetch.
    fireEvent.change(screen.getByTestId("mcp-scope-value-input"), {
      target: { value: "enterprise" },
    })
    fireEvent.blur(screen.getByTestId("mcp-scope-value-input"))
    await waitFor(() =>
      expect(catalogMock).toHaveBeenCalledWith("ws-1", "p-1", "agent-1", {
        scope_dimension: "tier",
        scope_value: "enterprise",
      }),
    )
    await screen.findByTestId("mcp-scope-catalog")
    for (const el of container.querySelectorAll("input, select, textarea")) {
      expect(el.getAttribute("id") || el.getAttribute("name")).toBeTruthy()
    }
  })

  it("fence-mode popup drops below its trigger, end-aligned, instead of item-aligned", async () => {
    render(wrap(<McpScopeAllowlistPanel wsId="ws-1" pId="p-1" agentId="agent-1" />))
    fireEvent.click(screen.getByTestId("mcp-fence-mode-select"))
    const popup = await screen.findByTestId("mcp-fence-mode-content")
    // `data-align-trigger` mirrors `alignItemWithTrigger` (ui/select.tsx).
    expect(popup).toHaveAttribute("data-align-trigger", "false")
    expect(
      await screen.findByTestId("mcp-fence-mode-option-strict"),
    ).toHaveTextContent("Strict (deny non-allow-listed)")
  })
})

describe("McpScopeAllowlistPanel — project kind (W6-T10)", () => {
  it("defaults to Customer with a customer placeholder on an agent project", () => {
    render(wrap(<McpScopeAllowlistPanel wsId="ws-1" pId="p-1" agentId="agent-1" />))
    expect(screen.getByTestId("mcp-scope-dimension-select")).toHaveTextContent("Customer")
    expect(screen.getByTestId("mcp-scope-value-input")).toHaveAttribute("placeholder", "acme.com")
    expect(screen.getByText(/specific customer, tier, or user/)).toBeInTheDocument()
  })

  it("has no Customer scope or acme.com default on an endpoint project", async () => {
    projectState.kind = "endpoint"
    render(wrap(<McpScopeAllowlistPanel wsId="ws-1" pId="p-1" agentId="agent-1" />))
    const trigger = screen.getByTestId("mcp-scope-dimension-select")
    expect(trigger).toHaveTextContent("User")
    const value = screen.getByTestId("mcp-scope-value-input")
    expect(value.getAttribute("placeholder")).not.toMatch(/acme/)
    expect(screen.getByText(/specific tier or user/)).toBeInTheDocument()
    expect(screen.queryByText(/customer/i)).toBeNull()

    fireEvent.click(trigger)
    expect(await screen.findByTestId("mcp-scope-dimension-option-user")).toBeInTheDocument()
    expect(screen.getByTestId("mcp-scope-dimension-option-tier")).toBeInTheDocument()
    expect(screen.queryByTestId("mcp-scope-dimension-option-customer")).toBeNull()
  })

  it("keeps an explicit customer scope pinned by the host page", async () => {
    projectState.kind = "endpoint"
    render(
      wrap(
        <McpScopeAllowlistPanel
          wsId="ws-1"
          pId="p-1"
          agentId="agent-1"
          initialScopeDimension="customer"
          initialScopeValue="acme.com"
          lockScope
        />,
      ),
    )
    await waitFor(() =>
      expect(catalogMock).toHaveBeenCalledWith("ws-1", "p-1", "agent-1", {
        scope_dimension: "customer",
        scope_value: "acme.com",
      }),
    )
  })
})

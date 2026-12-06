/**
 * W2-T6 — the keyboard-shortcut legend lists only the G-chords available in
 * the current scope (`chordLegend()` over the same resolved nav the chords
 * use), with the label of the page each one opens here.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"

let currentPath = "/"
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn() }),
  usePathname: () => currentPath,
}))

let currentRole: string | null = "admin"
vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({
    role: currentRole,
    isAdmin: currentRole === "admin",
    isSuperAdmin: false,
  }),
}))

const WS = "11111111-1111-4111-8111-111111111111"
const P = "22222222-2222-4222-8222-222222222222"
let projectKind: "agent" | "endpoint" = "endpoint"

vi.mock("@/lib/api", () => ({
  api: {
    projects: {
      get: async () => ({ project_id: P, workspace_id: WS, name: "Proj", kind: projectKind }),
    },
    addons: {
      getEffective: async () => ({
        addons: {
          "addon.audit.core": { enabled: true },
          "addon.detection.alerts": { enabled: true },
          "addon.policy.hitl": { enabled: true },
        },
      }),
    },
    // `undefined` actions (loading) never hide items, so a permissive set is enough here.
    me: {
      effectiveActions: async (scope: { kind: string }) => ({
        tenant_id: "t",
        actions:
          scope.kind === "project"
            ? ["ProjectRead", "ProjectAuditRead", "ProjectSessionsRead", "ProjectPoliciesRead", "ProjectHitlView", "ProjectAlertsView", "ProjectVaultRead"]
            : ["WorkspaceRead", "WorkspaceAuditRead", "WorkspaceAlertsView", "WorkspaceHitlView"],
        role: null,
        expires_at: null,
        computed_at: "2026-01-01T00:00:00Z",
      }),
    },
  },
}))

import { ShortcutLegend } from "@/components/shortcut-legend"
import { useNavShortcuts } from "@/hooks/use-nav-shortcuts"

/** Mounts the global key handler (`?` → toggle) the way the shell does. */
function NavShortcuts() {
  useNavShortcuts()
  return null
}

function renderLegend() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={client}>
      <NavShortcuts />
      <ShortcutLegend />
    </QueryClientProvider>,
  )
}

function openLegend() {
  renderLegend()
  act(() => {
    window.dispatchEvent(new CustomEvent("open-shortcut-legend"))
  })
}

function pressKey(key: string, target: Element = document.activeElement ?? document.body) {
  act(() => {
    fireEvent.keyDown(target, { key, bubbles: true })
  })
}

beforeEach(() => {
  currentPath = "/"
  currentRole = "admin"
  projectKind = "endpoint"
})

describe("ShortcutLegend", () => {
  it("renders the global shortcuts", () => {
    openLegend()
    expect(screen.getByTestId("shortcut-legend")).toBeInTheDocument()
    expect(screen.getByText("Command palette")).toBeInTheDocument()
    expect(screen.getByText("Keyboard shortcuts", { selector: "span.text-body" })).toBeInTheDocument()
  })

  it("endpoint project: lists Devices/Policies/Activity and hides the unavailable G·V", async () => {
    currentPath = `/workspaces/${WS}/projects/${P}/policies`
    openLegend()
    await waitFor(() => {
      expect(screen.getByTestId("shortcut-chord-a")).toHaveTextContent("Devices")
    })
    expect(screen.getByTestId("shortcut-chord-y")).toHaveTextContent("Policies")
    expect(screen.getByTestId("shortcut-chord-l")).toHaveTextContent("Activity")
    expect(screen.queryByTestId("shortcut-chord-v")).not.toBeInTheDocument()
    expect(screen.queryByText("Vault")).not.toBeInTheDocument()
    // Removed chords never come back.
    expect(screen.queryByText("Shadow Agents")).not.toBeInTheDocument()
    expect(screen.queryByText("Orphaned Agents")).not.toBeInTheDocument()
  })

  it("agent project: G·A opens Agent and G·V opens Credentials", async () => {
    projectKind = "agent"
    currentPath = `/workspaces/${WS}/projects/${P}`
    openLegend()
    await waitFor(() => {
      // "Agent" (the project's page), not the workspace's "Agents" fallback
      // that applies while the project kind is still loading.
      expect(screen.getByTestId("shortcut-chord-a")).toHaveTextContent(/^Agent(?!s)/)
    })
    expect(screen.getByTestId("shortcut-chord-v")).toHaveTextContent("Credentials")
  })

  it("workspace scope: lists the workspace chords, not project-only ones", async () => {
    currentPath = `/workspaces/${WS}/members`
    openLegend()
    await waitFor(() => {
      expect(screen.getByTestId("shortcut-chord-a")).toHaveTextContent(/^Agents/)
    })
    expect(screen.getByTestId("shortcut-chord-h")).toHaveTextContent("Home")
    expect(screen.queryByTestId("shortcut-chord-s")).not.toBeInTheDocument()
    expect(screen.queryByTestId("shortcut-chord-y")).not.toBeInTheDocument()
  })

  it("a viewer on a scope-less page still gets G·C (Compliance is open to every role)", () => {
    currentRole = "viewer"
    currentPath = "/workspaces"
    openLegend()
    expect(screen.getByTestId("shortcut-chord-c")).toHaveTextContent("Compliance")
    // Team (G·U) is admin-only.
    expect(screen.queryByTestId("shortcut-chord-u")).not.toBeInTheDocument()
    expect(screen.queryByTestId("shortcut-legend-no-chords")).not.toBeInTheDocument()
  })
})

describe("ShortcutLegend — open / close", () => {
  it("? toggles the legend: opens it, and pressing ? again closes it", () => {
    renderLegend()
    expect(screen.queryByTestId("shortcut-legend")).not.toBeInTheDocument()
    pressKey("?")
    expect(screen.getByTestId("shortcut-legend")).toBeInTheDocument()
    pressKey("?")
    expect(screen.queryByTestId("shortcut-legend")).not.toBeInTheDocument()
  })

  it("Esc closes it; open-shortcut-legend (palette / account menu) only opens it", () => {
    openLegend()
    expect(screen.getByTestId("shortcut-legend")).toBeInTheDocument()
    act(() => {
      window.dispatchEvent(new CustomEvent("open-shortcut-legend"))
    })
    expect(screen.getByTestId("shortcut-legend")).toBeInTheDocument()
    pressKey("Escape")
    expect(screen.queryByTestId("shortcut-legend")).not.toBeInTheDocument()
  })

  it("moves focus to Close on open, traps Tab, and returns focus to the trigger on close", () => {
    renderLegend()
    const trigger = document.createElement("button")
    trigger.textContent = "trigger"
    document.body.appendChild(trigger)
    trigger.focus()
    expect(document.activeElement).toBe(trigger)

    act(() => {
      window.dispatchEvent(new CustomEvent("open-shortcut-legend"))
    })
    const close = screen.getByRole("button", { name: "Close" })
    expect(document.activeElement).toBe(close)

    // Close is the only control: Tab and Shift+Tab stay on it.
    pressKey("Tab", close)
    expect(document.activeElement).toBe(close)
    act(() => {
      fireEvent.keyDown(close, { key: "Tab", shiftKey: true })
    })
    expect(document.activeElement).toBe(close)

    act(() => {
      fireEvent.click(close)
    })
    expect(screen.queryByTestId("shortcut-legend")).not.toBeInTheDocument()
    expect(document.activeElement).toBe(trigger)
    trigger.remove()
  })
})

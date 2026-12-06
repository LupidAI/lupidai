/**
 * UX-47 (W4-T6) — Vault page: kind guard and the 1-2-3 getting-started
 * empty state.
 *
 *   * endpoint projects render the locked "Vault is for SDK agents" EmptyState
 *     (same `allowedKinds` as the nav's Credentials item);
 *   * an agent project with nothing stored and nothing leased shows the
 *     three-step stepper with "Store your first credential" as the primary
 *     action, and keyboard shortcuts only as hints;
 *   * once anything exists, the regular two-pane layout renders.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { Project, ProjectKind } from "@/lib/types"

const state: { kind: ProjectKind; role: string } = { kind: "agent", role: "admin" }

function project(): Project {
  return {
    project_id: "proj-1",
    workspace_id: "ws-1",
    tenant_id: "11111111-1111-1111-1111-111111111111",
    name: "Acme Copilot",
    slug: "acme",
    archetype: "general" as Project["archetype"],
    agent_id: "agent-uuid-1",
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
    kind: state.kind,
  }
}

vi.mock("@/contexts/project-context", () => ({
  useProjectContext: () => ({ project: project(), effectiveAddons: { addons: {} } }),
}))

vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({
    role: state.role,
    isOperator: true,
    isAdmin: state.role === "admin",
    isLoading: false,
  }),
}))

vi.mock("sonner", () => ({
  toast: { success: vi.fn(), error: vi.fn(), info: vi.fn() },
}))

// The two panes and slide-down panels have their own suites; stub them so
// this test only exercises the page-level states.
vi.mock("@/components/vault/credential-rail", () => ({
  CredentialRail: () => <div data-testid="credential-rail" />,
}))
vi.mock("@/components/vault/lease-feed", () => ({
  LeaseFeed: () => <div data-testid="lease-feed" />,
}))
vi.mock("@/components/vault/vault-health-strip", () => ({
  VaultHealthStrip: () => <div data-testid="vault-health-strip" />,
}))
vi.mock("@/components/vault/store-credential-panel", () => ({
  StoreCredentialPanel: ({ open }: { open: boolean }) => (
    <div data-testid="store-credential-panel" data-open={open ? "true" : "false"} />
  ),
}))
vi.mock("@/components/vault/issue-lease-panel", () => ({
  IssueLeasePanel: ({ open }: { open: boolean }) => (
    <div data-testid="issue-lease-panel" data-open={open ? "true" : "false"} />
  ),
}))

const leasesMock = vi.fn()
const credentialsMock = vi.fn()

vi.mock("@/lib/api", () => ({
  api: {
    vault: {
      leases: (...a: unknown[]) => leasesMock(...a),
      credentials: (...a: unknown[]) => credentialsMock(...a),
      revoke: vi.fn(),
    },
    workspaces: {
      agents: { list: vi.fn().mockResolvedValue({ agents: [], total: 0 }) },
    },
  },
}))

import VaultPage from "@/app/(dashboard)/workspaces/[ws]/projects/[p]/vault/page"
import { PROJECT_NAV } from "@/lib/nav/config"

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

beforeEach(() => {
  vi.clearAllMocks()
  state.kind = "agent"
  state.role = "admin"
  leasesMock.mockResolvedValue({ leases: [], total: 0 })
  credentialsMock.mockResolvedValue({ credentials: [] })
})

describe("VaultPage — kind guard and empty state (W4-T6)", () => {
  it("the nav config hides Credentials/Vault on endpoint projects (shared allowedKinds)", () => {
    const item = PROJECT_NAV.flatMap((s) => s.items).find((i) => i.id === "credentials")
    expect(item?.allowedKinds).toBeDefined()
    expect(item?.allowedKinds).not.toContain("endpoint")
  })

  it("renders the locked EmptyState on an endpoint project and fetches nothing", () => {
    state.kind = "endpoint"
    render(wrap(<VaultPage />))
    const guard = screen.getByTestId("vault-kind-guard")
    expect(guard).toHaveAttribute("data-tone", "locked")
    expect(guard).toHaveTextContent("Vault is for SDK agents")
    expect(guard).toHaveTextContent("device certificates")
    expect(screen.getByTestId("vault-kind-guard-devices")).toHaveAttribute(
      "href",
      "/workspaces/ws-1/projects/proj-1/devices",
    )
    expect(screen.getByTestId("vault-page")).toBeInTheDocument()
    expect(screen.queryByTestId("store-credential-btn")).not.toBeInTheDocument()
    expect(leasesMock).not.toHaveBeenCalled()
  })

  it("shows the 1-2-3 stepper when nothing is stored or leased; primary opens the store panel", async () => {
    render(wrap(<VaultPage />))
    const stepper = await screen.findByTestId("vault-getting-started")
    expect(screen.getByTestId("vault-step-1")).toHaveTextContent("Store a credential")
    expect(screen.getByTestId("vault-step-2")).toHaveTextContent("Issue a lease to an agent")
    expect(screen.getByTestId("vault-step-3")).toHaveTextContent("agentum://SECRET/")
    // Shortcuts are hints, not the only way in.
    expect(stepper).toHaveTextContent("Shortcut: press")
    expect(screen.queryByTestId("credential-rail")).not.toBeInTheDocument()
    expect(screen.queryByTestId("lease-feed")).not.toBeInTheDocument()

    // Header actions keep their test-ids.
    expect(screen.getByTestId("store-credential-btn")).toBeInTheDocument()
    expect(screen.getByTestId("issue-lease-btn")).toBeInTheDocument()
    expect(screen.getByTestId("refresh-btn")).toBeInTheDocument()

    expect(screen.getByTestId("store-credential-panel")).toHaveAttribute("data-open", "false")
    fireEvent.click(screen.getByTestId("vault-store-first-btn"))
    expect(screen.getByTestId("store-credential-panel")).toHaveAttribute("data-open", "true")
  })

  it("tells non-admins who can store the first credential instead of a dead button", async () => {
    state.role = "operator"
    render(wrap(<VaultPage />))
    await screen.findByTestId("vault-getting-started")
    expect(screen.queryByTestId("vault-store-first-btn")).not.toBeInTheDocument()
    expect(screen.getByTestId("vault-store-first-denied")).toHaveTextContent("Admin")
  })

  it("renders the two-pane layout once a credential exists", async () => {
    credentialsMock.mockResolvedValue({
      credentials: [{ service_name: "stripe", agent_id: "agent-uuid-1" }],
    })
    render(wrap(<VaultPage />))
    await waitFor(() => expect(screen.getByTestId("credential-rail")).toBeInTheDocument())
    expect(screen.getByTestId("lease-feed")).toBeInTheDocument()
    expect(screen.queryByTestId("vault-getting-started")).not.toBeInTheDocument()
  })
})

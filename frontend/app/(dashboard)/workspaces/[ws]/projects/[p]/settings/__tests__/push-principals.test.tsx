/**
 * UX-54 (W5-T7) — CI push access (push principals) is no longer orphaned:
 * PageHeader titled with the nav label and a back link to Settings.
 */
import { render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { Project } from "@/lib/types"

vi.mock("next/link", () => ({
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  default: ({ href, children, ...rest }: any) => (
    <a href={typeof href === "string" ? href : "#"} {...rest}>
      {children}
    </a>
  ),
}))

vi.mock("sonner", () => ({
  toast: { success: vi.fn(), error: vi.fn() },
}))

let project: Project = {
  project_id: "p-1",
  workspace_id: "ws-1",
  tenant_id: "t-1",
  name: "Support bot",
  slug: "support-bot",
  archetype: "custom" as Project["archetype"],
  agent_id: "agent-1",
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
  kind: "agent",
}
vi.mock("@/contexts/project-context", () => ({
  useProjectContext: () => ({ project }),
}))

let actions = new Set<string>(["ProjectSettingsWrite"])
vi.mock("@/hooks/use-effective-actions", () => ({
  useEffectiveActions: () => ({ actions, isLoading: false, isError: false, role: null }),
}))

const listMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    revisions: {
      pushPrincipals: {
        list: (...a: unknown[]) => listMock(...a),
        add: vi.fn(),
        revoke: vi.fn(),
      },
    },
  },
}))

// The wizard is a heavy dialog that isn't under test here.
vi.mock("@/components/push-principals/add-wizard", () => ({
  AddWizard: () => null,
}))

import PushPrincipalsPage from "../push-principals/page"

function renderPage(): void {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  const wrap = (children: ReactNode) => (
    <QueryClientProvider client={qc}>{children}</QueryClientProvider>
  )
  render(wrap(<PushPrincipalsPage />))
}

beforeEach(() => {
  vi.clearAllMocks()
  actions = new Set(["ProjectSettingsWrite"])
  project = { ...project, agent_id: "agent-1" }
  listMock.mockResolvedValue({ principals: [] })
})

describe("PushPrincipalsPage", () => {
  it("has a PageHeader and a back link to project Settings", async () => {
    renderPage()
    expect(screen.getByTestId("push-principals-page")).toBeInTheDocument()
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("CI push access")
    expect(screen.getByTestId("push-principals-back")).toHaveAttribute(
      "href",
      "/workspaces/ws-1/projects/p-1/settings",
    )
    expect(screen.getByTestId("push-principal-add-button")).toBeInTheDocument()
    await waitFor(() => expect(screen.getByTestId("push-principals-empty")).toBeInTheDocument())
  })

  it("explains the missing permission on the disabled Add button", () => {
    actions = new Set()
    renderPage()
    expect(screen.getByTestId("push-principal-add-button-disabled")).toHaveAttribute(
      "title",
      expect.stringContaining("Needs permission to change project settings"),
    )
  })

  it("keeps the back link when the project has no agent", () => {
    project = { ...project, agent_id: null }
    renderPage()
    expect(screen.getByTestId("push-principals-no-agent")).toBeInTheDocument()
    expect(screen.getByTestId("push-principals-back")).toBeInTheDocument()
  })
})

/**
 * N-3 — the project card on the workspace overview only showed the
 * `archetype` chip (`custom`), with no indication the project is an
 * Endpoint (vs SDK / Cluster) project.
 *
 * W3-T1 — Home now embeds the compact ObservabilityPage (App Router hooks
 * via `useObservabilityState`) and reads posture / approvals / events, so
 * `next/navigation` and those API calls are stubbed here.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { render, screen } from "@testing-library/react"
import { describe, expect, it, vi } from "vitest"
import type { Project, Workspace } from "@/lib/types"

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), prefetch: vi.fn() }),
  usePathname: () => "/workspaces/ws-1",
  useSearchParams: () => new URLSearchParams(),
}))

const listMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    projects: { list: (...a: unknown[]) => listMock(...a) },
    workspaces: {
      getPosture: vi.fn().mockRejectedValue(new Error("403")),
      hitl: { list: vi.fn().mockResolvedValue({ requests: [] }) },
    },
    events: { list: vi.fn().mockResolvedValue({ events: [], total: 0 }) },
    posture: { series: vi.fn().mockResolvedValue({ buckets: [] }) },
    alerts: { list: vi.fn().mockResolvedValue({ firings: [], total: 0 }) },
    observability: {
      risk: { workspace: vi.fn().mockRejectedValue(new Error("403")) },
    },
  },
}))

vi.mock("@/hooks/use-workspace-sparklines-query", () => ({
  useWorkspaceSparklinesQuery: () => ({ data: undefined }),
}))

import { WorkspaceOverview } from "@/components/workspace/workspace-overview"

function wrap(node: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return render(<QueryClientProvider client={qc}>{node}</QueryClientProvider>)
}

const WORKSPACE: Workspace = {
  workspace_id: "ws-1",
  name: "Default Workspace",
  slug: "default",
  cascade_tenant_admins: false,
  project_count: 1,
  member_count: 1,
  created_at: "2026-01-01T00:00:00Z",
}

function project(overrides: Partial<Project>): Project {
  return {
    project_id: "p-1",
    workspace_id: "ws-1",
    tenant_id: "t-1",
    name: "SRE agent",
    slug: "sre-agent",
    archetype: "custom" as Project["archetype"],
    agent_id: null,
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
    ...overrides,
  }
}

describe("WorkspaceOverview — project kind chip (N-3)", () => {
  it("shows an Endpoint kind chip for an endpoint-kind project", async () => {
    listMock.mockResolvedValue({ projects: [project({ kind: "endpoint" })], total: 1 })
    wrap(<WorkspaceOverview workspace={WORKSPACE} />)
    expect(await screen.findByTestId("workspace-overview-project-kind-p-1")).toHaveTextContent(
      "Endpoint",
    )
  })

  it("shows an SDK kind chip for an agent-kind project", async () => {
    listMock.mockResolvedValue({ projects: [project({ kind: "agent" })], total: 1 })
    wrap(<WorkspaceOverview workspace={WORKSPACE} />)
    expect(await screen.findByTestId("workspace-overview-project-kind-p-1")).toHaveTextContent(
      "SDK",
    )
  })

  it("shows a Cluster kind chip for an infra-kind project", async () => {
    listMock.mockResolvedValue({ projects: [project({ kind: "infra" })], total: 1 })
    wrap(<WorkspaceOverview workspace={WORKSPACE} />)
    expect(await screen.findByTestId("workspace-overview-project-kind-p-1")).toHaveTextContent(
      "Cluster",
    )
  })
})

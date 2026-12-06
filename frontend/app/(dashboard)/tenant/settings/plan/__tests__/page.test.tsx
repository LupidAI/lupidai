/**
 * W6P-T2 — Plan & usage agrees with the rest of the console.
 *
 *   1. "Team members" uses the tenant overview's Team card source (the
 *      identity-provider directory, active people only), not the quota
 *      endpoint's `operators` count; falls back to Lupid's records when the
 *      directory is unreachable; and reads "Unavailable" with neither.
 *   2. The footer describes the actual audit lifecycle from the retention
 *      status (searchable → archived → deleted), the same windows the
 *      Retention page shows, not a hard-coded "kept for 7 years".
 */
import { render, screen, waitFor, within } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import type { TenantQuota } from "@/lib/types"

const quotaGet = vi.fn<() => Promise<TenantQuota>>()
const workspacesList = vi.fn()
const retentionStatus = vi.fn()
const operatorsList = vi.fn()
const apiFetchMock = vi.fn()

vi.mock("@/lib/api", () => ({
  api: {
    tenantQuota: { get: () => quotaGet() },
    workspaces: { list: (...a: unknown[]) => workspacesList(...a) },
    retention: { status: () => retentionStatus() },
    tenant: { operators: { list: () => operatorsList() } },
  },
}))

vi.mock("@/lib/utils", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/utils")>()
  return { ...actual, apiFetch: (path: string) => apiFetchMock(path) }
})

import PlanPage from "../page"

const QUOTA: TenantQuota = {
  tenant_id: "t1",
  tier: "enterprise",
  effective_limits: {
    max_agents: null,
    max_operators: null,
    max_api_keys: null,
    max_mcp_servers: null,
    max_workspaces: null,
    max_projects_per_workspace: null,
    audit_retention_days: 2555,
  },
  // The quota endpoint's operator records say 0 — the overview disagrees.
  usage: { agents: 219, operators: 0, api_keys: 8, mcp_servers: 0 },
}

const STATUS = {
  tenant_id: "t1",
  effective_hot_days: 365,
  effective_cold_days: 2555,
  hot_event_count: 57,
  cold_file_count: 0,
  cold_bytes_on_disk: 0,
  cold_dir: "./retention/t1",
  next_run_at: "2026-11-20T02:00:00Z",
}

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false, gcTime: 0 } },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

function teamUsed(): HTMLElement {
  return within(screen.getByTestId("tenant-quota-dim-operators")).getByTestId("tenant-quota-used")
}

beforeEach(() => {
  quotaGet.mockResolvedValue(QUOTA)
  workspacesList.mockResolvedValue({ workspaces: [{ project_count: 1 }] })
  retentionStatus.mockResolvedValue(STATUS)
  operatorsList.mockResolvedValue({ operators: [], total: 0 })
})

afterEach(() => {
  vi.clearAllMocks()
})

describe("Plan & usage — Team members", () => {
  it("counts active people from the identity-provider directory, like the Team card", async () => {
    apiFetchMock.mockResolvedValue({
      users: [
        { user_id: "u1", email: "a@x.io", role: "admin", is_active: true },
        { user_id: "u2", email: "b@x.io", role: "viewer" },
        { user_id: "u3", email: "c@x.io", role: "viewer", is_active: false },
      ],
    })
    render(wrap(<PlanPage />))
    await screen.findByTestId("tenant-quota-dim-operators")
    await waitFor(() => expect(teamUsed()).toHaveTextContent("2"))
    expect(apiFetchMock).toHaveBeenCalledWith("/api/auth/users")
    // The directory loaded, so Lupid's records aren't needed for the count.
    expect(operatorsList).not.toHaveBeenCalled()
    expect(screen.getByTestId("tenant-quota-dim-operators")).toHaveTextContent("Unlimited")
  })

  it("falls back to Lupid's records, labelled, when the directory is unreachable", async () => {
    apiFetchMock.mockRejectedValue(new Error("Can't reach the identity provider"))
    operatorsList.mockResolvedValue({
      operators: [
        { operator_id: "o1", email: "a@x.io", role: "admin", is_active: true },
        { operator_id: "o2", email: "b@x.io", role: "viewer", is_active: false },
      ],
      total: 2,
    })
    render(wrap(<PlanPage />))
    await screen.findByTestId("tenant-quota-dim-operators")
    await waitFor(() => expect(teamUsed()).toHaveTextContent("1"))
    expect(screen.getByTestId("tenant-plan-team-source")).toHaveTextContent(
      "from Lupid's records",
    )
  })

  it("says Unavailable instead of a misleading 0 when neither source has anyone", async () => {
    apiFetchMock.mockRejectedValue(new Error("Can't reach the identity provider"))
    render(wrap(<PlanPage />))
    await screen.findByTestId("tenant-quota-dim-operators")
    await waitFor(() =>
      expect(screen.getByTestId("tenant-plan-team-source")).toHaveTextContent("Unavailable"),
    )
    expect(teamUsed()).toHaveTextContent("—")
    expect(teamUsed()).not.toHaveTextContent("0")
  })
})

describe("Plan & usage — audit lifecycle", () => {
  beforeEach(() => {
    apiFetchMock.mockResolvedValue({ users: [] })
  })

  it("describes the retention lifecycle with the Retention page's windows", async () => {
    render(wrap(<PlanPage />))
    const line = await screen.findByTestId("tenant-quota-retention")
    await waitFor(() => expect(line).toHaveTextContent("searchable for 365 days"))
    expect(line).toHaveTextContent("archived for 7 years")
    expect(line).toHaveTextContent("deleted after 8 years")
    expect(line).not.toHaveTextContent(/kept for/i)
    expect(screen.getByTestId("tenant-plan-retention-link")).toHaveAttribute(
      "href",
      "/tenant/settings/retention",
    )
  })

  it("falls back to the plan allowance, labelled as such, when the lifecycle can't load", async () => {
    retentionStatus.mockRejectedValue(new Error("boom"))
    render(wrap(<PlanPage />))
    await waitFor(() =>
      expect(screen.getByTestId("tenant-quota-retention")).toHaveTextContent(
        "This plan allows up to 7 years of audit history",
      ),
    )
    expect(screen.getByTestId("tenant-quota-retention")).not.toHaveTextContent(/kept for/i)
    expect(screen.getByTestId("tenant-plan-retention-link")).toBeInTheDocument()
  })
})

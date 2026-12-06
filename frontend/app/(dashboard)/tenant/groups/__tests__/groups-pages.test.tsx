import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { Suspense } from "react"

const push = vi.hoisted(() => vi.fn())
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push, replace: vi.fn() }),
  usePathname: () => "/tenant/groups",
}))

vi.mock("next-auth/react", () => ({
  useSession: () => ({ data: { user: { tenant_id: "t1" } }, status: "authenticated" }),
}))

const actions = vi.hoisted(() => ({ set: new Set<string>(["TenantGroupCreate", "TenantGroupDelete"]) }))
vi.mock("@/hooks/use-effective-actions", () => ({
  useEffectiveActions: () => ({ actions: actions.set, isLoading: false }),
}))

vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

const groupsApi = vi.hoisted(() => ({
  list: vi.fn(),
  get: vi.fn(),
  create: vi.fn(),
  update: vi.fn(),
  delete: vi.fn(),
  members: { list: vi.fn(), add: vi.fn(), remove: vi.fn() },
  grants: { list: vi.fn(), create: vi.fn(), delete: vi.fn() },
}))
vi.mock("@/lib/api", () => ({ api: { tenant: { groups: groupsApi } } }))

// The tab bodies have their own suites; stub them so this file tests the
// page shells only.
vi.mock("@/components/groups/group-members-tab", () => ({
  GroupMembersTab: () => <div data-testid="group-members-tab" />,
}))
vi.mock("@/components/groups/group-grants-tab", () => ({
  GroupGrantsTab: () => <div data-testid="group-grants-tab" />,
}))
vi.mock("@/components/groups/group-settings-tab", () => ({
  GroupSettingsTab: () => <div data-testid="group-settings-tab" />,
}))

import TenantGroupsPage from "../page"
import GroupDetailPage from "../[id]/page"

const GROUP = {
  group_id: "g1",
  tenant_id: "t1",
  name: "SRE team",
  slug: "sre-team",
  description: "On-call engineers",
  created_by_email: "admin@example.com",
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
}

async function wrapDetail() {
  await act(async () => {
    wrap(<GroupDetailPage params={Promise.resolve({ id: "g1" })} />)
  })
}

function wrap(ui: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <Suspense fallback={null}>{ui}</Suspense>
    </QueryClientProvider>,
  )
}

beforeEach(() => {
  vi.clearAllMocks()
  actions.set = new Set(["TenantGroupCreate", "TenantGroupDelete"])
})

describe("Groups list", () => {
  it("shows an explanatory EmptyState with an example and no table headers at 0 rows", async () => {
    groupsApi.list.mockResolvedValue({ groups: [] })
    wrap(<TenantGroupsPage />)
    const empty = await screen.findByTestId("groups-list-empty")
    expect(within(empty).getByText("No groups yet")).toBeInTheDocument()
    expect(within(empty).getByText(/give the SRE team Operator on every endpoint project/)).toBeInTheDocument()
    expect(screen.queryByTestId("groups-list-table")).not.toBeInTheDocument()
    expect(screen.queryByRole("columnheader")).not.toBeInTheDocument()
    // One Create button (in the empty state), and it opens the dialog.
    const create = screen.getAllByTestId("groups-create-button")
    expect(create).toHaveLength(1)
    fireEvent.click(create[0])
    expect(await screen.findByTestId("groups-create-dialog")).toBeInTheDocument()
  })

  it("renders the table with a header-level Create action when groups exist", async () => {
    groupsApi.list.mockResolvedValue({ groups: [GROUP] })
    wrap(<TenantGroupsPage />)
    const row = await screen.findByTestId("group-row-g1")
    expect(within(row).getByText("SRE team")).toBeInTheDocument()
    expect(screen.getByTestId("groups-list-table")).toBeInTheDocument()
    expect(screen.getByRole("columnheader", { name: "Name" })).toBeInTheDocument()
    expect(screen.getByTestId("group-open-g1")).toHaveAttribute("href", "/tenant/groups/g1")
    expect(screen.getAllByTestId("groups-create-button")).toHaveLength(1)
    expect(screen.queryByTestId("groups-list-empty")).not.toBeInTheDocument()
  })

  it("shows a retryable error instead of an empty list when loading fails", async () => {
    groupsApi.list.mockRejectedValueOnce(new Error("boom")).mockResolvedValue({ groups: [GROUP] })
    wrap(<TenantGroupsPage />)
    const err = await screen.findByTestId("groups-list-error")
    fireEvent.click(within(err).getByTestId("error-state-retry"))
    expect(await screen.findByTestId("group-row-g1")).toBeInTheDocument()
  })
})

describe("Group detail", () => {
  beforeEach(() => {
    groupsApi.get.mockResolvedValue(GROUP)
    groupsApi.members.list.mockResolvedValue({
      members: [
        { operator_email: "a@example.com", added_at: "2026-01-01T00:00:00Z" },
        { operator_email: "b@example.com", added_at: "2026-01-01T00:00:00Z" },
      ],
    })
    groupsApi.grants.list.mockResolvedValue({ grants: [] })
  })

  it("has a title, a back link to Groups, the description and member/grant counts", async () => {
    await wrapDetail()
    expect(await screen.findByRole("heading", { level: 1, name: "SRE team" })).toBeInTheDocument()
    expect(screen.getByTestId("group-detail-back")).toHaveAttribute("href", "/tenant/groups")
    expect(screen.getByText("On-call engineers")).toBeInTheDocument()
    await waitFor(() =>
      expect(screen.getByTestId("group-detail-meta")).toHaveTextContent("2 members · 0 grants"),
    )
    // Tabs (and their test-ids) are kept.
    expect(screen.getByTestId("group-tab-members")).toBeInTheDocument()
    expect(screen.getByTestId("group-tab-grants")).toBeInTheDocument()
    expect(screen.getByTestId("group-tab-settings")).toBeInTheDocument()
    expect(screen.getByTestId("group-detail-page")).toBeInTheDocument()
  })

  it("deletes from the overflow only after typing the group name", async () => {
    groupsApi.delete.mockResolvedValue(undefined)
    await wrapDetail()
    await screen.findByRole("heading", { level: 1, name: "SRE team" })

    fireEvent.click(screen.getByTestId("group-detail-header-overflow"))
    fireEvent.click(await screen.findByTestId("group-detail-delete"))

    const dialog = await screen.findByTestId("group-delete-dialog")
    const confirm = within(dialog).getByRole("button", { name: "Delete group" })
    expect(confirm).toBeDisabled()
    fireEvent.change(within(dialog).getByTestId("group-delete-dialog-typed"), { target: { value: "SRE" } })
    expect(confirm).toBeDisabled()
    fireEvent.change(within(dialog).getByTestId("group-delete-dialog-typed"), { target: { value: "SRE team" } })
    expect(confirm).toBeEnabled()
    fireEvent.click(confirm)

    await waitFor(() => expect(groupsApi.delete).toHaveBeenCalledWith("g1"))
    await waitFor(() => expect(push).toHaveBeenCalledWith("/tenant/groups"))
  })

  it("warns in the delete dialog when the group still has grants", async () => {
    groupsApi.grants.list.mockResolvedValue({
      grants: [{ grant_id: "gr1", role: "Operator", scope_kind: "project", scope_id: "p1", scope_name: "P", granted_by_email: "x", granted_at: "2026-01-01T00:00:00Z" }],
    })
    await wrapDetail()
    await waitFor(() => expect(screen.getByTestId("group-detail-meta")).toHaveTextContent("1 grant"))
    fireEvent.click(screen.getByTestId("group-detail-header-overflow"))
    fireEvent.click(await screen.findByTestId("group-detail-delete"))
    const dialog = await screen.findByTestId("group-delete-dialog")
    expect(within(dialog).getByText(/Remove them on the Grants tab first/)).toBeInTheDocument()
  })

  it("disables Delete when the role lacks TenantGroupDelete", async () => {
    actions.set = new Set(["TenantGroupCreate"])
    await wrapDetail()
    await screen.findByRole("heading", { level: 1, name: "SRE team" })
    fireEvent.click(screen.getByTestId("group-detail-header-overflow"))
    const item = await screen.findByTestId("group-detail-delete")
    expect(item).toHaveAttribute("data-disabled")
  })

  it("shows a retryable error when the group can't be loaded", async () => {
    groupsApi.get.mockRejectedValue(new Error("not found"))
    await wrapDetail()
    expect(await screen.findByTestId("group-detail-error")).toBeInTheDocument()
    expect(screen.getByTestId("group-detail-back")).toBeInTheDocument()
  })
})

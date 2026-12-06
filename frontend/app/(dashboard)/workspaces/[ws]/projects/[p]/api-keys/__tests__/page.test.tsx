/**
 * UX-55 (W5-T7) — project API keys:
 *   - gated on `ProjectKeyManage` (the backend route's action), not the
 *     coarse tenant-admin role, with the shared "This needs the … permission"
 *     denied copy;
 *   - rows lead with the key label (or "Key 1a2b3c4d…"), the key ID is a
 *     copyable secondary value;
 *   - relative expiry with a warn chip under 7 days; expired keys are not
 *     counted as active;
 *   - real empty states; Revoke in a destructive row menu behind a confirm.
 */
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { ApiKeyRecord, Project } from "@/lib/types"

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => "/workspaces/ws-1/projects/p-1/api-keys",
  useSearchParams: () => ({ get: () => null, toString: () => "" }),
}))

vi.mock("next/link", () => ({
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  default: ({ href, children, ...rest }: any) => (
    <a href={typeof href === "string" ? href : "#"} {...rest}>
      {children}
    </a>
  ),
}))

vi.mock("sonner", () => ({
  toast: { success: vi.fn(), error: vi.fn(), info: vi.fn() },
}))

const PROJECT: Project = {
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
  useProjectContext: () => ({ project: PROJECT }),
}))

// The page must NOT depend on the coarse admin role any more: a project
// admin who is not a tenant admin still manages this project's keys.
vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({
    isSuperAdmin: false,
    isAdmin: false,
    user: { tenant_id: "t-1" },
  }),
}))

let actions: Set<string> | undefined = new Set(["ProjectKeyManage"])
vi.mock("@/hooks/use-effective-actions", () => ({
  useEffectiveActions: () => ({ actions, isLoading: actions === undefined, isError: false, role: null }),
}))

const listMock = vi.fn()
const revokeMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    projectKeys: {
      list: (...a: unknown[]) => listMock(...a),
      revoke: (...a: unknown[]) => revokeMock(...a),
      rotate: vi.fn(),
      create: vi.fn(),
    },
  },
}))

import ApiKeysPage from "../page"

const DAY = 86_400_000

function key(overrides: Partial<ApiKeyRecord>): ApiKeyRecord {
  return {
    id: "a434289e-0000-4000-8000-000000000001",
    tenant_id: "t-1",
    email: "ops@example.com",
    role: "operator",
    created_by: "admin:ops@example.com",
    created_at: "2026-01-01T00:00:00Z",
    revoked_at: null,
    last_used_at: null,
    expires_at: null,
    label: null,
    ...overrides,
  }
}

function renderPage(): void {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, gcTime: 0 } },
  })
  const wrap = (children: ReactNode) => (
    <QueryClientProvider client={qc}>{children}</QueryClientProvider>
  )
  render(wrap(<ApiKeysPage />))
}

beforeEach(() => {
  vi.clearAllMocks()
  actions = new Set(["ProjectKeyManage"])
  revokeMock.mockResolvedValue(undefined)
})

describe("Project API keys page", () => {
  it("is gated on ProjectKeyManage with the shared denied copy", async () => {
    actions = new Set(["ProjectSettingsWrite"])
    renderPage()
    const denied = await screen.findByTestId("project-api-keys-denied-state")
    expect(denied).toHaveTextContent("This needs the “Project key manage” permission.")
    expect(denied).not.toHaveTextContent(/tenant admins/i)
    expect(listMock).not.toHaveBeenCalled()
  })

  it("lists keys for a project key manager who is not a tenant admin", async () => {
    const now = Date.now()
    listMock.mockResolvedValue({
      keys: [
        key({
          id: "11111111-aaaa-4000-8000-000000000001",
          label: "sdk:support-agent",
          expires_at: new Date(now + 3 * DAY + 3_600_000).toISOString(),
        }),
        key({ id: "22222222-bbbb-4000-8000-000000000002", label: null }),
        key({
          id: "33333333-cccc-4000-8000-000000000003",
          label: "old launcher",
          // Postgres text timestamp form the backend sends.
          expires_at: "2020-01-01 00:00:00.00+00",
        }),
      ],
    })
    renderPage()

    // Label leads; unlabelled keys fall back to the short key ID.
    await waitFor(() =>
      expect(
        screen.getByTestId("api-key-row-title-11111111-aaaa-4000-8000-000000000001"),
      ).toHaveTextContent("sdk:support-agent"),
    )
    expect(
      screen.getByTestId("api-key-row-title-22222222-bbbb-4000-8000-000000000002"),
    ).toHaveTextContent("Key 22222222…")
    // The full UUID is one click away.
    expect(
      screen.getByTestId("api-key-row-copy-11111111-aaaa-4000-8000-000000000001"),
    ).toBeInTheDocument()

    // Expiring in 3 days → warn chip; expired → "Expired", not active.
    const soon = screen.getByTestId("api-key-row-expiry-11111111-aaaa-4000-8000-000000000001")
    expect(soon).toHaveTextContent("Expires in 3 days")
    expect(soon.querySelector("[data-intent='warn']")).not.toBeNull()
    expect(
      screen.getByTestId("api-key-row-status-33333333-cccc-4000-8000-000000000003"),
    ).toHaveTextContent("Expired")
    expect(screen.getByTestId("api-keys-filter-active")).toHaveTextContent("2")
    expect(screen.getByTestId("api-keys-filter-expired")).toHaveTextContent("1")
    expect(screen.getByTestId("api-keys-expiring-soon")).toHaveTextContent("1 expiring within 7 days")
  })

  it("shows a real empty state with a Mint action and no filter strip", async () => {
    listMock.mockResolvedValue({ keys: [] })
    renderPage()
    const empty = await screen.findByTestId("api-keys-empty")
    expect(empty).toHaveTextContent("No API keys yet")
    expect(screen.getByTestId("api-keys-empty-mint")).toBeInTheDocument()
    expect(screen.queryByTestId("api-keys-filter-all")).toBeNull()
    expect(screen.queryByText("No matches.")).toBeNull()
  })

  it("distinguishes a filtered-out list from an empty one", async () => {
    listMock.mockResolvedValue({ keys: [key({ label: "ci-bot" })] })
    renderPage()
    await screen.findByTestId("api-keys-search-input")
    fireEvent.change(screen.getByTestId("api-keys-search-input"), {
      target: { value: "nothing-matches" },
    })
    expect(await screen.findByTestId("api-keys-no-match")).toHaveTextContent("No keys match")
    fireEvent.click(screen.getByTestId("api-keys-clear-filters"))
    await waitFor(() => expect(screen.queryByTestId("api-keys-no-match")).toBeNull())
  })

  it("revokes from the row menu only after confirmation", async () => {
    const k = key({ id: "44444444-dddd-4000-8000-000000000004", label: "ci-bot" })
    listMock.mockResolvedValue({ keys: [k] })
    renderPage()
    fireEvent.click(await screen.findByTestId(`api-key-row-menu-${k.id}`))
    const item = await screen.findByTestId(`api-key-row-revoke-${k.id}`)
    expect(item).toHaveAttribute("data-variant", "destructive")
    fireEvent.click(item)
    expect(revokeMock).not.toHaveBeenCalled()
    const dialog = await screen.findByTestId("api-key-row-revoke-dialog")
    expect(within(dialog).getByText("Revoke ci-bot?")).toBeInTheDocument()
    fireEvent.click(screen.getByTestId("api-key-row-revoke-dialog-confirm"))
    await waitFor(() => expect(revokeMock).toHaveBeenCalledWith("ws-1", "p-1", k.id))
  })
})

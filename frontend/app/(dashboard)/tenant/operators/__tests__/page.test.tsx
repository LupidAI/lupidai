import { fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import { beforeEach, describe, expect, it, vi } from "vitest"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"

// ── Mocks ────────────────────────────────────────────────────────────────────

const auth = vi.hoisted(() => ({
  role: "admin" as "admin" | "superadmin",
}))

vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({
    user: { user_id: "u-self", email: "me@example.com", tenant_id: "t-own" },
    role: auth.role,
    isLoading: false,
    isSuperAdmin: auth.role === "superadmin",
    isAdmin: true,
  }),
}))

const apiFetch = vi.hoisted(() => vi.fn())
vi.mock("@/lib/utils", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/utils")>()
  return { ...actual, apiFetch }
})

const grantCreate = vi.hoisted(() => vi.fn())
const platformTenants = vi.hoisted(() => vi.fn())
vi.mock("@/lib/api", () => ({
  api: {
    operatorGrants: { create: grantCreate },
    tenant: { platform: { tenants: platformTenants } },
  },
}))

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => "/tenant/operators",
}))

vi.mock("sonner", () => ({
  toast: { success: vi.fn(), error: vi.fn(), info: vi.fn() },
}))

import UsersPage from "../page"

// ── Helpers ──────────────────────────────────────────────────────────────────

const USERS = [
  { user_id: "u-self", email: "me@example.com", full_name: "Me Myself", role: "admin", is_active: true },
  { user_id: "u-2", email: "op@example.com", full_name: "Olive Operator", role: "operator", is_active: true },
]

type Route = (opts?: RequestInit) => unknown

function routeApi(routes: Record<string, Route>) {
  apiFetch.mockImplementation(async (path: string, opts?: RequestInit) => {
    const key = `${opts?.method ?? "GET"} ${path}`
    const handler = routes[key]
    if (!handler) throw new Error(`unmocked ${key}`)
    return handler(opts)
  })
}

const baseRoutes: Record<string, Route> = {
  "GET /api/auth/me": () => ({ user: { user_id: "u-self" } }),
  "GET /api/auth/users": () => ({ users: USERS }),
  "GET /api/auth/users/activity": () => ({ actions: [] }),
}

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <UsersPage />
    </QueryClientProvider>,
  )
}

function calls(key: string) {
  return apiFetch.mock.calls.filter(
    ([path, opts]) => `${(opts as RequestInit | undefined)?.method ?? "GET"} ${path}` === key,
  )
}

// Minimal stand-in for user-event (not a dependency of this repo).
const user = {
  click: async (el: Element) => { fireEvent.click(el) },
  type: async (el: Element, text: string) => {
    const current = (el as HTMLInputElement).value ?? ""
    fireEvent.change(el, { target: { value: current + text } })
  },
  clear: async (el: Element) => { fireEvent.change(el, { target: { value: "" } }) },
}

async function openAddDialog(u: typeof user) {
  const usr = u
  await usr.click(await screen.findByTestId("add-user-btn"))
  return screen.findByTestId("invite-dialog")
}

beforeEach(() => {
  auth.role = "admin"
  apiFetch.mockReset()
  grantCreate.mockReset().mockResolvedValue({ granted: true })
  platformTenants.mockReset().mockRejectedValue(new Error("no tenants"))
  routeApi(baseRoutes)
})

// ── Tests ────────────────────────────────────────────────────────────────────

describe("Team page", () => {
  it("is called Team, has no 'Tenant settings' eyebrow, and uses real tabs", async () => {
    renderPage()
    expect(screen.getByRole("heading", { level: 1, name: "Team" })).toBeInTheDocument()
    expect(screen.queryByText(/tenant settings/i)).not.toBeInTheDocument()
    expect(screen.getByRole("tab", { name: "Members" })).toHaveAttribute("aria-selected", "true")
    expect(screen.getByRole("tab", { name: "Audit log" })).toBeInTheDocument()
    expect(await screen.findByTestId("user-row-u-2")).toBeInTheDocument()
  })

  it("switches to the audit log through the tab", async () => {
    renderPage()
    await user.click(screen.getByTestId("team-tab-audit"))
    expect(await screen.findByText("No user activity recorded yet")).toBeInTheDocument()
  })

  it("renders a recoverable ErrorState when the identity provider is unreachable", async () => {
    let fail = true
    routeApi({
      ...baseRoutes,
      "GET /api/auth/users": () => {
        if (fail) throw new Error("Can't reach the identity provider")
        return { users: USERS }
      },
    })
    renderPage()

    const err = await screen.findByTestId("team-load-error")
    expect(within(err).getByText("Can't reach the identity provider")).toBeInTheDocument()
    expect(within(err).getByText(/People who already have access can still sign in/)).toBeInTheDocument()
    // No raw red text and no automatic retries: exactly one call.
    expect(calls("GET /api/auth/users")).toHaveLength(1)

    fail = false
    await user.click(within(err).getByTestId("error-state-retry"))
    expect(await screen.findByTestId("user-row-u-2")).toBeInTheDocument()
    expect(calls("GET /api/auth/users")).toHaveLength(2)
  })

  it("names a generic IdP error differently and keeps the raw message in Details", async () => {
    routeApi({
      ...baseRoutes,
      "GET /api/auth/users": () => {
        throw new Error("Failed to list users from Zitadel")
      },
    })
    renderPage()
    const err = await screen.findByTestId("team-load-error")
    expect(within(err).getByText("The identity provider returned an error")).toBeInTheDocument()
    expect(within(err).getByTestId("error-state-details")).toHaveTextContent("Failed to list users from Zitadel")
  })

  it("links superadmins to the identity-provider settings from the IdP error", async () => {
    auth.role = "superadmin"
    routeApi({
      ...baseRoutes,
      "GET /api/auth/users": () => {
        throw new Error("Can't reach the identity provider")
      },
    })
    renderPage()
    const link = await screen.findByTestId("team-idp-settings-link")
    expect(link).toHaveAttribute("href", "/tenant/platform/identity-provider")
  })
})

describe("Add teammate dialog", () => {
  it("is the only add flow, defaults to Viewer + Invite by email, and hides the tenant picker for admins", async () => {
    renderPage()
    expect(screen.getAllByTestId("add-user-btn")).toHaveLength(1)
    expect(screen.queryByTestId("provision-login-btn")).not.toBeInTheDocument()

    const dialog = await openAddDialog(user)
    expect(within(dialog).getByText("Add a teammate")).toBeInTheDocument()
    expect(within(dialog).getByTestId("add-teammate-role-viewer")).toHaveAttribute("aria-checked", "true")
    expect(within(dialog).getByTestId("add-teammate-role-admin")).toHaveAttribute("aria-checked", "false")
    expect(within(dialog).getByTestId("add-teammate-mode-invite")).toHaveAttribute("aria-checked", "true")
    expect(within(dialog).queryByTestId("add-teammate-tenant")).not.toBeInTheDocument()
    // Invite mode needs no typed password.
    expect(within(dialog).queryByLabelText("Temporary password")).not.toBeInTheDocument()
  })

  it("invite by email creates the sign-in, grants the role, and shows the one-time password once", async () => {
    const posted: Record<string, unknown>[] = []
    routeApi({
      ...baseRoutes,
      "POST /api/auth/users": (opts) => {
        posted.push(JSON.parse(String(opts?.body)))
        return { user: { user_id: "u-new" } }
      },
    })
    renderPage()
    const dialog = await openAddDialog(user)

    const submit = within(dialog).getByTestId("invite-submit-btn")
    expect(submit).toBeDisabled()
    await user.type(within(dialog).getByLabelText("Full name"), "Jane Smith")
    await user.type(within(dialog).getByLabelText("Email address"), "jane@example.com")
    expect(submit).toBeEnabled()
    await user.click(submit)

    const creds = await screen.findByTestId("add-teammate-credentials")
    expect(posted).toHaveLength(1)
    expect(posted[0]).toMatchObject({ full_name: "Jane Smith", email: "jane@example.com", role: "viewer" })
    const pw = String(posted[0].password)
    expect(pw).toMatch(/^(?=.*[A-Z])(?=.*[a-z])(?=.*[0-9])(?=.*[^A-Za-z0-9]).{16}$/)
    expect(within(creds).getByTestId("add-teammate-issued-password")).toHaveTextContent(pw)
    expect(grantCreate).toHaveBeenCalledWith({ email: "jane@example.com", role: "viewer" })
    expect(calls("POST /api/operator-mgmt/by-email/provision-login")).toHaveLength(0)
    expect(screen.getByText(/doesn.t send email/)).toBeInTheDocument()
  })

  it("set a temporary password requires a password that meets the policy", async () => {
    renderPage()
    const dialog = await openAddDialog(user)
    await user.type(within(dialog).getByLabelText("Full name"), "Jane Smith")
    await user.type(within(dialog).getByLabelText("Email address"), "jane@example.com")
    await user.click(within(dialog).getByTestId("add-teammate-mode-password"))

    const submit = within(dialog).getByTestId("invite-submit-btn")
    const pw = within(dialog).getByLabelText("Temporary password")
    await user.type(pw, "weak")
    expect(submit).toBeDisabled()

    await user.click(within(dialog).getByTestId("provision-generate-pw"))
    expect(submit).toBeEnabled()
  })

  it("lets a superadmin target another tenant through the provision-login route", async () => {
    auth.role = "superadmin"
    const provisioned: Record<string, unknown>[] = []
    routeApi({
      ...baseRoutes,
      "POST /api/operator-mgmt/by-email/provision-login": (opts) => {
        provisioned.push(JSON.parse(String(opts?.body)))
        return { ok: true }
      },
    })
    renderPage()
    const dialog = await openAddDialog(user)

    // Tenant list unavailable → falls back to a tenant-ID field, prefilled
    // with the caller's own tenant.
    const tenant = await within(dialog).findByTestId("add-teammate-tenant")
    expect(tenant).toHaveValue("t-own")
    await user.clear(tenant)
    await user.type(tenant, "t-other")
    await user.click(within(dialog).getByTestId("add-teammate-role-admin"))
    await user.type(within(dialog).getByLabelText("Full name"), "First Admin")
    await user.type(within(dialog).getByLabelText("Email address"), "admin@other.example")
    await user.click(within(dialog).getByTestId("invite-submit-btn"))

    await screen.findByTestId("add-teammate-credentials")
    expect(provisioned).toHaveLength(1)
    expect(provisioned[0]).toMatchObject({ tenant_id: "t-other", role: "admin", email: "admin@other.example" })
    expect(calls("POST /api/auth/users")).toHaveLength(0)
    // The tenant role grant would land in the caller's tenant; it is skipped.
    expect(grantCreate).not.toHaveBeenCalled()
  })

  it("keeps a superadmin on their own tenant using the regular create route", async () => {
    auth.role = "superadmin"
    routeApi({ ...baseRoutes, "POST /api/auth/users": () => ({ user: { user_id: "u-new" } }) })
    renderPage()
    const dialog = await openAddDialog(user)
    await user.type(within(dialog).getByLabelText("Full name"), "Jane Smith")
    await user.type(within(dialog).getByLabelText("Email address"), "jane@example.com")
    await user.click(within(dialog).getByTestId("invite-submit-btn"))
    await waitFor(() => expect(calls("POST /api/auth/users")).toHaveLength(1))
    expect(calls("POST /api/operator-mgmt/by-email/provision-login")).toHaveLength(0)
  })
})

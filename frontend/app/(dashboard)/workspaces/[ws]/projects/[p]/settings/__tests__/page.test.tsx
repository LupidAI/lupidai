/**
 * UX-54 (W5-T7) — project Settings: plain-language header, anchor sub-nav
 * (General · Approvals · CI push access · Add-ons · Danger zone), the
 * Add-ons link that replaced "change add-ons individually below", sentence
 * case values, and a Danger zone whose Suspend / Archive go through
 * ConfirmActionDialog.
 */
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { Project } from "@/lib/types"

const pushMock = vi.fn()
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: pushMock, replace: vi.fn() }),
  usePathname: () => "/workspaces/ws-1/projects/p-1/settings",
  useParams: () => ({ ws: "ws-1", p: "p-1" }),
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

const BASE_PROJECT: Project = {
  project_id: "p-1",
  workspace_id: "ws-1",
  tenant_id: "t-1",
  name: "Support bot",
  slug: "support-bot",
  archetype: "customer_support" as Project["archetype"],
  agent_id: "agent-1",
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
  kind: "agent",
}
let PROJECT: Project = { ...BASE_PROJECT }

vi.mock("@/contexts/project-context", () => ({
  useProjectContext: () => ({ project: PROJECT }),
}))

// Effective actions, per scope kind. Project scope carries the Owner role
// (edit gate) and ProjectSettingsWrite (Suspend); workspace scope carries
// WorkspaceProjectDelete (Archive).
let projectActions = new Set<string>(["ProjectSettingsWrite"])
let workspaceActions = new Set<string>(["WorkspaceProjectDelete"])
let projectRole = "WorkspaceOwner"
vi.mock("@/hooks/use-effective-actions", () => ({
  useEffectiveActions: (scope: { kind: string }) =>
    scope.kind === "workspace"
      ? { actions: workspaceActions, isLoading: false, isError: false, role: "WorkspaceOwner" }
      : { actions: projectActions, isLoading: false, isError: false, role: projectRole },
}))

const suspendMutateAsync = vi.fn()
vi.mock("@/hooks/use-agent-actions", () => ({
  useAgentActions: () => ({
    suspend: { mutateAsync: suspendMutateAsync, isPending: false },
    activate: { mutate: vi.fn(), isPending: false },
  }),
}))

const agentGetMock = vi.fn()
const projectDeleteMock = vi.fn()
vi.mock("@/lib/api", () => ({
  api: {
    agents: { get: (...a: unknown[]) => agentGetMock(...a) },
    projects: {
      update: vi.fn(),
      delete: (...a: unknown[]) => projectDeleteMock(...a),
    },
  },
}))

import ProjectSettingsPage from "../page"

function renderPage(): void {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, gcTime: 0 } },
  })
  const wrap = (children: ReactNode) => (
    <QueryClientProvider client={qc}>{children}</QueryClientProvider>
  )
  render(wrap(<ProjectSettingsPage />))
}

beforeEach(() => {
  vi.clearAllMocks()
  PROJECT = { ...BASE_PROJECT }
  projectRole = "WorkspaceOwner"
  projectActions = new Set(["ProjectSettingsWrite"])
  workspaceActions = new Set(["WorkspaceProjectDelete"])
  agentGetMock.mockResolvedValue({
    agent_id: "agent-1",
    name: "support-agent",
    status: "active",
    framework: "langchain",
    data_classes: ["pii"],
  })
  projectDeleteMock.mockResolvedValue(undefined)
  suspendMutateAsync.mockResolvedValue({})
})

describe("ProjectSettingsPage", () => {
  it("uses plain-language copy and never mentions the revisions orchestrator", () => {
    renderPage()
    expect(screen.getByTestId("project-settings-header")).toHaveTextContent(
      "Changes here create a revision that may need approval.",
    )
    expect(screen.getByTestId("project-settings-header")).not.toHaveTextContent(
      "Only owners can edit",
    )
    expect(screen.queryByText(/orchestrator/i)).toBeNull()
    expect(screen.queryByText(/below/i)).toBeNull()
  })

  it("tells a Project admin they can edit fields but not the approval policy", () => {
    projectRole = "ProjectAdmin"
    renderPage()
    expect(screen.getByTestId("project-settings-header")).toHaveTextContent(
      "Only owners can change the approval policy.",
    )
    // Name / slug / description follow the backend gate (ProjectSettingsWrite).
    expect(screen.getByTestId("project-settings-name-edit")).not.toBeDisabled()
    expect(screen.getByTestId("project-settings-slug-edit")).not.toBeDisabled()
    expect(screen.getByTestId("project-settings-description-edit")).not.toBeDisabled()
    // The approval policy stays Owner-only.
    expect(
      screen.getByTestId("project-settings-approval-threshold-readonly-hint"),
    ).toBeInTheDocument()
  })

  it("tells a viewer the page is read-only and disables every Edit", () => {
    projectRole = "Viewer"
    projectActions = new Set(["ProjectRead"])
    renderPage()
    expect(screen.getByTestId("project-settings-header")).toHaveTextContent(
      "You can view these settings. Changing them needs the Project admin or Owner role.",
    )
    expect(screen.getByTestId("project-settings-name-edit")).toBeDisabled()
    expect(screen.getByTestId("project-settings-description-edit")).toBeDisabled()
  })

  it("renders the anchor sub-nav; CI push access lives only in its sub-tab", () => {
    renderPage()
    const href = (id: string) =>
      screen.getByTestId(`project-settings-subnav-${id}`).getAttribute("href")
    expect(href("general")).toBe("#general")
    expect(href("approvals")).toBe("#approvals")
    expect(href("addons")).toBe("/workspaces/ws-1/projects/p-1/integrations")
    expect(href("danger-zone")).toBe("#danger-zone")
    // No duplicate side-nav arrow link to CI push access.
    expect(screen.queryByTestId("project-settings-subnav-push-access")).toBeNull()
    // Each anchor target exists on the page.
    for (const id of ["general", "approvals", "danger-zone"]) {
      expect(document.getElementById(id)).not.toBeNull()
    }
    // The Approvals card keeps a one-line pointer (not a second section).
    expect(screen.getByTestId("project-settings-push-access-link")).toHaveAttribute(
      "href",
      "/workspaces/ws-1/projects/p-1/settings/push-principals",
    )
    expect(screen.getAllByText("CI push access")).toHaveLength(1)
  })

  it("highlights the sub-nav entry of the section in view", () => {
    const observers: Array<{
      cb: IntersectionObserverCallback
      targets: Element[]
    }> = []
    class FakeIO {
      targets: Element[] = []
      constructor(cb: IntersectionObserverCallback) {
        observers.push({ cb, targets: this.targets })
      }
      observe(el: Element) {
        this.targets.push(el)
      }
      disconnect() {}
      unobserve() {}
      takeRecords() {
        return []
      }
    }
    vi.stubGlobal("IntersectionObserver", FakeIO)
    try {
      renderPage()
      const general = screen.getByTestId("project-settings-subnav-general")
      expect(general).toHaveAttribute("aria-current", "location")
      const io = observers[0]
      expect(io.targets.map((t) => t.id)).toEqual(["general", "approvals", "danger-zone"])
      const fire = (id: string, isIntersecting: boolean) =>
        act(() => {
          io.cb(
            [{ target: document.getElementById(id), isIntersecting } as unknown as IntersectionObserverEntry],
            {} as IntersectionObserver,
          )
        })
      fire("general", false)
      fire("approvals", true)
      expect(screen.getByTestId("project-settings-subnav-approvals")).toHaveAttribute(
        "aria-current",
        "location",
      )
      expect(general).not.toHaveAttribute("aria-current")
      // Clicking a short final section highlights it directly.
      fireEvent.click(screen.getByTestId("project-settings-subnav-danger-zone"))
      expect(screen.getByTestId("project-settings-subnav-danger-zone")).toHaveAttribute(
        "aria-current",
        "location",
      )
    } finally {
      vi.unstubAllGlobals()
    }
  })

  it("highlights the last section once a short page is scrolled to the bottom", () => {
    class FakeIO {
      observe() {}
      disconnect() {}
      unobserve() {}
      takeRecords() {
        return []
      }
    }
    vi.stubGlobal("IntersectionObserver", FakeIO)
    try {
      renderPage()
      // RTL's container div holds the page, like the dashboard's <main>.
      const container = document.getElementById("general")?.closest("body > div")
      if (!(container instanceof HTMLElement)) throw new Error("no container")
      // The page's scroll container: scrolled 100px of a 1000px page in a
      // 900px viewport, i.e. at the bottom, while "General" still fills the
      // top band (it never fully leaves on a short page).
      Object.defineProperty(container, "scrollTop", { configurable: true, value: 100 })
      Object.defineProperty(container, "clientHeight", { configurable: true, value: 900 })
      Object.defineProperty(container, "scrollHeight", { configurable: true, value: 1000 })
      act(() => {
        container.dispatchEvent(new Event("scroll"))
      })
      expect(screen.getByTestId("project-settings-subnav-danger-zone")).toHaveAttribute(
        "aria-current",
        "location",
      )
      expect(screen.getByTestId("project-settings-subnav-general")).not.toHaveAttribute(
        "aria-current",
      )
    } finally {
      vi.unstubAllGlobals()
    }
  })

  it("shows the project type, set at creation", () => {
    renderPage()
    expect(screen.getByTestId("project-settings-kind")).toHaveTextContent("SDK")
    expect(screen.getByTestId("project-settings-kind-hint")).toHaveTextContent(
      "Set at creation. It can't be changed later.",
    )
  })

  it("shows Endpoint for an endpoint project and no placeholder archetype", () => {
    PROJECT = { ...BASE_PROJECT, kind: "endpoint", archetype: "custom" as Project["archetype"] }
    renderPage()
    expect(screen.getByTestId("project-settings-kind")).toHaveTextContent("Endpoint")
    expect(screen.queryByTestId("project-settings-archetype")).toBeNull()
    expect(screen.queryByText("Custom")).toBeNull()
    // The Add-ons pointer moves under the project type.
    expect(screen.getByTestId("project-settings-addons-link")).toHaveAttribute(
      "href",
      "/workspaces/ws-1/projects/p-1/integrations",
    )
  })

  it("shows the archetype in sentence case and links its help to Add-ons", async () => {
    renderPage()
    expect(screen.getByTestId("project-settings-archetype")).toHaveTextContent("Customer support")
    expect(screen.getByTestId("project-settings-addons-link")).toHaveAttribute(
      "href",
      "/workspaces/ws-1/projects/p-1/integrations",
    )
    // Existing test-ids survive the restyle.
    for (const id of [
      "project-settings-support-bot",
      "project-settings-name",
      "project-settings-slug",
      "project-settings-name-edit",
      "project-settings-approval-policy",
      "project-settings-approval-threshold",
      "project-settings-approval-threshold-banner",
    ]) {
      expect(screen.getByTestId(id)).toBeInTheDocument()
    }
    await waitFor(() =>
      expect(screen.getByTestId("project-settings-data-class-pii")).toBeInTheDocument(),
    )
  })

  it("suspends the agent from the danger zone only after confirmation", async () => {
    renderPage()
    const button = await screen.findByTestId("project-settings-danger-suspend")
    await waitFor(() => expect(button).not.toBeDisabled())
    fireEvent.click(button)
    expect(suspendMutateAsync).not.toHaveBeenCalled()
    fireEvent.click(await screen.findByTestId("project-suspend-dialog-confirm"))
    await waitFor(() => expect(suspendMutateAsync).toHaveBeenCalledTimes(1))
  })

  it("archives only after typing the slug, then returns to the workspace", async () => {
    renderPage()
    fireEvent.click(screen.getByTestId("project-settings-danger-archive"))
    const dialog = await screen.findByTestId("project-settings-archive-dialog")
    expect(dialog).toHaveTextContent("permanently deleted")
    // Archiving is a soft delete: it does not stop the agent.
    expect(dialog).toHaveTextContent(
      "Archiving doesn't suspend the agent. Suspend it first if it must stop.",
    )
    const confirm = screen.getByTestId("project-settings-archive-dialog-confirm")
    expect(confirm).toBeDisabled()
    fireEvent.change(screen.getByTestId("project-settings-archive-dialog-typed"), {
      target: { value: "support-bot" },
    })
    expect(confirm).not.toBeDisabled()
    fireEvent.click(confirm)
    await waitFor(() => expect(projectDeleteMock).toHaveBeenCalledWith("ws-1", "p-1"))
    await waitFor(() => expect(pushMock).toHaveBeenCalledWith("/workspaces/ws-1"))
  })

  it("disables danger actions with the reason when permissions are missing", async () => {
    projectActions = new Set()
    workspaceActions = new Set()
    renderPage()
    expect(screen.getByTestId("project-settings-danger-archive")).toBeDisabled()
    expect(screen.getByTestId("project-settings-danger-archive-row-reason")).toHaveTextContent(
      "Needs permission to delete projects",
    )
    await waitFor(() =>
      expect(
        screen.getByTestId("project-settings-danger-suspend-row-reason"),
      ).toHaveTextContent("Needs permission to change project settings"),
    )
    expect(screen.getByTestId("project-settings-danger-suspend")).toBeDisabled()
  })
})

/**
 * Project devices page — EV-FE-DEVICES-SECTIONED (A.7).
 *
 * Coverage: devices render in the list (no "pending backend" banner),
 * row clicks navigate to the A.6 detail page. The chip + sort logic
 * is exhaustively covered in `components/devices/__tests__/devices-list.test.tsx`;
 * the page test only verifies the integration is wired together.
 */
import { render, screen, waitFor, within } from "@testing-library/react"
import {
  QueryClient,
  QueryClientProvider,
} from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { Device, DevicesResponse, Project, Workspace } from "@/lib/types"

// ─── Mocks ──────────────────────────────────────────────────────────────────

const listDevicesMock = vi.fn<(params?: unknown) => Promise<DevicesResponse>>()
const endpointEventsMock = vi.fn<() => Promise<unknown[]>>(() =>
  Promise.resolve([]),
)

vi.mock("@/lib/api", () => ({
  api: {
    devices: {
      list: (...a: unknown[]) => listDevicesMock(...a),
    },
  },
}))

// `<EndpointCoveragePanel>` & `<EnrollDeviceSheet>` reach into deeper API
// surfaces; stub them out — the page test cares about the new sectioned
// layout, not those siblings.
vi.mock("@/components/endpoint-coverage-panel", () => ({
  EndpointCoveragePanel: () => <div data-testid="mock-coverage-panel" />,
}))
vi.mock("@/components/enroll-device-sheet", () => ({
  EnrollDeviceSheet: () => null,
}))
vi.mock("@/components/device-coverage-badge", () => ({
  DeviceCoverageBadge: () => <span data-testid="mock-coverage-badge" />,
}))
vi.mock("@/lib/hooks/use-project-endpoint-events", () => ({
  useProjectEndpointEvents: () => ({ data: [] }),
}))

vi.mock("next/link", () => ({
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  default: ({ href, children, ...rest }: any) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}))

const notFoundMock = vi.fn(() => {
  throw new Error("notFound() called")
})
// UX-40 (W3-T7): `<DevicesList>` now reads `?state=` / `?enroll=` from the
// URL and writes them back via the router, so the page needs the full
// navigation hook surface alongside `notFound`.
vi.mock("next/navigation", () => ({
  notFound: () => notFoundMock(),
  usePathname: () => "/workspaces/ws-1/projects/p-1/devices",
  useRouter: () => ({ replace: vi.fn(), push: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
}))

let projectCtx: { project: Project }
let workspaceCtx: { workspace: Workspace }
vi.mock("@/contexts/project-context", () => ({
  useProjectContext: () => projectCtx,
}))
vi.mock("@/contexts/workspace-context", () => ({
  useWorkspaceContext: () => workspaceCtx,
}))

import ProjectDevicesPage from "@/app/(dashboard)/workspaces/[ws]/projects/[p]/devices/page"

// ─── Fixtures ───────────────────────────────────────────────────────────────

function makeDevice(over: Partial<Device> = {}): Device {
  return {
    device_id: "dev-1",
    machine_hostname: "host-1",
    platform: "linux",
    launcher_version: "v0.4.1",
    installed_agents: [],
    status: "active",
    enrolled_at: "2026-05-01T00:00:00.000Z",
    last_heartbeat_at: "2026-06-01T11:59:00.000Z",
    policy_version: "v17",
    ...over,
  }
}

function makeProject(over: Partial<Project> = {}): Project {
  return {
    project_id: "p-1",
    workspace_id: "ws-1",
    tenant_id: "t-1",
    name: "Project 1",
    slug: "project-1",
    archetype: "engineering",
    agent_id: null,
    created_at: "2026-05-01T00:00:00.000Z",
    updated_at: "2026-05-01T00:00:00.000Z",
    kind: "endpoint",
    ...over,
  } as Project
}

function makeWorkspace(): Workspace {
  return {
    workspace_id: "ws-1",
    slug: "ws-1",
    name: "WS 1",
  } as unknown as Workspace
}

function wrap(children: ReactNode): ReactNode {
  const qc = new QueryClient({
    defaultOptions: {
      queries: { retry: false, refetchOnWindowFocus: false },
      mutations: { retry: false },
    },
  })
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>
}

beforeEach(() => {
  listDevicesMock.mockReset()
  endpointEventsMock.mockReset()
  notFoundMock.mockReset()
  projectCtx = { project: makeProject() }
  workspaceCtx = { workspace: makeWorkspace() }
})

// ─── Tests ──────────────────────────────────────────────────────────────────

describe("ProjectDevicesPage (A.7)", () => {
  it("D-3: renders the list with no 'pending backend' banner or ticket id", async () => {
    listDevicesMock.mockResolvedValue({
      devices: [makeDevice()],
      total: 1,
    })

    render(wrap(<ProjectDevicesPage />))

    expect(await screen.findByTestId("devices-list")).toBeInTheDocument()
    expect(screen.queryByTestId("devices-fleet-banner")).toBeNull()
    expect(document.body.textContent ?? "").not.toMatch(/EV-BE-|pending backend/i)
  })

  it("renders one row per device with state chip + detail link", async () => {
    listDevicesMock.mockResolvedValue({
      devices: [
        makeDevice({ device_id: "dev-a", machine_hostname: "host-a" }),
        makeDevice({ device_id: "dev-b", machine_hostname: "host-b" }),
      ],
      total: 2,
    })

    render(wrap(<ProjectDevicesPage />))

    await waitFor(() => {
      expect(screen.getByTestId("device-row-dev-a")).toBeInTheDocument()
      expect(screen.getByTestId("device-row-dev-b")).toBeInTheDocument()
    })

    const rowA = screen.getByTestId("device-row-dev-a")
    expect(
      within(rowA).getByTestId("device-state-chip"),
    ).toBeInTheDocument()
    expect(
      within(rowA).getByTestId("device-row-dev-a-link"),
    ).toHaveAttribute(
      "href",
      "/workspaces/ws-1/projects/p-1/devices/dev-a",
    )
  })

  it("renders the empty state when there are no devices", async () => {
    listDevicesMock.mockResolvedValue({ devices: [], total: 0 })

    render(wrap(<ProjectDevicesPage />))

    // EmptyState renders the title text from `devices-list.tsx`.
    await waitFor(() => {
      expect(
        screen.getByText(/No devices enrolled yet/i),
      ).toBeInTheDocument()
    })
  })

  it("calls notFound when the project is not an endpoint project", () => {
    projectCtx = { project: makeProject({ kind: "agent" }) }

    expect(() => render(wrap(<ProjectDevicesPage />))).toThrow(
      /notFound\(\) called/,
    )
    expect(notFoundMock).toHaveBeenCalled()
  })
})

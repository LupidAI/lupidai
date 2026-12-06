/**
 * W1P-T3 — the "Threat vectors" tile strip reflows instead of squeezing
 * eight fixed columns into whatever width is left beside the docked
 * sidebar (which truncated every label to "Cust…", "Cont…", "Iden…").
 *
 * jsdom has no layout engine, so we assert the contract at the class /
 * DOM level:
 *
 *   1. The grid's column counts (container-query breakpoints) all divide
 *      8 evenly, and the count is never set as an inline style.
 *   2. Every vector name is rendered in full and is NOT a `truncate`
 *      (ellipsis) span — it may wrap to a second line instead.
 *   3. Every existing `vector-tile-<ID>` test-id survives, and a 0 count
 *      stays neutral (no accent colour) per the StatTile intent rules.
 */
import { render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import type { ReactNode } from "react"
import { beforeEach, describe, expect, it, vi } from "vitest"

import type { AlertsResponse, EffectiveAddonsResponse, Project } from "@/lib/types"

const listMock = vi.fn<(...args: unknown[]) => Promise<AlertsResponse>>()

vi.mock("@/lib/api", () => ({
  api: {
    alerts: {
      list: (...a: unknown[]) => listMock(...a),
      ack: () => Promise.resolve({}),
    },
    alertRules: { get: vi.fn(), evidence: vi.fn() },
    agents: { get: () => Promise.resolve({}), list: () => Promise.resolve({ agents: [], total: 0 }) },
    tenant: { alerts: { dlq: () => Promise.resolve({ dlq: [], total: 0 }) } },
  },
}))

vi.mock("@/hooks/use-auth", () => ({
  useAuth: () => ({
    user: { email: "admin@example.com" },
    role: "admin",
    isSuperAdmin: false,
    isOwner: false,
    isLoading: false,
  }),
}))

vi.mock("@/components/threat-graph", () => ({
  ThreatGraph: () => <div data-testid="mock-threat-graph" />,
}))

vi.mock("sonner", () => ({
  toast: { success: vi.fn(), error: vi.fn(), warning: vi.fn() },
}))

vi.mock("next-auth/react", () => ({
  useSession: () => ({ data: null, status: "unauthenticated" }),
}))

vi.mock("@/hooks/use-schema-dimensions", () => ({
  useSchemaDimensions: () => ({ dimensions: [], isLoading: false, isError: false }),
}))

vi.mock("next-themes", () => ({
  useTheme: () => ({ resolvedTheme: "light", theme: "light" }),
}))

vi.mock("next/link", () => ({
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  default: ({ href, children, ...rest }: any) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}))

interface FakeEventSource {
  url: string
  readyState: number
  onopen: (() => void) | null
  onerror: (() => void) | null
  close: () => void
  addEventListener: (type: string, cb: (event: Event) => void) => void
}
function MockEventSource(this: void, url: string): FakeEventSource {
  return {
    url,
    readyState: 0,
    onopen: null,
    onerror: null,
    close: vi.fn(),
    addEventListener: () => {},
  }
}

function makeProject(): Project {
  return {
    project_id: "p-1",
    workspace_id: "ws-1",
    tenant_id: "t-1",
    name: "Test Project",
    slug: "test-project",
    archetype: "custom",
    agent_id: "agent-1",
    created_at: "2026-05-01T00:00:00.000Z",
    updated_at: "2026-05-01T00:00:00.000Z",
    kind: "agent",
  }
}

function makeAddons(): EffectiveAddonsResponse {
  return {
    project_id: "p-1",
    workspace_id: "ws-1",
    tenant_id: "t-1",
    addons: {},
  } as EffectiveAddonsResponse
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

import { ProjectContextProvider } from "@/contexts/project-context"
import AlertsPage from "@/app/(dashboard)/workspaces/[ws]/projects/[p]/alerts/page"

const VECTOR_IDS = ["CUSTOM", "CONTAIN", "POLICY", "INTRUSION", "DATA", "IDENTITY", "BEHAVIOR", "OTHER"]
const VECTOR_NAMES: Record<string, string> = {
  CUSTOM: "Custom rule",
  CONTAIN: "Containment",
  POLICY: "Policy enforcement",
  INTRUSION: "Intrusion attempt",
  DATA: "Data plane",
  IDENTITY: "Identity",
  BEHAVIOR: "Behavior",
  OTHER: "Other",
}

beforeEach(() => {
  listMock.mockReset()
  listMock.mockResolvedValue({ alerts: [], total: 0, unacked_count: 0 })
  ;(
    globalThis as unknown as { EventSource: new (url: string) => FakeEventSource }
  ).EventSource = MockEventSource as unknown as new (url: string) => FakeEventSource
})

async function renderPage() {
  render(
    wrap(
      <ProjectContextProvider project={makeProject()} effectiveAddons={makeAddons()}>
        <AlertsPage />
      </ProjectContextProvider>,
    ),
  )
  // Tiles render skeletons until the alerts query resolves; wait for data.
  await waitFor(() => expect(screen.getByTestId("vector-tile-CUSTOM")).toBeInTheDocument())
  return screen.getByTestId("vector-strip-grid")
}

describe("Threat vectors strip (W1P-T3 reflow)", () => {
  it("divides the eight tiles evenly at every breakpoint (no lone 8th tile)", async () => {
    const grid = await renderPage()
    // Container-query driven column counts; each must divide 8 so the
    // last row is never a single orphaned "Other" tile.
    const cols = [...grid.className.matchAll(/(?:^|\s)(?:@[a-z0-9]+(?:\/\w+)?:)?grid-cols-(\d+)/g)].map((m) => Number(m[1]))
    expect(cols.length).toBeGreaterThanOrEqual(2)
    for (const n of cols) expect(8 % n, `grid-cols-${n} leaves an uneven last row`).toBe(0)
    expect(cols).toContain(8)
    // The queries resolve against the wrapper, which must be a container.
    expect(grid.parentElement?.className).toMatch(/(^|\s)@container(\/\w+)?(\s|$)/)
    // The old implementation set the column count inline.
    expect(grid.style.gridTemplateColumns).toBe("")
  })

  it("renders every vector name in full, wrapping rather than truncating", async () => {
    await renderPage()
    for (const id of VECTOR_IDS) {
      const tile = screen.getByTestId(`vector-tile-${id}`)
      const name = screen.getByTestId(`vector-tile-${id}-name`)
      expect(tile).toContainElement(name)
      expect(name).toHaveTextContent(VECTOR_NAMES[id])
      expect(name.className).not.toMatch(/\btruncate\b/)
      expect(name.className).not.toMatch(/\bwhitespace-nowrap\b/)
      // Word-boundary wrapping only: no mid-word breaks ("Containme/nt").
      expect(name.className).not.toMatch(/\bbreak-(words|all)\b/)
      // The ID + name block flows inline (a flex row cannot wrap the name).
      expect(name.parentElement?.className).not.toMatch(/\bflex\b/)
    }
  })

  it("keeps a 0 count neutral (no vector accent colour) per the StatTile intent rules", async () => {
    await renderPage()
    for (const id of VECTOR_IDS) {
      const tile = screen.getByTestId(`vector-tile-${id}`)
      const count = tile.querySelector<HTMLElement>(".tabular-nums")
      expect(count).not.toBeNull()
      expect(count?.textContent).toBe("0")
      expect(count?.style.color).toBe("")
    }
  })
})

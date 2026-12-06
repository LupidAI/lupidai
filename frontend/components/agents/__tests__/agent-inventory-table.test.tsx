/**
 * W3-T2 (UX-29) — workspace agent inventory: row normalisation, URL filter
 * parsing / serialising, filtering, and the table's filter toolbar.
 */
import { act, fireEvent, render, screen, within } from "@testing-library/react"
import { afterEach, describe, expect, it, vi } from "vitest"

import { AgentInventoryTable, inventoryTotalLabel } from "@/components/agents/agent-inventory-table"
import {
  EMPTY_INVENTORY_FILTERS,
  buildInventoryRows,
  deviceStatus,
  filterInventory,
  hasActiveInventoryFilters,
  inventoryFiltersToSearch,
  inventoryStatusInfo,
  normalizeAgent,
  normalizeDevice,
  parseInventoryFilters,
  type InventoryFilters,
  type InventoryRow,
} from "@/hooks/use-workspace-agent-inventory"
import type { Agent, Device, Project } from "@/lib/types"

const WS = "7a0dcab8-67b8-456c-bb4e-4c38935d5596"
const NOW = new Date("2026-11-13T12:00:00Z")

function project(overrides: Partial<Project> = {}): Project {
  return {
    project_id: "p-sdk",
    workspace_id: WS,
    tenant_id: "t-1",
    name: "Billing bot",
    slug: "billing-bot",
    archetype: "custom",
    agent_id: null,
    kind: "agent",
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
    ...overrides,
  } as Project
}

function agent(overrides: Partial<Agent> = {}): Agent {
  return {
    agent_id: "a-1",
    name: "billing-agent",
    owner_email: "owner@example.com",
    status: "active",
    trust_level: "medium",
    framework: "langchain",
    purpose: "",
    declared_tools: [],
    data_classes: [],
    version: 1,
    created_at: "2026-01-01T00:00:00Z",
    updated_at: "2026-01-01T00:00:00Z",
    ...overrides,
  }
}

function device(overrides: Partial<Device> = {}): Device {
  return {
    device_id: "d-1",
    machine_hostname: "spear-laptop",
    platform: "linux",
    installed_agents: [],
    status: "active",
    enrolled_at: "2026-01-01T00:00:00Z",
    last_heartbeat_at: "2026-11-13T11:59:00Z",
    policy_version: "v3",
    ...overrides,
  }
}

const SDK_PROJECT = project()
const INFRA_PROJECT = project({ project_id: "p-infra", name: "Gateway", kind: "infra" })
const ENDPOINT_PROJECT = project({ project_id: "p-ep", name: "Laptops", kind: "endpoint" })

// ─── Normalisation ─────────────────────────────────────────────────────

describe("normalizeAgent", () => {
  it("maps an SDK agent to an sdk row linking to the project's agent page", () => {
    const row = normalizeAgent(
      agent({ governance_posture: "observe", last_active: "2026-11-13T10:00:00Z" }),
      SDK_PROJECT,
    )
    expect(row).toMatchObject({
      kind: "sdk",
      id: "a-1",
      name: "billing-agent",
      secondary: "langchain",
      project: { id: "p-sdk", name: "Billing bot", kind: "agent" },
      status: "active",
      posture: "observe",
      lastSeen: "2026-11-13T10:00:00Z",
      href: `/workspaces/${WS}/projects/p-sdk/agent?agent=a-1`,
    })
  })

  it("marks agents of infrastructure projects as infra", () => {
    expect(normalizeAgent(agent(), INFRA_PROJECT).kind).toBe("infra")
  })

  it("keeps lifecycle states and treats a missing posture / last activity as null", () => {
    const row = normalizeAgent(agent({ status: "suspended", governance_posture: null }), SDK_PROJECT)
    expect(row.status).toBe("suspended")
    expect(row.posture).toBeNull()
    expect(row.lastSeen).toBeNull()
    expect(row.secondary).toBe("langchain")
  })
})

describe("normalizeDevice / deviceStatus", () => {
  it("maps a fresh heartbeat to active and links to device detail", () => {
    const row = normalizeDevice(device({ fleet_name: "Engineering" }), ENDPOINT_PROJECT, NOW)
    expect(row).toMatchObject({
      kind: "device",
      id: "d-1",
      name: "spear-laptop",
      secondary: "linux · Engineering",
      status: "active",
      posture: null,
      lastSeen: "2026-11-13T11:59:00Z",
      href: `/workspaces/${WS}/projects/p-ep/devices/d-1`,
    })
  })

  it("never heartbeated → silent; quiet for over a day → offline; disconnected → offline", () => {
    expect(deviceStatus(device({ last_heartbeat_at: null }), NOW)).toBe("silent")
    expect(deviceStatus(device({ last_heartbeat_at: "2026-11-13T11:00:00Z" }), NOW)).toBe("silent")
    expect(deviceStatus(device({ last_heartbeat_at: "2026-11-11T11:00:00Z" }), NOW)).toBe("offline")
    expect(deviceStatus(device({ status: "disconnected" }), NOW)).toBe("offline")
  })

  it("no policy version → stale_policy; revoked stays revoked", () => {
    expect(deviceStatus(device({ policy_version: "" }), NOW)).toBe("stale_policy")
    expect(deviceStatus(device({ status: "revoked" }), NOW)).toBe("revoked")
  })

  it("strips the device: prefix from hostnames", () => {
    expect(normalizeDevice(device({ machine_hostname: "device:host-7" }), ENDPOINT_PROJECT, NOW).name).toBe(
      "host-7",
    )
  })
})

describe("buildInventoryRows", () => {
  it("lists agents for agent/infra projects and devices for endpoint projects", () => {
    const rows = buildInventoryRows(
      [
        { project: SDK_PROJECT, agents: [agent()] },
        { project: INFRA_PROJECT, agents: [agent({ agent_id: "a-2", name: "proxy" })] },
        {
          project: ENDPOINT_PROJECT,
          agents: [
            // Device agent: not listed on its own, but its posture lands on the device.
            agent({ agent_id: "a-dev", name: "device:spear-laptop", framework: "device", governance_posture: "enforce" }),
            // The endpoint project's declared agent is not an inventory row either.
            agent({ agent_id: "a-decl", name: "declared", framework: "" }),
          ],
          devices: [device(), device({ device_id: "d-2", machine_hostname: "build-box" })],
        },
      ],
      NOW,
    )
    expect(rows.map((r) => [r.kind, r.id])).toEqual([
      ["sdk", "a-1"],
      ["infra", "a-2"],
      ["device", "d-1"],
      ["device", "d-2"],
    ])
    expect(rows.find((r) => r.id === "d-1")?.posture).toBe("enforce")
    expect(rows.find((r) => r.id === "d-2")?.posture).toBeNull()
  })

  it("skips device agents that show up in an agent project's list", () => {
    const rows = buildInventoryRows(
      [{ project: SDK_PROJECT, agents: [agent(), agent({ agent_id: "x", name: "device:h", framework: "device" })] }],
      NOW,
    )
    expect(rows.map((r) => r.id)).toEqual(["a-1"])
  })

  it("a project whose data hasn't loaded contributes no rows", () => {
    expect(buildInventoryRows([{ project: ENDPOINT_PROJECT }], NOW)).toEqual([])
  })
})

describe("inventoryStatusInfo", () => {
  it("uses the registry labels (glossary: Silent, Offline, Policy out of date, Outdated engine)", () => {
    expect(inventoryStatusInfo("silent")).toMatchObject({ intent: "warn", label: "Silent" })
    expect(inventoryStatusInfo("offline")).toMatchObject({ intent: "danger", label: "Offline" })
    expect(inventoryStatusInfo("stale_policy").label).toBe("Policy out of date")
    expect(inventoryStatusInfo("version_drift").label).toBe("Outdated engine")
    expect(inventoryStatusInfo("active")).toMatchObject({ intent: "ok", label: "Active" })
    expect(inventoryStatusInfo("suspended")).toMatchObject({ intent: "danger", label: "Suspended" })
    expect(inventoryStatusInfo("quarantined").intent).toBe("danger")
  })
})

// ─── Filters ───────────────────────────────────────────────────────────

describe("parseInventoryFilters", () => {
  it("reads ?status=silent", () => {
    expect(parseInventoryFilters(new URLSearchParams("status=silent"))).toEqual({
      ...EMPTY_INVENTORY_FILTERS,
      status: ["silent"],
    })
  })

  it("accepts aliases and comma lists, dropping unknown values", () => {
    const f = parseInventoryFilters(
      new URLSearchParams("status=stale,offline,bogus,drift&plane=endpoint&project=p-ep&q=%20laptop%20"),
    )
    expect(f).toEqual({
      status: ["stale_policy", "offline", "version_drift"],
      plane: "device",
      project: "p-ep",
      q: "laptop",
    })
  })

  it("is empty for no params, unknown plane, or null", () => {
    expect(parseInventoryFilters(new URLSearchParams(""))).toEqual(EMPTY_INVENTORY_FILTERS)
    expect(parseInventoryFilters(new URLSearchParams("plane=mainframe")).plane).toBeNull()
    expect(parseInventoryFilters(null)).toEqual(EMPTY_INVENTORY_FILTERS)
  })
})

describe("inventoryFiltersToSearch", () => {
  it("writes active filters and keeps unrelated params", () => {
    const qs = inventoryFiltersToSearch(
      { status: ["silent", "offline"], plane: "device", project: null, q: "  host " },
      new URLSearchParams("tab=x&status=active&project=old"),
    )
    const sp = new URLSearchParams(qs)
    expect(sp.get("tab")).toBe("x")
    expect(sp.get("status")).toBe("silent,offline")
    expect(sp.get("plane")).toBe("device")
    expect(sp.has("project")).toBe(false)
    expect(sp.get("q")).toBe("host")
  })

  it("round-trips through parseInventoryFilters", () => {
    const f: InventoryFilters = { status: ["stale_policy"], plane: "sdk", project: "p-1", q: "bot" }
    expect(parseInventoryFilters(new URLSearchParams(inventoryFiltersToSearch(f)))).toEqual(f)
  })

  it("a clean view has a clean query string", () => {
    expect(inventoryFiltersToSearch(EMPTY_INVENTORY_FILTERS)).toBe("")
    expect(hasActiveInventoryFilters(EMPTY_INVENTORY_FILTERS)).toBe(false)
  })
})

const ROWS: InventoryRow[] = buildInventoryRows(
  [
    { project: SDK_PROJECT, agents: [agent(), agent({ agent_id: "a-3", name: "ops-agent", status: "suspended" })] },
    { project: INFRA_PROJECT, agents: [agent({ agent_id: "a-2", name: "proxy" })] },
    {
      project: ENDPOINT_PROJECT,
      devices: [
        device(),
        device({ device_id: "d-2", machine_hostname: "build-box", last_heartbeat_at: null }),
        device({ device_id: "d-3", machine_hostname: "old-box", last_heartbeat_at: "2026-11-01T00:00:00Z" }),
      ],
    },
  ],
  NOW,
)

describe("filterInventory", () => {
  const f = (patch: Partial<InventoryFilters>) => ({ ...EMPTY_INVENTORY_FILTERS, ...patch })
  const ids = (rows: InventoryRow[]) => rows.map((r) => r.id)

  it("returns everything without filters", () => {
    expect(filterInventory(ROWS, EMPTY_INVENTORY_FILTERS)).toHaveLength(ROWS.length)
  })

  it("filters by status (any of several)", () => {
    expect(ids(filterInventory(ROWS, f({ status: ["silent"] })))).toEqual(["d-2"])
    expect(ids(filterInventory(ROWS, f({ status: ["silent", "offline"] })))).toEqual(["d-2", "d-3"])
  })

  it("filters by plane and project", () => {
    expect(ids(filterInventory(ROWS, f({ plane: "infra" })))).toEqual(["a-2"])
    expect(ids(filterInventory(ROWS, f({ project: "p-sdk" })))).toEqual(["a-1", "a-3"])
  })

  it("searches name, project name and secondary line, case-insensitively", () => {
    expect(ids(filterInventory(ROWS, f({ q: "BUILD" })))).toEqual(["d-2"])
    expect(ids(filterInventory(ROWS, f({ q: "gateway" })))).toEqual(["a-2"])
    expect(filterInventory(ROWS, f({ q: "linux" }))).toHaveLength(3)
  })

  it("combines filters", () => {
    expect(ids(filterInventory(ROWS, f({ plane: "sdk", status: ["suspended"] })))).toEqual(["a-3"])
    expect(filterInventory(ROWS, f({ plane: "sdk", status: ["silent"] }))).toEqual([])
  })
})

// ─── Table ─────────────────────────────────────────────────────────────

const PROJECTS = [SDK_PROJECT, INFRA_PROJECT, ENDPOINT_PROJECT]

function renderTable(filters: InventoryFilters = EMPTY_INVENTORY_FILTERS, onFiltersChange = vi.fn()) {
  render(
    <AgentInventoryTable
      workspaceId={WS}
      rows={ROWS}
      projects={PROJECTS}
      filters={filters}
      onFiltersChange={onFiltersChange}
    />,
  )
  return onFiltersChange
}

function renderedIds(): string[] {
  return screen
    .queryAllByTestId(/^agent-inventory-name-/)
    .map((el) => el.getAttribute("data-entity-id") ?? "")
}

afterEach(() => {
  vi.useRealTimers()
})

describe("AgentInventoryTable", () => {
  it("renders one row per agent/device with name links, plane, status and project", () => {
    renderTable()
    expect(renderedIds().sort()).toEqual(["a-1", "a-2", "a-3", "d-1", "d-2", "d-3"])

    const laptop = screen.getByTestId("agent-inventory-name-d-1")
    expect(within(laptop).getByTestId("entity-link-label")).toHaveAttribute(
      "href",
      `/workspaces/${WS}/projects/p-ep/devices/d-1`,
    )
    const bot = screen.getByTestId("agent-inventory-name-a-1")
    expect(within(bot).getByTestId("entity-link-label")).toHaveAttribute(
      "href",
      `/workspaces/${WS}/projects/p-sdk/agent?agent=a-1`,
    )
    expect(screen.getByTestId("agent-inventory-status-d-2")).toHaveTextContent("Silent")
    expect(screen.getByTestId("agent-inventory-status-d-3")).toHaveTextContent("Offline")
    expect(screen.getByTestId("agent-inventory-count")).toHaveTextContent("3 agents · 3 devices")
    // Raw enums never reach the UI.
    expect(screen.queryByText("stale_policy")).toBeNull()
    expect(screen.queryByText("version_drift")).toBeNull()
  })

  it("applies ?status=silent from the filters prop", () => {
    renderTable({ ...EMPTY_INVENTORY_FILTERS, status: ["silent"] })
    expect(renderedIds()).toEqual(["d-2"])
    expect(screen.getByTestId("agent-inventory-count")).toHaveTextContent("1 of 6")
    expect(screen.getByTestId("agent-inventory-status-filter")).toHaveTextContent("Silent")
  })

  it("shows a no-matches state that clears the filters", () => {
    const onChange = renderTable({ ...EMPTY_INVENTORY_FILTERS, q: "nothing-here" })
    expect(screen.getByTestId("agent-inventory-no-matches")).toBeInTheDocument()
    fireEvent.click(screen.getByTestId("agent-inventory-empty-clear"))
    expect(onChange).toHaveBeenCalledWith(EMPTY_INVENTORY_FILTERS)
  })

  it("debounces search into onFiltersChange, keeping the other filters", () => {
    vi.useFakeTimers()
    const onChange = renderTable({ ...EMPTY_INVENTORY_FILTERS, plane: "device" })
    fireEvent.change(screen.getByTestId("agent-inventory-search"), { target: { value: "build" } })
    expect(onChange).not.toHaveBeenCalled()
    act(() => {
      vi.advanceTimersByTime(300)
    })
    expect(onChange).toHaveBeenCalledWith({ ...EMPTY_INVENTORY_FILTERS, plane: "device", q: "build" })
  })

  it("Clear filters resets everything", () => {
    const onChange = renderTable({ status: ["offline"], plane: "device", project: "p-ep", q: "box" })
    fireEvent.click(screen.getByTestId("agent-inventory-clear-filters"))
    expect(onChange).toHaveBeenCalledWith(EMPTY_INVENTORY_FILTERS)
  })

  it("has no Clear filters button for a clean view", () => {
    renderTable()
    expect(screen.queryByTestId("agent-inventory-clear-filters")).toBeNull()
  })
})

describe("inventoryTotalLabel", () => {
  it("counts agents and devices separately", () => {
    expect(inventoryTotalLabel([])).toBe("0 agents")
    expect(inventoryTotalLabel(ROWS.filter((r) => r.kind === "device").slice(0, 1))).toBe("1 device")
    expect(inventoryTotalLabel(ROWS)).toBe("3 agents · 3 devices")
  })
})

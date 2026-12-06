"use client"

/**
 * Workspace agent inventory (UX plan W3-T2, UX-29): every SDK agent,
 * infrastructure agent and enrolled device across a workspace's projects,
 * normalised into one row shape for the `/workspaces/[ws]/agents` table.
 *
 * No new backend: this is a client fan-out over the workspace's projects
 * using the EXISTING per-project calls and query keys, so the inventory
 * shares cache entries with the pages it links to:
 *
 *   - projects             `["projects", ws]`                    api.projects.list
 *   - agents (per project) `["agents-names", "project", p]`      api.agents.list(ws, p, {limit: 200})
 *                          (shared with the agent page, revisions list and
 *                          `useProjectAgentNames`)
 *   - devices (endpoint)   `["devices", "list", "project", p]`   api.devices.list({workspace_id, project_id})
 *                          (shared with the Devices list, health tab and
 *                          project badges)
 *
 * Agent and infrastructure projects contribute their agents. Endpoint
 * projects contribute their devices; their per-device "device agents"
 * are not listed separately (they ARE the device), but their governance
 * posture is joined onto the device row. A project's own fetch failing
 * only drops that project's rows (`failedProjects`), never the table.
 *
 * The pure helpers (`normalizeAgent`, `normalizeDevice`,
 * `buildInventoryRows`, `parseInventoryFilters`, `filterInventory`, …)
 * are exported for the table and for tests.
 */

import { useMemo } from "react"
import { useQueries, useQuery, type UseQueryResult } from "@tanstack/react-query"
import { Ban, CircleDashed, ShieldAlert } from "lucide-react"

import { resolveDeviceState } from "@/components/devices/device-state-chip"
import { api } from "@/lib/api"
import { humanizeIdentifier } from "@/lib/humanize"
import { statusFor, type StatusInfo } from "@/lib/status"
import type {
  Agent,
  AgentsResponse,
  Device,
  DevicesResponse,
  Project,
  ProjectKind,
} from "@/lib/types"

// ─── Row shape ─────────────────────────────────────────────────────────

/** What a row is: an SDK agent, an infrastructure agent or an enrolled device. */
export type InventoryKind = "sdk" | "device" | "infra"

export const INVENTORY_KINDS: readonly InventoryKind[] = ["sdk", "device", "infra"]

/**
 * One status vocabulary for agents and devices. Device health states use
 * the `device_state` registry values (so `?status=silent` /
 * `?status=stale_policy` from the workspace Home tiles match); agent
 * lifecycle states keep the backend's `AgentStatus` values.
 */
export type InventoryStatus =
  | "active"
  | "silent"
  | "offline"
  | "stale_policy"
  | "version_drift"
  | "revoked"
  | "provisioning"
  | "inactive"
  | "suspended"
  | "quarantined"
  | "decommissioned"

/** Display order for the status filter: problems first. */
export const INVENTORY_STATUSES: readonly InventoryStatus[] = [
  "offline",
  "silent",
  "stale_policy",
  "version_drift",
  "suspended",
  "quarantined",
  "revoked",
  "provisioning",
  "active",
  "inactive",
  "decommissioned",
]

export type InventoryPosture = "observe" | "enforce"

export interface InventoryProjectRef {
  id: string
  name: string
  kind: ProjectKind
}

export interface InventoryRow {
  kind: InventoryKind
  /** agent_id or device_id. */
  id: string
  /** Human name: agent name, or the device hostname. */
  name: string
  /** One short secondary line (framework, platform, fleet). */
  secondary: string | null
  project: InventoryProjectRef
  status: InventoryStatus
  /** `null` = no explicit posture (the agent inherits the project default, or unknown). */
  posture: InventoryPosture | null
  /** ISO timestamp of the last heartbeat / activity; `null` = never. */
  lastSeen: string | null
  /** Agent page or device detail. */
  href: string
}

// ─── Presentation helpers (pure) ───────────────────────────────────────

export const INVENTORY_KIND_LABELS: Record<InventoryKind, string> = {
  sdk: "SDK",
  device: "Endpoint",
  infra: "Infrastructure",
}

/** PLANE_ICONS key for a row kind. */
export const INVENTORY_KIND_PLANE: Record<InventoryKind, "sdk" | "endpoint" | "infra"> = {
  sdk: "sdk",
  device: "endpoint",
  infra: "infra",
}

const AGENT_ONLY_STATUS: Partial<Record<InventoryStatus, StatusInfo>> = {
  quarantined: { intent: "danger", label: "Quarantined", icon: ShieldAlert },
  inactive: { intent: "neutral", label: "Inactive", icon: CircleDashed },
  decommissioned: { intent: "neutral", label: "Decommissioned", icon: Ban },
}

/** `{intent, label, icon}` for an inventory status, via the status registry. */
export function inventoryStatusInfo(status: InventoryStatus): StatusInfo {
  const own = AGENT_ONLY_STATUS[status]
  if (own) return own
  if (status === "suspended" || status === "provisioning") {
    return statusFor("workspace_state", status)
  }
  return statusFor("device_state", status)
}

// ─── Normalisation (pure) ──────────────────────────────────────────────

const AGENT_STATUSES: ReadonlySet<string> = new Set([
  "active",
  "provisioning",
  "inactive",
  "suspended",
  "quarantined",
  "decommissioned",
])

function projectRef(project: Project): InventoryProjectRef {
  return { id: project.project_id, name: project.name, kind: projectKind(project) }
}

/** Backend rows always carry `kind`; older fixtures may not (default "agent"). */
export function projectKind(project: Pick<Project, "kind">): ProjectKind {
  const k = project.kind
  return k === "endpoint" || k === "infra" || k === "agent" ? k : "agent"
}

function projectBase(project: Project): string {
  return `/workspaces/${project.workspace_id}/projects/${project.project_id}`
}

function normalizePosture(value: string | null | undefined): InventoryPosture | null {
  const v = value?.trim().toLowerCase()
  return v === "observe" || v === "enforce" ? v : null
}

/** A per-device "device agent" (one per enrolled host on endpoint projects). */
export function isDeviceAgent(agent: Pick<Agent, "framework" | "name">): boolean {
  return agent.framework === "device" || /^device:/i.test(agent.name ?? "")
}

/** An SDK / infrastructure agent → inventory row. */
export function normalizeAgent(agent: Agent, project: Project): InventoryRow {
  const kind: InventoryKind = projectKind(project) === "infra" ? "infra" : "sdk"
  const status: InventoryStatus = AGENT_STATUSES.has(agent.status)
    ? (agent.status as InventoryStatus)
    : "inactive"
  const framework = agent.framework?.trim()
  return {
    kind,
    id: agent.agent_id,
    name: humanizeIdentifier(agent.name) || agent.agent_id,
    secondary: framework ? framework : null,
    project: projectRef(project),
    status,
    posture: normalizePosture(agent.governance_posture),
    lastSeen: agent.last_active || null,
    href: `${projectBase(project)}/agent?agent=${encodeURIComponent(agent.agent_id)}`,
  }
}

/** Device health (`resolveDeviceState`) → the inventory status vocabulary. */
export function deviceStatus(device: Device, now: Date): InventoryStatus {
  if (device.status?.toLowerCase() === "revoked") return "revoked"
  const state = resolveDeviceState(
    {
      lastHeartbeatAt: device.last_heartbeat_at,
      policyVersion: device.policy_version || null,
      policyAppliedAt: device.policy_applied_at ?? null,
      launcherVersion: device.launcher_version ?? null,
      workspaceLatestVersion: null,
      status: device.status,
    },
    now,
  )
  switch (state) {
    case "online":
      return "active"
    case "stale":
      return "stale_policy"
    case "drift":
      return "version_drift"
    default:
      return state
  }
}

/** An enrolled device → inventory row (posture from its device agent, when known). */
export function normalizeDevice(
  device: Device,
  project: Project,
  now: Date,
  deviceAgentPosture?: InventoryPosture | null,
): InventoryRow {
  const name = humanizeIdentifier(device.machine_hostname) || device.device_id
  const parts = [device.platform?.trim(), device.fleet_name?.trim()].filter(
    (s): s is string => Boolean(s),
  )
  return {
    kind: "device",
    id: device.device_id,
    name,
    secondary: parts.length > 0 ? parts.join(" · ") : null,
    project: projectRef(project),
    status: deviceStatus(device, now),
    posture: deviceAgentPosture ?? null,
    lastSeen: device.last_heartbeat_at || null,
    href: `${projectBase(project)}/devices/${encodeURIComponent(device.device_id)}`,
  }
}

export interface ProjectInventoryData {
  project: Project
  agents?: ReadonlyArray<Agent>
  devices?: ReadonlyArray<Device>
}

/**
 * Rows for a set of projects. Agent / infra projects list their agents;
 * endpoint projects list their devices, with each device's posture taken
 * from its device agent (`device:<hostname>`) when the agent list has one.
 */
export function buildInventoryRows(
  data: ReadonlyArray<ProjectInventoryData>,
  now: Date = new Date(),
): InventoryRow[] {
  const rows: InventoryRow[] = []
  for (const { project, agents, devices } of data) {
    if (projectKind(project) === "endpoint") {
      const postureByHost = new Map<string, InventoryPosture | null>()
      for (const a of agents ?? []) {
        if (!isDeviceAgent(a)) continue
        postureByHost.set(humanizeIdentifier(a.name).toLowerCase(), normalizePosture(a.governance_posture))
      }
      for (const d of devices ?? []) {
        const host = humanizeIdentifier(d.machine_hostname).toLowerCase()
        rows.push(normalizeDevice(d, project, now, postureByHost.get(host)))
      }
    } else {
      for (const a of agents ?? []) {
        if (isDeviceAgent(a)) continue
        rows.push(normalizeAgent(a, project))
      }
    }
  }
  return rows
}

// ─── Filters (pure) ────────────────────────────────────────────────────

export interface InventoryFilters {
  /** Empty = any status. Several = any of them (`?status=silent,offline`). */
  status: InventoryStatus[]
  plane: InventoryKind | null
  project: string | null
  q: string
}

export const EMPTY_INVENTORY_FILTERS: InventoryFilters = {
  status: [],
  plane: null,
  project: null,
  q: "",
}

/** URL spellings accepted for a status (registry aliases and glossary words). */
const STATUS_ALIASES: Record<string, InventoryStatus> = {
  active: "active",
  online: "active",
  healthy: "active",
  silent: "silent",
  offline: "offline",
  disconnected: "offline",
  stale_policy: "stale_policy",
  stale: "stale_policy",
  policy_out_of_date: "stale_policy",
  version_drift: "version_drift",
  drift: "version_drift",
  outdated_engine: "version_drift",
  revoked: "revoked",
  provisioning: "provisioning",
  inactive: "inactive",
  suspended: "suspended",
  quarantined: "quarantined",
  decommissioned: "decommissioned",
}

/** `"stale"` → `"stale_policy"`; unknown → `null`. */
export function normalizeInventoryStatus(value: string | null | undefined): InventoryStatus | null {
  if (!value) return null
  const k = value.trim().toLowerCase().replace(/[\s-]+/g, "_")
  return STATUS_ALIASES[k] ?? null
}

const PLANE_ALIASES: Record<string, InventoryKind> = {
  sdk: "sdk",
  agent: "sdk",
  device: "device",
  devices: "device",
  endpoint: "device",
  infra: "infra",
  infrastructure: "infra",
}

interface SearchParamsLike {
  get(name: string): string | null
}

/** Filters from the page URL (`?status=silent&plane=device&project=…&q=…`). */
export function parseInventoryFilters(sp: SearchParamsLike | null | undefined): InventoryFilters {
  if (!sp) return EMPTY_INVENTORY_FILTERS
  const status: InventoryStatus[] = []
  for (const raw of (sp.get("status") ?? "").split(",")) {
    const s = normalizeInventoryStatus(raw)
    if (s && !status.includes(s)) status.push(s)
  }
  const planeRaw = sp.get("plane")?.trim().toLowerCase() ?? ""
  return {
    status,
    plane: PLANE_ALIASES[planeRaw] ?? null,
    project: sp.get("project")?.trim() || null,
    q: sp.get("q")?.trim() ?? "",
  }
}

/**
 * Write the filters onto `base` (other params are kept), dropping empty
 * ones so a clean view has a clean URL. Returns the query string without `?`.
 */
export function inventoryFiltersToSearch(
  filters: InventoryFilters,
  base?: SearchParamsLike & { toString(): string },
): string {
  const next = new URLSearchParams(base?.toString() ?? "")
  const set = (key: string, value: string | null) => {
    if (value) next.set(key, value)
    else next.delete(key)
  }
  set("status", filters.status.length > 0 ? filters.status.join(",") : null)
  set("plane", filters.plane)
  set("project", filters.project)
  set("q", filters.q.trim() || null)
  return next.toString()
}

export function hasActiveInventoryFilters(f: InventoryFilters): boolean {
  return f.status.length > 0 || f.plane !== null || f.project !== null || f.q.trim() !== ""
}

/** Rows matching every active filter. Search matches name, id, project and the secondary line. */
export function filterInventory(
  rows: ReadonlyArray<InventoryRow>,
  f: InventoryFilters,
): InventoryRow[] {
  const q = f.q.trim().toLowerCase()
  return rows.filter((r) => {
    if (f.status.length > 0 && !f.status.includes(r.status)) return false
    if (f.plane && r.kind !== f.plane) return false
    if (f.project && r.project.id !== f.project) return false
    if (q) {
      const hay = [r.name, r.id, r.project.name, r.secondary ?? ""].join(" ").toLowerCase()
      if (!hay.includes(q)) return false
    }
    return true
  })
}

/** Rows per status (for the filter's counts). */
export function countByStatus(rows: ReadonlyArray<InventoryRow>): Partial<Record<InventoryStatus, number>> {
  const out: Partial<Record<InventoryStatus, number>> = {}
  for (const r of rows) out[r.status] = (out[r.status] ?? 0) + 1
  return out
}

// ─── Hook ──────────────────────────────────────────────────────────────

/** Bound the fan-out for very large workspaces (same cap as the workspace stats hook). */
export const MAX_INVENTORY_PROJECTS = 50
const POLL_MS = 30_000
const STALE_MS = 15_000

export interface WorkspaceAgentInventory {
  rows: InventoryRow[]
  /** Every project in the workspace (including ones past the fan-out cap). */
  projects: Project[]
  /** Projects whose agents / devices didn't load (their rows are missing). */
  failedProjects: Project[]
  /** More projects than `MAX_INVENTORY_PROJECTS`; the rest are not listed. */
  truncated: boolean
  isLoading: boolean
  /** The project list itself failed (nothing to show). */
  isError: boolean
  error: unknown
  refetch: () => void
}

interface Combined<T> {
  data: Array<T | undefined>
  pending: boolean
  errored: boolean[]
  refetch: Array<() => unknown>
}

function combine<T>(results: Array<UseQueryResult<T>>): Combined<T> {
  return {
    data: results.map((r) => r.data),
    pending: results.some((r) => r.isPending && r.fetchStatus !== "idle"),
    errored: results.map((r) => r.isError && r.data === undefined),
    refetch: results.map((r) => r.refetch),
  }
}

export function useWorkspaceAgentInventory(workspaceId: string): WorkspaceAgentInventory {
  const ws = workspaceId
  const projectsQ = useQuery({
    queryKey: ["projects", ws],
    queryFn: () => api.projects.list(ws),
    enabled: ws !== "",
    refetchInterval: POLL_MS,
    staleTime: POLL_MS,
  })

  const allProjects = useMemo(() => projectsQ.data?.projects ?? [], [projectsQ.data])
  const projects = useMemo(() => allProjects.slice(0, MAX_INVENTORY_PROJECTS), [allProjects])
  const endpointProjects = useMemo(
    () => projects.filter((p) => projectKind(p) === "endpoint"),
    [projects],
  )

  // Every project's agents (endpoint projects too: their device agents
  // carry the per-device posture).
  const agentsQs = useQueries({
    queries: projects.map((p) => ({
      queryKey: ["agents-names", "project", p.project_id],
      queryFn: () => api.agents.list(ws, p.project_id, { limit: 200 }),
      refetchInterval: POLL_MS,
      staleTime: STALE_MS,
      retry: false,
    })),
    combine: combine<AgentsResponse>,
  })

  const devicesQs = useQueries({
    queries: endpointProjects.map((p) => ({
      queryKey: ["devices", "list", "project", p.project_id],
      queryFn: () => api.devices.list({ workspace_id: ws, project_id: p.project_id }),
      refetchInterval: POLL_MS,
      staleTime: STALE_MS,
    })),
    combine: combine<DevicesResponse>,
  })

  const rows = useMemo(() => {
    const devicesByProject = new Map<string, ReadonlyArray<Device> | undefined>()
    endpointProjects.forEach((p, i) => devicesByProject.set(p.project_id, devicesQs.data[i]?.devices))
    return buildInventoryRows(
      projects.map((project, i) => ({
        project,
        agents: agentsQs.data[i]?.agents,
        devices: devicesByProject.get(project.project_id),
      })),
    )
  }, [projects, endpointProjects, agentsQs.data, devicesQs.data])

  const failedProjects = useMemo(() => {
    const failed = new Set<string>()
    endpointProjects.forEach((p, i) => {
      if (devicesQs.errored[i]) failed.add(p.project_id)
    })
    projects.forEach((p, i) => {
      // An endpoint project's agent list only adds posture; its rows come from devices.
      if (agentsQs.errored[i] && projectKind(p) !== "endpoint") failed.add(p.project_id)
    })
    return projects.filter((p) => failed.has(p.project_id))
  }, [projects, endpointProjects, agentsQs.errored, devicesQs.errored])

  const refetchAll = agentsQs.refetch
  const refetchDevices = devicesQs.refetch
  const refetchProjects = projectsQ.refetch

  return {
    rows,
    projects: allProjects,
    failedProjects,
    truncated: allProjects.length > MAX_INVENTORY_PROJECTS,
    isLoading: projectsQ.isLoading || agentsQs.pending || devicesQs.pending,
    isError: projectsQ.isError,
    error: projectsQ.error,
    refetch: () => {
      void refetchProjects()
      for (const r of refetchAll) void r()
      for (const r of refetchDevices) void r()
    },
  }
}

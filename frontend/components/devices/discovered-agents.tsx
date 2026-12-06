"use client"

/**
 * R56 — "Discovered agents" section for the project devices page.
 *
 * R52 made central auto-create one `agents` row per discovered
 * (device, exec_path, exec_hash) tuple (e.g. `ep:claude@13401e7c:f6b1a4d1`).
 * Those rows have `project_id = NULL` and were previously invisible on the
 * project surface. The backend `GET .../discovered-agents` endpoint
 * (`crates/agentum-api/src/routes/projects.rs:2421`) enumerates every agent
 * on the project's devices — the 1:1 primary agent (`source: "primary"`)
 * plus the per-binary discovered ones (`source: "endpoint_discovered"`).
 *
 * Conventions inherited from `<DevicesList>` on the same page:
 *   - TanStack Query, project-scoped key, 30s refetch / 15s staleTime
 *     (matches the sibling device + fleet queries; no new cadence invented).
 *   - shadcn `Badge` for the source discriminator; the project's table
 *     primitives (plain `<table>`) for the row layout.
 *   - `data-testid` on the section, table, and each row per the frontend
 *     testid convention.
 */

import { useQuery } from "@tanstack/react-query"
import { Boxes } from "lucide-react"

import { api } from "@/lib/api"
import type { Device, DiscoveredAgent } from "@/lib/types"
import { resolveDeviceState } from "@/components/devices/device-state-chip"
import { cn } from "@/lib/utils"
import { Badge } from "@/components/ui/badge"
import { EmptyState } from "@/components/empty-state"
import { ErrorState } from "@/components/error-state"
import { Skeleton } from "@/components/ui/skeleton"

interface DiscoveredAgentsProps {
  workspaceId: string
  projectId: string
  /** The project's devices (already fetched by the page) — used for the
   *  hostname and to mark agents on offline devices (D-4). */
  devices?: Device[]
}

/**
 * D-4: Lupid's own endpoint binaries (the shield daemon / proxy) show up in
 * endpoint traffic but are not agents an operator governs.
 */
const LUPID_BINARIES = new Set(["agentum-shield", "agentum-shield-proxy", "lupid-shield"])

export function isLupidBinary(agent: DiscoveredAgent): boolean {
  const base = agent.exec_path?.split("/").pop() ?? ""
  if (LUPID_BINARIES.has(base)) return true
  // `ep:<binary>@<device>:<hash>` names carry the binary when exec_path is absent.
  const m = /^ep:([^@]+)@/.exec(agent.name)
  return !!m && LUPID_BINARIES.has(m[1])
}

interface DeviceInfo {
  hostname: string | null
  offline: boolean
}

const DISCOVERED_AGENTS_KEY = (workspaceId: string, projectId: string) =>
  ["discovered-agents", workspaceId, projectId] as const

export function DiscoveredAgents({
  workspaceId,
  projectId,
  devices = [],
}: DiscoveredAgentsProps) {
  const agentsQ = useQuery({
    queryKey: DISCOVERED_AGENTS_KEY(workspaceId, projectId),
    queryFn: () => api.projects.discoveredAgents(workspaceId, projectId),
    refetchInterval: 30_000,
    staleTime: 15_000,
  })

  const agents = (agentsQ.data?.agents ?? []).filter((a) => !isLupidBinary(a))
  const now = new Date()
  const deviceInfo = new Map<string, DeviceInfo>()
  for (const d of devices) {
    const state = resolveDeviceState(
      {
        lastHeartbeatAt: d.last_heartbeat_at,
        policyVersion: d.policy_version || null,
        policyAppliedAt: d.policy_applied_at ?? null,
        launcherVersion: d.launcher_version ?? null,
        workspaceLatestVersion: null,
        status: d.status,
      },
      now,
    )
    deviceInfo.set(d.device_id, {
      hostname: d.machine_hostname || null,
      offline: state === "offline",
    })
  }
  // Treat "only the project's primary agent (or nothing) is present" as the
  // empty case: the section exists to surface the *discovered* per-binary
  // agents, which are the new thing R56 makes visible.
  const hasDiscovered = agents.some((a) => a.source === "endpoint_discovered")

  return (
    <section
      className="flex flex-col gap-3"
      data-testid="discovered-agents-section"
      data-project-id={projectId}
    >
      <header className="min-w-0">
        <h2 className="text-base font-semibold">Discovered agents</h2>
        <p className="text-meta text-muted-foreground">
          Agent programs seen on this project&apos;s devices: each device&apos;s
          own agent plus any AI agent binaries found in its traffic.
        </p>
      </header>

      {agentsQ.isLoading ? (
        <DiscoveredAgentsSkeleton />
      ) : agentsQ.isError ? (
        <ErrorState onRetry={() => agentsQ.refetch()} />
      ) : !hasDiscovered ? (
        <EmptyState
          icon={Boxes}
          title="No discovered agents yet"
          description="Once a device routes LLM / MCP traffic through this project's shield-proxy, the agent binaries it runs appear here."
        />
      ) : (
        <DiscoveredAgentsTable agents={agents} deviceInfo={deviceInfo} />
      )}
    </section>
  )
}

function DiscoveredAgentsTable({
  agents,
  deviceInfo,
}: {
  agents: DiscoveredAgent[]
  deviceInfo: Map<string, DeviceInfo>
}) {
  return (
    <div
      data-testid="discovered-agents-table"
      className="rounded-md border border-border overflow-hidden"
    >
      <table className="w-full">
        <thead>
          <tr className="bg-muted/30 border-b border-border">
            <Th>Agent</Th>
            <Th>Source</Th>
            <Th>Exec path</Th>
            <Th>Device</Th>
            <Th>Status</Th>
          </tr>
        </thead>
        <tbody>
          {agents.map((a) => (
            <DiscoveredAgentRow key={a.agent_id} agent={a} device={deviceInfo.get(a.device_id)} />
          ))}
        </tbody>
      </table>
    </div>
  )
}

function DiscoveredAgentRow({
  agent,
  device,
}: {
  agent: DiscoveredAgent
  device: DeviceInfo | undefined
}) {
  const isPrimary = agent.source === "primary"
  const deviceLabel = device?.hostname ?? `${agent.device_id.slice(0, 8)}…`
  const offline = device?.offline ?? false

  return (
    <tr
      data-testid="discovered-agent-row"
      data-agent-id={agent.agent_id}
      data-source={agent.source}
      data-device-offline={offline ? "true" : "false"}
      className={cn(
        "border-b border-border/30 hover:bg-muted/20 transition-colors",
        offline && "opacity-60",
      )}
    >
      <td className="px-3 py-2.5 text-meta text-fg-secondary">
        <span className="font-mono">{agent.name}</span>
      </td>
      <td className="px-3 py-2.5">
        {isPrimary ? (
          <Badge variant="secondary" data-testid="discovered-agent-source-badge">
            primary
          </Badge>
        ) : (
          <Badge variant="outline" data-testid="discovered-agent-source-badge">
            discovered
          </Badge>
        )}
      </td>
      <td className="px-3 py-2.5 text-meta text-muted-foreground">
        {agent.exec_path ? (
          <span
            className="block max-w-[24rem] truncate font-mono"
            title={agent.exec_path}
          >
            {agent.exec_path}
          </span>
        ) : (
          "—"
        )}
      </td>
      <td className="px-3 py-2.5 text-meta text-fg-secondary font-mono tabular-nums">
        <span title={agent.device_id}>{deviceLabel}</span>
      </td>
      <td
        className="px-3 py-2.5 text-meta text-muted-foreground"
        data-testid="discovered-agent-status"
      >
        {offline ? "Device offline" : agent.status || "—"}
      </td>
    </tr>
  )
}

function Th({ children }: { children: React.ReactNode }) {
  return (
    <th className="text-body font-semibold uppercase tracking-mono text-fg-secondary h-9 px-3 text-left">
      {children}
    </th>
  )
}

function DiscoveredAgentsSkeleton() {
  return (
    <div className="rounded-md border border-border overflow-hidden">
      <table className="w-full">
        <thead>
          <tr className="bg-muted/30 border-b border-border">
            <Th>Agent</Th>
            <Th>Source</Th>
            <Th>Exec path</Th>
            <Th>Device</Th>
            <Th>Status</Th>
          </tr>
        </thead>
        <tbody>
          {Array.from({ length: 3 }).map((_, i) => (
            <tr key={i} className="border-b border-border/30">
              {Array.from({ length: 5 }).map((__, j) => (
                <td key={j} className="px-3 py-2.5">
                  <Skeleton className="h-4 w-full" />
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

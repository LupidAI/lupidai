"use client"

/**
 * Endpoint project home → "Commands" section: posture + observed commands for
 * the project's device agent (the shield-proxy Cedar principal).
 *
 * Which agent? Endpoint projects own per-device agents distinct from the
 * project agent. Candidates are every agent that produced observed commands
 * in this project plus every agent with a policy file here; the default is
 * the one with the most observed commands. A selector appears only when
 * there is more than one candidate.
 *
 * The selector is the design-system `ui/select` (W3-T3): each item shows the
 * device hostname (via `humanizeIdentifier`), a device-state dot and the
 * plane icon; the project's declared agent is labelled "Declared agent (not
 * enforced)". `onAgentChange` lets the home page follow the chosen agent
 * (e.g. for the allow-vs-deny chart).
 *
 * Observed commands poll every 30 s (TanStack `refetchInterval`; U6 — was
 * 15 s, tighter than every other project-home panel for no behavioural
 * reason and doubling this section's share of the ~30s-cadence polling
 * load called out in UI_ASSESSMENT_2026-10-09.md X-1).
 */

import { useEffect, useMemo, useState } from "react"
import { useQuery } from "@tanstack/react-query"

import { api } from "@/lib/api"
import { resolveDeviceState, type DeviceState } from "@/components/devices/device-state-chip"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { StatusBadge } from "@/components/ui/status-badge"
import { PLANE_ICONS } from "@/lib/entity-icons"
import { humanizeIdentifier } from "@/lib/humanize"
import { EndpointPostureCard } from "./endpoint-posture-card"
import { ObservedCommandsPanel } from "./observed-commands-panel"

const UUID_CEDAR_RE = /^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.cedar$/

/** Label for the project's declared (SDK-style) agent, which never enforces here. */
export const DECLARED_AGENT_LABEL = "Declared agent (not enforced)"

export function observedCommandsQueryKey(wsId: string, pId: string) {
  return ["endpoint", "observed-commands", wsId, pId] as const
}

interface AgentOption {
  id: string
  /** Hostname for device agents, humanised agent name otherwise. */
  name: string
  kind: "device" | "declared"
  state: DeviceState | null
}

export function EndpointCommandsSection({
  wsId,
  pId,
  projectAgentId,
  onAgentChange,
}: {
  wsId: string
  pId: string
  projectAgentId: string | null
  /** Called with the resolved agent id whenever it changes (null when none). */
  onAgentChange?: (agentId: string | null) => void
}) {
  const observedQ = useQuery({
    queryKey: observedCommandsQueryKey(wsId, pId),
    queryFn: () => api.endpointCommands.observed(wsId, pId, { since: "7d" }),
    refetchInterval: 30_000,
    refetchIntervalInBackground: false,
    retry: false,
  })
  const policiesQ = useQuery({
    queryKey: ["project", pId, "policies-list"],
    queryFn: () => api.policies.list(wsId, pId),
    staleTime: 30_000,
    retry: false,
  })
  const agentsQ = useQuery({
    queryKey: ["workspace", wsId, "agents", "names"],
    queryFn: () => api.workspaces.agents.list(wsId, { limit: 200 }),
    staleTime: 60_000,
    retry: false,
  })
  // H-5: map agent_id -> device_id (discovered-agents) and device_id ->
  // online/offline (devices list) so the selector can show a state dot per
  // device agent, and so the project's declared agent — which has no device
  // and never enforces here — can be labelled as such instead of silently
  // vanishing from the list.
  const discoveredQ = useQuery({
    queryKey: ["project", pId, "discovered-agents", "names"],
    queryFn: () => api.projects.discoveredAgents(wsId, pId),
    staleTime: 30_000,
    retry: false,
  })
  const devicesQ = useQuery({
    queryKey: ["devices", wsId, pId, "selector-state"],
    queryFn: () => api.devices.list({ workspace_id: wsId, project_id: pId }),
    staleTime: 15_000,
    retry: false,
  })

  const candidates = useMemo(() => {
    const counts = new Map<string, number>()
    for (const r of observedQ.data?.actions ?? []) counts.set(r.agent_id, (counts.get(r.agent_id) ?? 0) + r.count)
    for (const r of observedQ.data?.unanalyzable ?? []) counts.set(r.agent_id, (counts.get(r.agent_id) ?? 0) + r.count)
    for (const p of policiesQ.data?.policies ?? []) {
      const m = UUID_CEDAR_RE.exec(p.name)
      if (m && !counts.has(m[1])) counts.set(m[1], 0)
    }
    const ids = [...counts.keys()].sort((a, b) => {
      const d = (counts.get(b) ?? 0) - (counts.get(a) ?? 0)
      if (d !== 0) return d
      // Prefer device agents over the project agent when nothing was observed.
      if (a === projectAgentId) return 1
      if (b === projectAgentId) return -1
      return a.localeCompare(b)
    })
    // H-5: always offer the project's declared agent, even when it never
    // produced observed commands or a policy file — it's a real principal
    // an operator may look for, just not an enforcing one here.
    if (projectAgentId && !ids.includes(projectAgentId)) ids.push(projectAgentId)
    return ids
  }, [observedQ.data, policiesQ.data, projectAgentId])

  const [chosen, setChosen] = useState<string | null>(null)
  const agentId = chosen && candidates.includes(chosen) ? chosen : (candidates[0] ?? null)
  const nameOf = (id: string) => agentsQ.data?.agents.find(a => a.agent_id === id)?.name ?? `agent ${id.slice(0, 8)}`

  useEffect(() => {
    onAgentChange?.(agentId)
    // `onAgentChange` is a plain setter in practice; re-running on identity
    // changes would only re-emit the same id.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [agentId])

  // agent_id -> device, from the discovered-agents enumeration + devices list.
  const deviceByAgent = useMemo(() => {
    const byId = new Map((devicesQ.data?.devices ?? []).map(d => [d.device_id, d] as const))
    const m = new Map<string, { hostname: string; state: DeviceState } | null>()
    const now = new Date()
    for (const a of discoveredQ.data?.agents ?? []) {
      const d = byId.get(a.device_id)
      if (!d) {
        m.set(a.agent_id, null)
        continue
      }
      m.set(a.agent_id, {
        hostname: d.machine_hostname,
        // Same priority order the Devices list and Discovered agents panel use.
        state: resolveDeviceState(
          {
            lastHeartbeatAt: d.last_heartbeat_at,
            policyVersion: d.policy_version || null,
            policyAppliedAt: d.policy_applied_at ?? null,
            launcherVersion: d.launcher_version ?? null,
            workspaceLatestVersion: null,
            status: d.status,
          },
          now,
        ),
      })
    }
    return m
  }, [discoveredQ.data, devicesQ.data])

  const options = useMemo<AgentOption[]>(
    () =>
      candidates.map(id => {
        const device = deviceByAgent.get(id)
        const isDeclared = id === projectAgentId && !deviceByAgent.has(id)
        return {
          id,
          name: humanizeIdentifier(device?.hostname || nameOf(id)),
          kind: isDeclared ? "declared" : "device",
          state: device?.state ?? null,
        }
      }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [candidates, deviceByAgent, projectAgentId, agentsQ.data],
  )
  const optionById = new Map(options.map(o => [o.id, o] as const))

  const posture = useQuery({
    queryKey: ["agent", agentId ?? ""],
    queryFn: () => api.agents.getById(agentId ?? ""),
    enabled: !!agentId,
    staleTime: 15_000,
  }).data?.governance_posture

  if (!agentId) return null

  const rows = (observedQ.data?.actions ?? []).filter(r => r.agent_id === agentId)
  const unanalyzable = (observedQ.data?.unanalyzable ?? []).filter(r => r.agent_id === agentId)

  const renderOption = (o: AgentOption) => {
    const Icon = o.kind === "declared" ? PLANE_ICONS.sdk : PLANE_ICONS.endpoint
    return (
      <span className="flex min-w-0 items-center gap-2">
        <Icon className="size-3.5 shrink-0 text-fg-secondary" aria-hidden />
        <span className="truncate">{o.name}</span>
        {o.kind === "declared" ? (
          <span className="text-meta text-fg-tertiary">{DECLARED_AGENT_LABEL}</span>
        ) : o.state ? (
          <StatusBadge domain="device_state" value={o.state} variant="dot" size="sm" />
        ) : null}
      </span>
    )
  }

  return (
    <div className="flex flex-col gap-4" data-testid="endpoint-commands-section">
      {candidates.length > 1 && (
        <div className="flex flex-wrap items-center gap-2 text-meta text-fg-secondary">
          <span id="endpoint-commands-agent-label">Agent</span>
          <Select
            value={agentId}
            onValueChange={v => {
              if (typeof v === "string") setChosen(v)
            }}
            items={options.map(o => ({ value: o.id, label: o.name }))}
          >
            <SelectTrigger
              size="sm"
              aria-labelledby="endpoint-commands-agent-label"
              data-testid="endpoint-commands-agent-select"
              className="max-w-full"
            >
              <SelectValue>
                {(value: unknown) => {
                  const o = typeof value === "string" ? optionById.get(value) : undefined
                  return o ? renderOption(o) : null
                }}
              </SelectValue>
            </SelectTrigger>
            <SelectContent align="start">
              {options.map(o => (
                <SelectItem
                  key={o.id}
                  value={o.id}
                  data-testid={`endpoint-commands-agent-option-${o.id}`}
                >
                  {renderOption(o)}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      )}
      <EndpointPostureCard wsId={wsId} pId={pId} agentId={agentId} />
      <ObservedCommandsPanel
        wsId={wsId}
        pId={pId}
        agentId={agentId}
        agentName={nameOf(agentId)}
        rows={rows}
        unanalyzable={unanalyzable}
        isLoading={observedQ.isLoading}
        error={observedQ.error}
        truncated={observedQ.data?.truncated}
        posture={posture}
      />
    </div>
  )
}

"use client"

/**
 * "MCP servers to review" card (GOVERNED-CAPABILITY-LIFECYCLE Phase 4; UX
 * overhaul W5-T2). The MCP twin of the "Tools to declare" card.
 *
 * Lists the MCP servers this agent was observed calling, one row per server
 * (the API returns one row per server+tool; they are grouped here so a
 * server with three tools is one row, not three). Each server is tagged
 * "Granted" (the agent already holds an `mcp_server_access` grant) or
 * "Not granted" (drift).
 *
 * Project admins select ungranted servers and grant access; granting a server
 * grants every observed tool on it. Each server goes through change review as
 * its own proposal, so each `grants[]` entry carries a `ProposalOutcome`
 * envelope (applied now OR queued for approval), handled via
 * `handleProposalOutcome`. On the applied path the candidates query refetches
 * and the sibling granted-MCP / agent queries invalidate.
 *
 * Data: `api.agents.mcpServerCandidates` (ProjectAuditRead) +
 * `api.agents.promoteMcpServers` (ProjectAgentConfigure). Backend handlers
 * `list_mcp_server_candidates_scoped` / `promote_mcp_servers_scoped`
 * (`crates/agentum-api/src/routes/agents.rs`).
 */

import { useMemo, useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { Check } from "lucide-react"

import { Button } from "@/components/ui/button"
import { PermissionGate } from "@/components/permission-gate"
import { SectionCard } from "@/components/section-card"
import { StatusBadge } from "@/components/ui/status-badge"
import { api } from "@/lib/api"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import { fmtDateTime } from "@/lib/format"
import type { McpServerCandidate } from "@/lib/types"
import { handleProposalOutcome } from "@/hooks/use-proposal-outcome-toast"
import { cn } from "@/lib/utils"

/** Shared query key for the agent's observed MCP servers (also usable for a KPI). */
export function mcpServerCandidatesQueryKey(wsId: string, pId: string, agentId: string) {
  return ["agents", "mcp-server-candidates", wsId, pId, agentId] as const
}

/** One observed MCP server, its per-tool rows folded together. */
export interface McpServerReviewRow {
  server_id: string
  tools: string[]
  call_count: number
  denied_count: number
  last_seen_at: string
  /** True when ANY observed tool on the server is ungranted (grants are per server). */
  drift: boolean
}

/**
 * Fold the API's per-(server, tool) candidate rows into one row per server,
 * most-called first. Drift counts are per server, which is what a grant acts on.
 */
export function groupMcpCandidatesByServer(candidates: readonly McpServerCandidate[]): McpServerReviewRow[] {
  const byServer = new Map<string, McpServerReviewRow>()
  for (const c of candidates) {
    const row = byServer.get(c.server_id)
    if (!row) {
      byServer.set(c.server_id, {
        server_id: c.server_id,
        tools: c.tool ? [c.tool] : [],
        call_count: c.call_count,
        denied_count: c.denied_count,
        last_seen_at: c.last_seen_at,
        drift: c.drift,
      })
      continue
    }
    if (c.tool && !row.tools.includes(c.tool)) row.tools.push(c.tool)
    row.call_count += c.call_count
    row.denied_count += c.denied_count
    if (Date.parse(c.last_seen_at) > Date.parse(row.last_seen_at)) row.last_seen_at = c.last_seen_at
    row.drift = row.drift || c.drift
  }
  return [...byServer.values()].sort((a, b) => b.call_count - a.call_count)
}

export interface McpPromotePanelProps {
  wsId: string
  pId: string
  agentId: string
  /** Only fetch when the Overview tab is the active surface. */
  enabled: boolean
}

export function McpPromotePanel({ wsId, pId, agentId, enabled }: McpPromotePanelProps) {
  const qc = useQueryClient()
  // Selected ungranted server ids. Granting a server grants all its observed tools.
  const [selected, setSelected] = useState<Set<string>>(new Set())

  const { data, isLoading, error } = useQuery({
    queryKey: mcpServerCandidatesQueryKey(wsId, pId, agentId),
    queryFn: () => api.agents.mcpServerCandidates(wsId, pId, agentId),
    enabled: enabled && !!agentId,
    staleTime: 30_000,
    retry: false,
  })

  const servers = useMemo(() => groupMcpCandidatesByServer(data?.candidates ?? []), [data])
  const driftServers = servers.filter(s => s.drift).length

  const toggle = (serverId: string) => {
    setSelected(prev => {
      const next = new Set(prev)
      if (next.has(serverId)) next.delete(serverId)
      else next.add(serverId)
      return next
    })
  }

  const promote = useMutation({
    mutationFn: (serverIds: string[]) => api.agents.promoteMcpServers(wsId, pId, agentId, serverIds),
    onSuccess: (res) => {
      // Each server is its own proposal. Drive the toast off a representative
      // outcome: prefer a queued one (so the operator is told the slower
      // truth — something is waiting for approval), else the first envelope.
      const queuedGrant = res.grants.find(g => g.queued)
      const representative = queuedGrant ?? res.grants[0]
      const n = res.promoted.length
      handleProposalOutcome(representative?.revision ?? null, {
        wsId,
        pId,
        verbApplied: `Granted ${n} MCP server${n !== 1 ? "s" : ""}`,
        verbQueued: `Granting ${n} MCP server${n !== 1 ? "s" : ""} is waiting for approval`,
        // Only re-pull / flip to granted when the change actually shipped. On
        // the queued path nothing is enforced yet.
        onApplied: () => {
          qc.invalidateQueries({ queryKey: mcpServerCandidatesQueryKey(wsId, pId, agentId) })
          qc.invalidateQueries({ queryKey: ["mcp", "agent-servers", wsId, pId, agentId] })
          qc.invalidateQueries({ queryKey: ["agents", wsId, pId] })
        },
        onAny: () => setSelected(new Set()),
      })
    },
    // Errors surface inline below via `promote.isError` / `promote.error`.
  })

  const selectedList = useMemo(() => [...selected], [selected])

  return (
    <SectionCard
      testId="mcp-promote-panel"
      title="MCP servers to review"
      icon={ENTITY_ICONS.mcp_server}
      meta={
        servers.length > 0 ? (
          <>
            {driftServers > 0 && (
              <StatusBadge
                intent="warn"
                label={`${driftServers} not granted`}
                testId="mcp-drift-count"
              />
            )}
            <span className="tabular-nums">{servers.length} observed</span>
          </>
        ) : undefined
      }
      info={
        <div className="space-y-2">
          <p>MCP servers this agent was observed calling, checked against the servers it has been granted.</p>
          <p>
            <span className="font-medium text-foreground">Not granted</span> means the agent
            reached a server nobody granted it. Granting a server allows every tool observed on
            it. Changes here are reviewed like policy changes.
          </p>
        </div>
      }
    >
      {isLoading ? (
        <div className="space-y-1.5" data-testid="mcp-promote-loading">
          {[...Array(3)].map((_, i) => (
            <div key={i} className="h-8 rounded-md bg-muted/40 animate-pulse" />
          ))}
        </div>
      ) : error ? (
        <p data-testid="mcp-promote-error" className="text-body text-fg-secondary">
          Couldn&apos;t load MCP servers to review.
        </p>
      ) : servers.length === 0 ? (
        <p data-testid="mcp-promote-empty" className="text-body text-fg-secondary">
          No MCP server calls observed yet, so there is nothing to review.
        </p>
      ) : (
        <div className="space-y-3">
          <ul className="divide-y divide-border" data-testid="mcp-promote-list">
            {servers.map(s => {
              const isSelected = selected.has(s.server_id)
              return (
                <li
                  key={s.server_id}
                  data-testid={`mcp-promote-candidate-${s.server_id}`}
                  data-drift={s.drift || undefined}
                  className="flex items-center gap-3 py-2 first:pt-0 last:pb-0"
                >
                  {/* Ungranted servers are selectable by project admins. */}
                  {s.drift && (
                    <PermissionGate minRole="admin">
                      <button
                        type="button"
                        role="checkbox"
                        aria-checked={isSelected}
                        aria-label={`Select MCP server ${s.server_id} to grant`}
                        data-testid={`mcp-promote-select-${s.server_id}`}
                        onClick={() => toggle(s.server_id)}
                        className={cn(
                          "flex size-4 shrink-0 items-center justify-center rounded-sm border transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring/50",
                          isSelected
                            ? "border-primary bg-primary text-primary-foreground"
                            : "border-border bg-transparent hover:border-primary/60",
                        )}
                      >
                        {isSelected && <Check className="size-3" />}
                      </button>
                    </PermissionGate>
                  )}

                  <div className="flex min-w-0 flex-col gap-0.5">
                    <code className="truncate font-mono text-body text-foreground">{s.server_id}</code>
                    {s.tools.length > 0 && (
                      <span
                        className="truncate font-mono text-meta text-fg-tertiary"
                        title={s.tools.join(", ")}
                      >
                        {s.tools.join(", ")}
                      </span>
                    )}
                  </div>

                  {s.drift ? (
                    <StatusBadge
                      intent="warn"
                      label="Not granted"
                      testId={`mcp-promote-tag-drift-${s.server_id}`}
                    />
                  ) : (
                    <StatusBadge
                      intent="ok"
                      label="Granted"
                      testId={`mcp-promote-tag-granted-${s.server_id}`}
                    />
                  )}

                  <span className="ml-auto flex shrink-0 items-center gap-3">
                    <span className="text-meta tabular-nums text-fg-secondary">
                      {s.call_count.toLocaleString()} call{s.call_count !== 1 ? "s" : ""}
                    </span>
                    {s.denied_count > 0 && (
                      <StatusBadge
                        domain="outcome"
                        value="blocked"
                        label={`${s.denied_count.toLocaleString()} blocked`}
                        testId={`mcp-promote-candidate-denied-${s.server_id}`}
                      />
                    )}
                    <span className="hidden text-meta tabular-nums text-fg-tertiary sm:inline">
                      {fmtDateTime(s.last_seen_at)}
                    </span>
                  </span>
                </li>
              )
            })}
          </ul>

          {promote.isError && (
            <p data-testid="mcp-promote-mutation-error" className="text-meta text-destructive">
              {promote.error instanceof Error ? promote.error.message : "Couldn't grant the selected servers."}
            </p>
          )}

          {driftServers > 0 && (
            <PermissionGate minRole="admin">
              <div className="flex items-center justify-between gap-3 border-t border-border pt-3">
                <span className="text-meta tabular-nums text-fg-secondary">
                  {selectedList.length > 0
                    ? `${selectedList.length} selected`
                    : "Select ungranted servers to grant access"}
                </span>
                <Button
                  type="button"
                  size="sm"
                  data-testid="mcp-promote-btn"
                  disabled={selectedList.length === 0 || promote.isPending}
                  onClick={() => promote.mutate(selectedList)}
                >
                  {promote.isPending ? "Granting…" : "Grant access"}
                </Button>
              </div>
            </PermissionGate>
          )}
        </div>
      )}
    </SectionCard>
  )
}

"use client"

/**
 * "Granted MCP servers" card (AGENT-MODULE-GOVERNED-SURFACE; UX overhaul W5-T2).
 *
 * The MCP servers an operator granted this agent, from
 * `GET /mcp/agents/:id/servers` (`api.mcp.servers.listAgentServers`): the
 * `mcp_server_access` allowlist. Distinct from "Declared MCP servers"
 * (`DeclaredReachPanel`), which is what the agent's SDK self-declared.
 *
 * Agents behind the LLM reverse proxy never send a self-declared inventory, so
 * for them the grant table is the real governed MCP surface.
 *
 * The list endpoint returns the server registry shape (name, status, url,
 * auth_type); it does not carry the per-agent `allowed_tools` slice, so this
 * card shows server identity and status, not per-server tool counts.
 */

import { useQuery } from "@tanstack/react-query"
import { Server } from "lucide-react"

import { SectionCard } from "@/components/section-card"
import { StatusBadge } from "@/components/ui/status-badge"
import { api } from "@/lib/api"
import { sentenceCase } from "@/lib/humanize"

const AUTH_LABELS: Record<string, string> = {
  none: "No auth",
  bearer: "Bearer token",
  header: "Header token",
  oauth2_cc: "OAuth client credentials",
}

/** Plain-language label for an MCP server's auth type (never the raw enum). */
export function authTypeLabel(authType: string | null | undefined): string {
  const key = (authType ?? "").toLowerCase()
  return AUTH_LABELS[key] ?? (sentenceCase(key) || "Unknown auth")
}

export interface GrantedMcpPanelProps {
  wsId: string
  pId: string
  agentId: string
  /** Only fetch when the Overview tab is the active surface. */
  enabled: boolean
}

export function GrantedMcpPanel({ wsId, pId, agentId, enabled }: GrantedMcpPanelProps) {
  const { data, isLoading, error } = useQuery({
    queryKey: ["mcp", "agent-servers", wsId, pId, agentId],
    queryFn: () => api.mcp.servers.listAgentServers(wsId, pId, agentId),
    enabled: enabled && !!agentId,
    staleTime: 30_000,
    retry: false,
  })

  const servers = data?.servers ?? []

  return (
    <SectionCard
      testId="granted-mcp-panel"
      title="Granted MCP servers"
      icon={Server}
      meta={servers.length > 0 ? <span className="tabular-nums">{servers.length}</span> : undefined}
      info={
        <p>
          MCP servers an admin granted this agent. This is the allowlist the policy engine
          enforces, which can differ from what the agent declared about itself.
        </p>
      }
    >
      {isLoading ? (
        <div className="space-y-1.5" data-testid="granted-mcp-loading">
          {[...Array(2)].map((_, i) => (
            <div key={i} className="h-8 rounded-md bg-muted/40 animate-pulse" />
          ))}
        </div>
      ) : error ? (
        <p data-testid="granted-mcp-error" className="text-body text-fg-secondary">
          Couldn&apos;t load granted MCP servers.
        </p>
      ) : servers.length === 0 ? (
        <p data-testid="granted-mcp-empty" className="text-body text-fg-secondary">
          No MCP servers granted to this agent.
        </p>
      ) : (
        <ul className="divide-y divide-border" data-testid="granted-mcp-list">
          {servers.map(s => {
            const active = s.status === "active"
            return (
              <li
                key={s.server_id}
                data-testid={`granted-mcp-row-${s.server_id}`}
                className="flex items-center gap-3 py-2 first:pt-0 last:pb-0"
              >
                <span className="min-w-0 truncate text-body font-medium text-foreground">{s.name}</span>
                <span className="shrink-0 text-meta text-fg-secondary">{authTypeLabel(s.auth_type)}</span>
                {s.url && (
                  <span className="min-w-0 truncate font-mono text-meta text-fg-tertiary">{s.url}</span>
                )}
                <span className="ml-auto shrink-0">
                  <StatusBadge
                    intent={active ? "ok" : "neutral"}
                    label={active ? "Active" : "Disabled"}
                    variant="dot"
                    testId={`granted-mcp-status-${s.status}`}
                  />
                </span>
              </li>
            )
          })}
        </ul>
      )}
    </SectionCard>
  )
}

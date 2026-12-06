"use client"

/**
 * "Declared MCP servers" card (MCP-SEE-2; UX overhaul W5-T2).
 *
 * Renders the agent's SELF-DECLARED MCP inventory (from
 * `GET /mcp/agents/:id/declared`) reconciled against the grant tables. Each
 * row carries an enforcement-state badge that tells the operator HOW the
 * declared server reconciles with what's actually governed:
 *
 *   - granted              — a matching active grant exists ("Governed").
 *   - observed-ungoverned  — declared, but NO operator grant ("Ungoverned").
 *                            The drift signal: the agent reaches an MCP server
 *                            you have not governed.
 *   - revoked              — a grant exists but the registered server is
 *                            disabled (operator pulled it).
 *
 * READ-ONLY by design (owner-fork D-D): surfacing drift is NOT granting. This
 * panel offers NO one-click "grant" affordance — promoting a declared server
 * into an enforced grant is a separate, explicit flow. Do NOT add an
 * auto-grant CTA here.
 */

import { useQuery } from "@tanstack/react-query"
import { HelpCircle, ShieldAlert, ShieldCheck, ShieldX, type LucideIcon } from "lucide-react"

import { SectionCard } from "@/components/section-card"
import { StatusBadge } from "@/components/ui/status-badge"
import { api } from "@/lib/api"
import type { DeclaredMcpServer, EnforcementState } from "@/lib/api"
import { ENTITY_ICONS } from "@/lib/entity-icons"
import type { Intent } from "@/lib/status"

// ── Enforcement-state badge config ──────────────────────────────────────────
// `observed-ungoverned` is the warn state — it's the gap the whole view exists
// to surface. `granted` is ok; `revoked` is danger; `unknown`
// (forward-compat) is neutral. Colour always pairs with an icon (StatusBadge).

const ENFORCEMENT_CFG: Record<EnforcementState, { label: string; intent: Intent; icon: LucideIcon }> = {
  granted: { label: "Governed", intent: "ok", icon: ShieldCheck },
  "observed-ungoverned": { label: "Ungoverned", intent: "warn", icon: ShieldAlert },
  revoked: { label: "Revoked", intent: "danger", icon: ShieldX },
  unknown: { label: "Unknown", intent: "neutral", icon: HelpCircle },
}

function EnforcementBadge({ state }: { state: EnforcementState }) {
  const cfg = ENFORCEMENT_CFG[state] ?? ENFORCEMENT_CFG.unknown
  return (
    <StatusBadge
      intent={cfg.intent}
      label={cfg.label}
      icon={cfg.icon}
      testId={`reach-enforcement-badge-${state}`}
      data-enforcement-state={state}
    />
  )
}

// ── Single declared-server row ──────────────────────────────────────────────

function ReachRow({ server }: { server: DeclaredMcpServer }) {
  const toolCount = server.tools.length
  return (
    <li
      data-testid={`reach-row-${server.server_name}`}
      className="flex items-center gap-3 py-2 first:pt-0 last:pb-0"
    >
      <span className="min-w-0 truncate text-body font-medium text-foreground">
        {server.server_name}
      </span>
      {/* Transport is a literal wire value (stdio, sse, streamable-http): mono, neutral. */}
      <code className="shrink-0 rounded-sm bg-muted px-1.5 font-mono text-meta text-fg-secondary">
        {server.transport}
      </code>
      {/* stdio servers (firecrawl, context7, …) have no upstream URL — omit
          the arrow entirely rather than render a dangling "→". */}
      {server.upstream && (
        <span className="flex min-w-0 items-center gap-1 truncate text-meta text-fg-tertiary">
          <span aria-hidden>{"→"}</span>
          <span className="truncate font-mono">{server.upstream}</span>
        </span>
      )}
      <span className="ml-auto shrink-0 text-meta tabular-nums text-fg-secondary">
        {toolCount} tool{toolCount !== 1 ? "s" : ""}
      </span>
      <EnforcementBadge state={server.enforcement_state} />
    </li>
  )
}

// ── Panel ────────────────────────────────────────────────────────────────────

export interface DeclaredReachPanelProps {
  agentId: string
}

export function DeclaredReachPanel({ agentId }: DeclaredReachPanelProps) {
  const { data, isLoading, error } = useQuery({
    queryKey: ["mcp", "declared", agentId],
    queryFn: () => api.mcp.servers.listDeclared(agentId),
    enabled: !!agentId,
    staleTime: 30_000,
    retry: false,
  })

  // Count the drift cases so the header can foreground them — the operator
  // should see at a glance how many servers are reached but ungoverned.
  const servers = data?.declared ?? []
  const ungovernedCount = servers.filter(s => s.enforcement_state === "observed-ungoverned").length

  return (
    <SectionCard
      testId="declared-reach-panel"
      title="Declared MCP servers"
      icon={ENTITY_ICONS.mcp}
      meta={
        servers.length > 0 ? (
          <>
            {ungovernedCount > 0 && (
              <StatusBadge
                intent="warn"
                label={`${ungovernedCount} ungoverned`}
                testId="reach-ungoverned-count"
              />
            )}
            <span className="tabular-nums">{servers.length}</span>
          </>
        ) : undefined
      }
      info={
        <div className="space-y-2">
          <p>
            MCP servers this agent says it uses, checked against the servers you granted it.
          </p>
          <p>
            This view is read-only: seeing a server here does not grant it.{" "}
            <span className="font-medium text-foreground">Ungoverned</span> means the agent
            declared a server nobody granted.
          </p>
        </div>
      }
    >
      {isLoading ? (
        <div className="space-y-1.5" data-testid="reach-loading">
          {[...Array(3)].map((_, i) => (
            <div key={i} className="h-8 rounded-md bg-muted/40 animate-pulse" />
          ))}
        </div>
      ) : error ? (
        <p data-testid="reach-error" className="text-body text-fg-secondary">
          Couldn&apos;t load declared MCP servers.
        </p>
      ) : servers.length === 0 ? (
        <p data-testid="reach-empty" className="text-body text-fg-secondary">
          This agent hasn&apos;t declared any MCP servers.
        </p>
      ) : (
        <ul className="divide-y divide-border" data-testid="reach-list">
          {servers.map(s => (
            <ReachRow key={s.server_name} server={s} />
          ))}
        </ul>
      )}
    </SectionCard>
  )
}

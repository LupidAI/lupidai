"use client"

/**
 * Observed tool calls card (AGENT-MODULE-GOVERNED-SURFACE; UX overhaul W5-T2).
 *
 * The tools this agent actually called, from governed activity, as opposed
 * to the self-declared `declared_tools` list (empty for agents that never
 * registered an inventory). One row per tool: call count, blocked count and
 * last seen.
 *
 * Data comes from `useObservedToolCalls`, which reads only real tool-call
 * events (LLM tool calls and MCP tool calls). Control-plane actions an
 * operator performed (creating a project, minting a key, …) are not tool
 * calls and never appear here. The "Tools to declare" card reads the same
 * query, so the two cards always show the same tools and counts.
 */

import Link from "next/link"
import { Wrench } from "lucide-react"

import { SectionCard } from "@/components/section-card"
import { StatusBadge } from "@/components/ui/status-badge"
import {
  observedToolCallsActivityHref,
  useObservedToolCalls,
} from "@/hooks/use-observed-tool-calls"
import { fmtDateTime } from "@/lib/format"

export interface ObservedToolsPanelProps {
  wsId: string
  pId: string
  agentId: string
  /** Only fetch when the Overview tab is the active surface. */
  enabled: boolean
}

export function ObservedToolsPanel({ wsId, pId, agentId, enabled }: ObservedToolsPanelProps) {
  const { tools, count, isLoading, error } = useObservedToolCalls(wsId, pId, agentId, { enabled })

  return (
    <SectionCard
      testId="observed-tools-panel"
      title="Observed tool calls"
      icon={Wrench}
      meta={count > 0 ? <span className="tabular-nums">{count}</span> : undefined}
      info={
        <div className="space-y-2">
          <p>
            Tools this agent actually called (LLM tool calls and MCP tool calls), taken from
            governed activity rather than the agent&apos;s self-declared list.
          </p>
          <p>
            Actions people take in the console, such as creating a project or an API key, are
            not tool calls and are not counted.
          </p>
        </div>
      }
      actions={
        count > 0 ? (
          <Link
            href={observedToolCallsActivityHref(wsId, pId, agentId)}
            data-testid="observed-tools-activity-link"
            className="text-meta font-medium text-primary hover:underline"
          >
            View calls
          </Link>
        ) : undefined
      }
    >
      {isLoading ? (
        <div className="space-y-1.5" data-testid="observed-tools-loading">
          {[...Array(3)].map((_, i) => (
            <div key={i} className="h-8 rounded-md bg-muted/40 animate-pulse" />
          ))}
        </div>
      ) : error ? (
        <p data-testid="observed-tools-error" className="text-body text-fg-secondary">
          Couldn&apos;t load observed tool calls.
        </p>
      ) : tools.length === 0 ? (
        <p data-testid="observed-tools-empty" className="text-body text-fg-secondary">
          No tool calls observed yet.
        </p>
      ) : (
        <ul className="divide-y divide-border" data-testid="observed-tools-list">
          {tools.map((t) => (
            <li
              key={t.tool}
              data-testid={`observed-tool-row-${t.tool}`}
              className="flex items-center gap-3 py-2 first:pt-0 last:pb-0"
            >
              <code className="min-w-0 truncate font-mono text-body text-foreground">{t.tool}</code>
              <span className="ml-auto flex shrink-0 items-center gap-3">
                <span className="text-meta tabular-nums text-fg-secondary">
                  {t.event_count.toLocaleString()} call{t.event_count !== 1 ? "s" : ""}
                </span>
                {t.denied_count > 0 && (
                  <StatusBadge
                    domain="outcome"
                    value="blocked"
                    label={`${t.denied_count.toLocaleString()} blocked`}
                    testId={`observed-tool-denied-${t.tool}`}
                  />
                )}
                <span className="hidden text-meta tabular-nums text-fg-tertiary sm:inline">
                  {fmtDateTime(t.last_seen_at)}
                </span>
              </span>
            </li>
          ))}
        </ul>
      )}
    </SectionCard>
  )
}

"use client"

/**
 * useObservedToolCalls — the ONE source of "which tools did this agent call"
 * on the agent page (UX overhaul W5-T2, UX-23 / UX-48).
 *
 * Before this hook the "Tools (observed)" card read the generic per-tool
 * audit aggregate (`api.audit.customerTools`). That aggregate groups EVERY
 * audit row with a non-empty `tool` column, so control-plane actions an
 * operator performed (`project.created`, `create_project`, `mint_api_key`,
 * `vault_list_leases`, …) were listed as tools the agent "called", while the
 * promote card next to it (which reads the tool-call-only candidate set)
 * said there was nothing to promote. Two cards, two answers.
 *
 * This hook reads only the tool-call rollup: `GET …/agents/:id/declared-tools/
 * candidates`, which the API restricts to `TOOL_CALL_EVENT_TYPES` below
 * (mirrors `agentum_audit::TOOL_CALL_EVENT_TYPES`). Per-tool aggregate rows
 * carry no event type, so the event-type filter has to run in the query. It
 * cannot be re-applied to the rows in the browser. Every consumer (the observed card,
 * the "Tools to declare" card, the agent Overview KPI) shares the same query
 * key, so TanStack dedups them to one request and their counts always agree.
 *
 * The rows are additionally tagged `already_declared` / `drift` against the
 * agent's `declared_tools`, which the promote card uses; the observed card
 * ignores the tags.
 */

import { useQuery } from "@tanstack/react-query"

import { api } from "@/lib/api"
import type { DeclaredToolCandidate } from "@/lib/types"

/**
 * Audit event types that are a real tool invocation. Mirrors
 * `agentum_audit::TOOL_CALL_EVENT_TYPES` (`crates/agentum-audit/src/store.rs`):
 * the LLM-proxy tool-call verdicts (`tool_use` blocks seen in model
 * responses) and the canonical MCP tool call. Everything else — model-name
 * rows (`llm_call`), governance and admin verbs — is not a tool call.
 */
export const TOOL_CALL_EVENT_TYPES = [
  "llm_tool_call_observed",
  "llm_tool_call_allowed",
  "llm_tool_call_blocked",
  "mcp_tool_call",
] as const

export type ToolCallEventType = (typeof TOOL_CALL_EVENT_TYPES)[number]

const TOOL_CALL_EVENT_TYPE_SET: ReadonlySet<string> = new Set(TOOL_CALL_EVENT_TYPES)

/** True when an audit `event_type` is a tool invocation (see the list above). */
export function isToolCallEventType(eventType: string | null | undefined): eventType is ToolCallEventType {
  return !!eventType && TOOL_CALL_EVENT_TYPE_SET.has(eventType)
}

/** Shared query key; promote mutations invalidate it to refresh every consumer. */
export function observedToolCallsQueryKey(wsId: string, pId: string, agentId: string) {
  return ["agents", "declared-tools-candidates", wsId, pId, agentId] as const
}

/**
 * Default look-back of the Activity drill-down: the free-tier audit
 * retention (`agentum-core` `tier_limits.rs`, 30 days). The counts come from
 * the candidates rollup, which has NO time filter (it spans every retained
 * row), whereas Activity opens on its own `7d` default — so without an
 * explicit `from` a tool last called 8–30 days ago is counted on the card
 * but "View calls" shows nothing for it.
 */
export const OBSERVED_TOOL_CALLS_WINDOW_DAYS = 30

const DAY_MS = 24 * 60 * 60 * 1000

/**
 * The `from` the drill-down uses: 30 days back, widened to the oldest
 * `last_seen_at` among `tools` when a listed tool was last called before
 * that (longer-retention tiers), so every tool the card lists has at least
 * its latest call inside the Activity window.
 */
export function observedToolCallsWindowFrom(
  tools: readonly Pick<DeclaredToolCandidate, "last_seen_at">[] = [],
  now: number = Date.now(),
): string {
  let from = now - OBSERVED_TOOL_CALLS_WINDOW_DAYS * DAY_MS
  for (const t of tools) {
    const seen = Date.parse(t.last_seen_at)
    if (Number.isFinite(seen) && seen < from) from = seen
  }
  // Floor to the minute (and one minute earlier) so a row stamped exactly at
  // the boundary isn't lost to sub-second rounding.
  from = Math.floor(from / 60_000) * 60_000 - 60_000
  return new Date(from).toISOString()
}

/**
 * Activity deep link showing the raw tool-call events behind these counts
 * (project Activity, filtered to this agent and the tool-call event types),
 * over the same window the counts cover — see `observedToolCallsWindowFrom`.
 * Pass the hook's `tools` so the window stretches back to the oldest listed
 * tool's last call.
 */
export function observedToolCallsActivityHref(
  wsId: string,
  pId: string,
  agentId: string,
  tools?: readonly Pick<DeclaredToolCandidate, "last_seen_at">[],
  now?: number,
): string {
  const sp = new URLSearchParams({
    agent: agentId,
    event_type: TOOL_CALL_EVENT_TYPES.join(","),
    from: observedToolCallsWindowFrom(tools, now),
  })
  return `/workspaces/${wsId}/projects/${pId}/audit?${sp.toString()}`
}

export interface ObservedToolCallsResult {
  /** One row per tool the agent called, most-called first. */
  tools: DeclaredToolCandidate[]
  /** Number of distinct tools called (`tools.length`). */
  count: number
  /** Tools called but not in `declared_tools`. */
  driftCount: number
  /** The agent's current `declared_tools` allowlist. */
  declaredTools: string[]
  isLoading: boolean
  error: unknown
}

export interface UseObservedToolCallsOptions {
  /** Gate the request (e.g. only while the Overview tab is visible). Default true. */
  enabled?: boolean
}

export function useObservedToolCalls(
  wsId: string,
  pId: string,
  agentId: string,
  { enabled = true }: UseObservedToolCallsOptions = {},
): ObservedToolCallsResult {
  const { data, isLoading, error } = useQuery({
    queryKey: observedToolCallsQueryKey(wsId, pId, agentId),
    queryFn: () => api.agents.declaredToolsCandidates(wsId, pId, agentId),
    enabled: enabled && !!wsId && !!pId && !!agentId,
    staleTime: 30_000,
    retry: false,
  })

  const tools = data?.candidates ?? EMPTY
  return {
    tools,
    count: tools.length,
    // Derive from the rows (not `drift_count`) so the number can never
    // disagree with the tags the promote card renders.
    driftCount: tools.reduce((n, t) => n + (t.drift ? 1 : 0), 0),
    declaredTools: data?.declared_tools ?? EMPTY_STRINGS,
    isLoading,
    error,
  }
}

const EMPTY: DeclaredToolCandidate[] = []
const EMPTY_STRINGS: string[] = []

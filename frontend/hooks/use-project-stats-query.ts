"use client"

/**
 * Combined query for the 4 project-home stats.
 *
 * Single hook batching:
 *   - Live sessions       — `api.sessions.list({ agent_id, status: "active" })`
 *   - Policy decisions 24h — `api.audit.list({ agent_id, from: 24h_ago, event_types: "policy_allow,policy_deny,llm_call", limit: 1 })`.
 *                           Includes the zero-code R22 reverse-proxy plane,
 *                           which emits `event_type=llm_call` (not the Cedar
 *                           `policy_*` variants).
 *   - HITL pending        — `api.hitl.list({ project_id })` filtered to status="pending"
 *   - Agent users · 7d    — total audit events in last 7d, used as a proxy
 *                           for unique-user count until a backend
 *                           `unique_users` endpoint lands. Documented
 *                           approximation.
 *
 * `allowRate` is computed client-side: we fetch the 24h decision events
 * (`policy_allow,policy_deny,llm_call`) and split allow vs deny through the
 * shared `classifyOutcome` helper (the same one the Allow-vs-deny chart uses,
 * so the two-plane vocabulary can never drift). If there are no classifiable
 * decisions, `allowRate` stays `undefined` and the project home renders "—".
 *
 * Errors in any sub-query degrade that stat to 0 independently (per-Promise
 * `.catch()`), so a transient backend hiccup never blanks the whole grid.
 *
 * Polls every 30s with a 15s stale time so the dashboard feels live without
 * hammering the API.
 */

import { useQuery } from "@tanstack/react-query"

import { api } from "@/lib/api"
import { classifyOutcome } from "@/lib/audit-outcome"

export interface ProjectStats {
  liveSessions: number
  policyDecisions24h: number
  /** 0–100 when there is at least one classifiable decision in the last
   *  24h; `undefined` (renders "—") when there are none. */
  allowRate?: number
  hitlPending: number
  hitlOldestAge?: string
  agentUsers7d: number
  /** Not currently exposed by the API — placeholder for parity with spec. */
  orgsCount: number
}

function formatRelativeAge(iso: string): string {
  const ms = Date.now() - new Date(iso).getTime()
  if (!Number.isFinite(ms) || ms < 0) return ""
  const m = Math.floor(ms / 60_000)
  if (m < 60) return `${m}m`
  const h = Math.floor(m / 60)
  if (h < 24) return `${h}h`
  const d = Math.floor(h / 24)
  return `${d}d`
}

export function useProjectStatsQuery(
  wsId: string,
  projectId: string,
  agentId: string | null,
) {
  return useQuery({
    queryKey: ["project-stats", wsId, projectId, agentId],
    queryFn: async (): Promise<ProjectStats> => {
      if (!agentId) {
        return {
          liveSessions: 0,
          policyDecisions24h: 0,
          allowRate: undefined,
          hitlPending: 0,
          agentUsers7d: 0,
          orgsCount: 0,
        }
      }

      const dayAgo = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString()
      const weekAgo = new Date(
        Date.now() - 7 * 24 * 60 * 60 * 1000,
      ).toISOString()

      const [sessions, policyEvents, hitl, users] = await Promise.all([
        api.sessions
          .list(wsId, projectId, { agent_id: agentId, status: "active" })
          .catch(() => ({ sessions: [], total: 0 })),
        api.audit
          .list(wsId, projectId, {
            agent_id: agentId,
            from: dayAgo,
            event_types: "policy_allow,policy_deny,llm_call",
            limit: 2000,
          })
          .catch(() => ({ events: [], total: 0, offset: 0 })),
        api.hitl.list(wsId, projectId).catch(() => ({ requests: [] })),
        api.audit
          .list(wsId, projectId, { agent_id: agentId, from: weekAgo, limit: 1 })
          .catch(() => ({ events: [], total: 0, offset: 0 })),
      ])

      // SessionsResponse.total comes back as the active-status count when
      // status=active is passed (server-side filter). Fall back to the
      // array length if `total` is missing.
      const liveSessions = sessions.total ?? sessions.sessions?.length ?? 0

      const policyDecisions24h = policyEvents.total ?? 0

      // Split allow vs deny across BOTH planes via the shared classifier
      // (single source of truth — see `lib/audit-outcome.ts`). `undefined`
      // when there are no classifiable decisions so the foot renders "—".
      let allows = 0
      let denies = 0
      for (const e of policyEvents.events ?? []) {
        const cls = classifyOutcome(e.outcome)
        if (cls === "allow") allows++
        else if (cls === "deny") denies++
      }
      const classified = allows + denies
      const allowRate =
        classified > 0 ? Math.round((allows / classified) * 100) : undefined

      const pending = (hitl.requests ?? []).filter(
        (r) => r.status === "pending",
      )
      const oldest = pending[0]?.created_at
        ? formatRelativeAge(pending[0].created_at)
        : undefined

      // Approximation: total events count as a proxy for unique users.
      // A precise unique-user-count endpoint is deferred to a backend
      // follow-up.
      const agentUsers7d = users.total ?? 0

      return {
        liveSessions,
        policyDecisions24h,
        allowRate,
        hitlPending: pending.length,
        hitlOldestAge: oldest,
        agentUsers7d,
        orgsCount: 0,
      }
    },
    refetchInterval: 30_000,
    staleTime: 15_000,
  })
}

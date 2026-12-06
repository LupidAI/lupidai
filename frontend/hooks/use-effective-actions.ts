"use client"

/**
 * useEffectiveActions hook (live API).
 *
 * Calls `GET /api/v1/me/effective-actions?scope_kind=&scope_id=` via
 * TanStack Query and returns the full action set the backend resolves
 * through the Cedar grant ladder (direct + group + cascade + break-glass
 * + tenant-wildcard).
 *
 * Loading contract: `actions === undefined` while the query is loading.
 * `<ActionGate>` MUST keep treating `undefined` as "loading", NOT
 * "deny", per the inert-placeholder branch at
 * `components/action-gate.tsx:57-67` — otherwise gated CTAs flicker
 * disabled on first paint.
 *
 * On 401 the shared `req<T>` helper at `lib/api.ts:99-104` redirects to
 * `/login` — we do not duplicate that logic here.
 *
 * On 403 or 404 (e.g. unknown scope_id, foreign workspace without
 * break-glass) the API throws via the same helper. We catch in the
 * queryFn and return an empty action set + log a single console.warn —
 * this is non-fatal because `<ActionGate>` will deny anyway, and we do
 * NOT want a single bad scope to red-flag the boundary error UI. The
 * `<AccessDeniedBoundary>` still catches 403s for actual *data* fetches
 * the page makes, so a broken gate cannot silently let the user click
 * through to a forbidden page.
 *
 * Caching: 30s `staleTime` matches the backend's in-process cache TTL
 * (`scope_access.rs::EffectiveActionsCache`) and the `Cache-Control:
 * private, max-age=30` response header set by the route handler.
 */

import { useQuery } from "@tanstack/react-query"

import type { Action, ActionScope } from "@/lib/actions"
import { api } from "@/lib/api"
import type { MeEffectiveActionsResponse } from "@/lib/types"

export interface UseEffectiveActionsResult {
  /** `undefined` while loading; `Set<Action>` once resolved. */
  actions: Set<Action> | undefined
  isLoading: boolean
  isError: boolean
  /**
   * Raw role string echoed by the backend (PascalCase Role enum, e.g.
   * `"WorkspaceOwner"` / `"TenantSuperAdmin"`). May be null when the
   * resolver cannot resolve a role at the scope (cross-tenant, or no
   * direct/group grant). Distinct from the lowercase `DashboardRole`
   * the NextAuth session carries — these are NOT the same vocabulary.
   */
  role: string | null
}

function isLikelyDeny(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err)
  return /\b(403|404|Forbidden|Not Found|Access denied)\b/i.test(msg)
}

export function useEffectiveActions(
  scope: ActionScope,
): UseEffectiveActionsResult {
  const q = useQuery<MeEffectiveActionsResponse>({
    queryKey: ["me", "effective-actions", scope.kind, scope.id],
    queryFn: async ({ signal }) => {
      try {
        return await api.me.effectiveActions(scope, { signal })
      } catch (err) {
        // 403/404 → treat as deny (empty actions) instead of bubbling
        // through every <ActionGate>. 401 has already redirected in
        // fetchWithTimeout. AccessDeniedError thrown by lib/api.ts:125
        // shows up here with a "403"-flavored message thanks to the
        // typed `.message`; we still also string-match for legacy paths.
        if (isLikelyDeny(err)) {
          console.warn(
            `[useEffectiveActions] non-resolvable scope ${scope.kind}/${scope.id}:`,
            err instanceof Error ? err.message : err,
          )
          return {
            tenant_id: "",
            actions: [],
            role: null,
            expires_at: null,
            computed_at: new Date().toISOString(),
          }
        }
        throw err
      }
    },
    staleTime: 30_000, // matches backend cache TTL — scope_access.rs::EffectiveActionsCache
    gcTime: 5 * 60_000, // 5 min (TanStack v5: gcTime replaces cacheTime)
    // Re-stated for clarity — global default at providers.tsx:13 already
    // disables this; explicit here so future global-default changes do
    // not silently re-introduce focus-driven re-fetches on grant data.
    refetchOnWindowFocus: false,
  })

  return {
    actions: q.data ? new Set<Action>(q.data.actions) : undefined,
    isLoading: q.isLoading,
    isError: q.isError,
    role: q.data?.role ?? null,
  }
}

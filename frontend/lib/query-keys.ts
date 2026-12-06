/**
 * Canonical TanStack Query key factories for shared query roots.
 *
 * Every consumer MUST import from here rather than inlining literal
 * `["hitl", ...]` arrays. A prefix invalidation on `hitlKeys.root(ws, p)`
 * busts ALL HITL queries for that workspace+project regardless of sub-key,
 * because both `list` and `inlineQueue` share `root` as their leading tuple.
 *
 * Locks:
 *   - THIS FILE is the ONLY place HITL query keys are constructed. Verify
 *     with `grep -rn '\["hitl"' frontend/` — every match outside this file
 *     is a contract violation (the keys would drift and invalidations
 *     would silently no-op).
 *   - `query-keys.ts` is a pure utility: no React hooks, no browser APIs,
 *     so it deliberately omits the `"use client"` directive.
 */

export const hitlKeys = {
  /** Root prefix — invalidate ALL HITL queries for this workspace+project. */
  root: (workspaceId: string, projectId: string) =>
    ["hitl", workspaceId, projectId] as const,

  /** Full list (HITL page + HitlCard invalidations). */
  list: (workspaceId: string, projectId: string) =>
    [...hitlKeys.root(workspaceId, projectId)] as const,

  /** Inline-queue widget (subset of the list, top 3 pending). */
  inlineQueue: (workspaceId: string, projectId: string) =>
    [...hitlKeys.root(workspaceId, projectId), "inline-queue"] as const,
} as const

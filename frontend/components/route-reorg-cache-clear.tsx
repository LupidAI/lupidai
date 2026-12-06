"use client"

/**
 * One-shot TanStack Query cache reset on first mount after the
 * unified-ACL route cutover.
 *
 * Background: the operator route reorg moved every operator-plane URL
 * from flat (`/api/v1/agents/...`) to project-scoped
 * (`/api/v1/workspaces/{ws}/projects/{p}/agents/...`). Long-lived
 * sessions that load this build after a prior session may hold cached
 * `["agents", id]`-style entries that now point at deleted endpoints.
 *
 * The cache is partitioned cleanly by the new query keys (which include
 * `wsId` + `pId`), so the OLD entries are harmless but never re-read.
 * Even so, we clear them once to free memory and avoid stale-looking
 * data in the React Query devtools.
 *
 * Gated by a `localStorage` flag so the clear runs exactly once per
 * browser per cutover. Bump the version suffix on a future reorg.
 */

import { useEffect } from "react"
import { useQueryClient } from "@tanstack/react-query"

const FLAG_KEY = "agentum.route-reorg-cache-cleared.v1"

export function RouteReorgCacheClear() {
  const qc = useQueryClient()
  useEffect(() => {
    if (typeof window === "undefined") return
    try {
      if (window.localStorage.getItem(FLAG_KEY) === "1") return
      qc.clear()
      window.localStorage.setItem(FLAG_KEY, "1")
    } catch {
      /* localStorage may throw in private-browsing or strict-CSP modes;
       * the cache-clear is best-effort, so swallow and move on. */
    }
  }, [qc])
  return null
}

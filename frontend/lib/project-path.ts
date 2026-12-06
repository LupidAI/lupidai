"use client"

import { useParams } from "next/navigation"

/**
 * Base path for the current project route: `/workspaces/{ws}/projects/{p}`.
 *
 * Reads the literal URL segments via `useParams()` so sibling-route links
 * stay faithful to however the user navigated. Only valid inside
 * `/workspaces/[ws]/projects/[p]/*` routes — module pages and the components
 * they render live under that tree, so their intra-module navigation must be
 * project-relative rather than flat paths.
 */
export function useProjectBasePath(): string {
  const params = useParams<{ ws: string; p: string }>()
  const ws = Array.isArray(params.ws) ? params.ws[0] : params.ws
  const p = Array.isArray(params.p) ? params.p[0] : params.p
  return `/workspaces/${ws}/projects/${p}`
}

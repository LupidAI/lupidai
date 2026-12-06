/**
 * Workspace firings page — Task 11.1 permanent redirect to /alerts.
 *
 * The legacy `/workspaces/[ws]/firings` page is subsumed by the unified
 * workspace alerts page at `/workspaces/[ws]/alerts`. This server
 * component issues a 308 (permanent) redirect, preserving any query
 * string so bookmarked URLs like `/firings?scope=project:p1` continue
 * to resolve to an equivalent view on the new page.
 */
import { permanentRedirect } from "next/navigation"

export default async function FiringsLegacyRedirect({
  params,
  searchParams,
}: {
  params: Promise<{ ws: string }>
  searchParams: Promise<Record<string, string>>
}) {
  const { ws } = await params
  const sp = await searchParams
  const qs = new URLSearchParams(sp).toString()
  const target = qs
    ? `/workspaces/${ws}/alerts?${qs}`
    : `/workspaces/${ws}/alerts`
  permanentRedirect(target)
}

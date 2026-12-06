/**
 * Project endpoints — redirects to Devices (UX-22, W3-T7).
 *
 * The old three-tab shell (Health / Activity / Individual) was folded into
 * the Devices page: the health band sits above the device list, and
 * endpoint activity is the Activity page filtered to the endpoint plane.
 * Old bookmarks and the `?tab=` deep links land on Devices; the
 * `?tab=activity` link goes to Activity so nothing dead-ends.
 */
import { redirect } from "next/navigation"

export default async function ProjectEndpointsPage({
  params,
  searchParams,
}: {
  params: Promise<{ ws: string; p: string }>
  searchParams: Promise<{ tab?: string | string[] }>
}) {
  const [{ ws, p }, { tab }] = await Promise.all([params, searchParams])
  const base = `/workspaces/${encodeURIComponent(ws)}/projects/${encodeURIComponent(p)}`
  const tabValue = Array.isArray(tab) ? tab[0] : tab
  redirect(tabValue === "activity" ? `${base}/audit?plane=endpoint` : `${base}/devices`)
}

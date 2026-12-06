/**
 * Project fleets index — redirects to Devices (UX-22, W2-T7).
 *
 * There is no fleets list page: fleets are grouped and linked from the
 * Devices page, and each fleet's detail lives at `fleets/[fleet_id]`. The
 * fleet-detail crumb (and old bookmarks) pointed at this bare `/fleets` URL,
 * which used to 404. The real 307 is the exact-path rule in
 * `next.config.ts` `redirects()`, which runs before any render; this page is
 * the fallback that keeps the bare URL off a 404 if that rule is ever
 * dropped. Both match the exact path only — `fleets/[fleet_id]` is a
 * separate route segment and is unaffected.
 */
import { redirect } from "next/navigation"

export default async function ProjectFleetsIndexPage({
  params,
}: {
  params: Promise<{ ws: string; p: string }>
}) {
  const { ws, p } = await params
  redirect(
    `/workspaces/${encodeURIComponent(ws)}/projects/${encodeURIComponent(p)}/devices`,
  )
}

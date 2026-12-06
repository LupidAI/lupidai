/**
 * Project activity page — redirects to the project Overview.
 *
 * The standalone activity page was folded into the project Overview. The
 * Activity nav slot was removed (commit c3791468); this redirect shim is
 * retained only because the fleet-detail page still deep-links here. It
 * redirects to the real Overview route — NOT `?tab=signal`, which is a view
 * `ProjectHomePage` does not implement (it ignores searchParams), so the old
 * target round-tripped to Overview anyway.
 */
import { redirect } from "next/navigation"

export default async function Page({
  params,
}: {
  params: Promise<{ ws: string; p: string }>
}) {
  const { ws, p } = await params
  redirect(`/workspaces/${ws}/projects/${p}`)
}

/**
 * N-6 — `/settings` had no route at all, so a bookmark or typed URL landed
 * on Next's bare, chrome-less 404 even though the nav rail's Settings gear
 * correctly links to `/tenant/settings`. Redirect the bare path instead of
 * leaving it a dead end.
 */
import { redirect } from "next/navigation"

export default function SettingsRedirectPage() {
  redirect("/tenant/settings")
}

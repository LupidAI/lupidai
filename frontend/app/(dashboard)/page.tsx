// Post-login landing redirect (UX-30, W2-T7).
//
// `/` sends operators straight back to the workspace they last used — the
// workspace layout records it in the `lupid_last_ws` cookie via
// `rememberWorkspace()` — and falls back to the workspace picker when there is
// no remembered workspace (first login, cleared cookies, a tampered value).
//
// A well-formed but STALE id (the workspace was deleted, or the operator lost
// access) is still redirected to: this server component cannot check it —
// `/api/v1` is only authenticated on browser→Next requests via `proxy.ts`
// (see the workspace layout's header). The client recovers instead: when the
// remembered workspace answers 404 (the workspace layout) or 403
// (`AccessDeniedBoundary`), it forgets the cookie and replaces the URL with
// `/workspaces`, so `/` never loops on a 404 or the access-denied panel
// (W2P-T5).
//
// IMPORTANT: this MUST stay a server component. It reads the request cookie
// with `cookies()` (server-only) and calls `redirect()` before anything
// renders, so there is no flash of the picker. Adding `"use client"` here
// breaks both.
import { cookies } from "next/headers"
import { redirect } from "next/navigation"

import { LAST_WS_COOKIE, parseLastWorkspace } from "@/lib/nav/last-workspace"

/**
 * Where `/` should send the operator, given the raw cookie value. Not
 * exported: a page module may only export Next's page fields.
 */
function landingPath(rawCookie: string | null | undefined): string {
  // `parseLastWorkspace` accepts UUIDs only, so a tampered cookie can never
  // become a redirect target.
  const ws = parseLastWorkspace(rawCookie)
  return ws ? `/workspaces/${ws}` : "/workspaces"
}

export default async function DashboardRoot() {
  const cookieStore = await cookies()
  redirect(landingPath(cookieStore.get(LAST_WS_COOKIE)?.value))
}

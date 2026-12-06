/**
 * Last-visited workspace memory (UX plan §3e, W2-T1).
 *
 * The workspace layout calls `rememberWorkspace(ws)` once a workspace loads.
 * `/` (a server component) reads `LAST_WS_COOKIE` with `cookies()` and
 * redirects there; client pages such as `/agents` use
 * `readLastWorkspaceClient()`. The cookie is the source of truth (the server
 * can read it); localStorage is a best-effort mirror for browsers that drop
 * the cookie.
 *
 * Values are workspace UUIDs only. Anything else is ignored on read, so a
 * tampered cookie can never become a redirect target.
 *
 * A well-formed id can still be stale: the workspace was deleted, or the
 * operator lost access to it. `/` cannot tell (a server component cannot
 * reach the BFF — see the workspace layout), so the client recovers: on a
 * 404 the workspace layout, and on a 403 `AccessDeniedBoundary` (the shell's
 * own queries usually 403 first), call `forgetWorkspace()` and send the
 * operator to the picker instead of a 404 / access-denied panel (W2P-T5).
 * `isLastWorkspace()` is how both tell that case apart from a typed-in bad
 * URL, which still gets the 404 / panel.
 */

export const LAST_WS_COOKIE = "lupid_last_ws"

/** 180 days. */
export const LAST_WS_MAX_AGE_SECONDS = 180 * 24 * 60 * 60

const STORAGE_KEY = LAST_WS_COOKIE

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

/** True for a workspace id we are willing to redirect to (UUID shape). */
export function isWorkspaceId(value: unknown): value is string {
  return typeof value === "string" && UUID_RE.test(value)
}

/**
 * Validate a raw cookie value (e.g. from `cookies().get(LAST_WS_COOKIE)?.value`
 * on the server). Returns the id, or `null` when absent or malformed.
 */
export function parseLastWorkspace(value: string | null | undefined): string | null {
  if (!value) return null
  let decoded = value
  try {
    decoded = decodeURIComponent(value)
  } catch {
    return null
  }
  return isWorkspaceId(decoded) ? decoded.toLowerCase() : null
}

/** Remember `id` as the last-visited workspace (client only; no-op on the server). */
export function rememberWorkspace(id: string): void {
  if (!isWorkspaceId(id)) return
  const value = id.toLowerCase()
  if (typeof document !== "undefined") {
    const secure =
      typeof location !== "undefined" && location.protocol === "https:" ? "; Secure" : ""
    document.cookie = `${LAST_WS_COOKIE}=${encodeURIComponent(value)}; Max-Age=${LAST_WS_MAX_AGE_SECONDS}; Path=/; SameSite=Lax${secure}`
  }
  try {
    if (typeof localStorage !== "undefined") localStorage.setItem(STORAGE_KEY, value)
  } catch {
    // Private mode / blocked storage: the cookie alone is enough.
  }
}

function readCookie(name: string): string | null {
  if (typeof document === "undefined") return null
  for (const part of document.cookie.split(";")) {
    const eq = part.indexOf("=")
    if (eq === -1) continue
    if (part.slice(0, eq).trim() === name) return part.slice(eq + 1).trim()
  }
  return null
}

/** The last-visited workspace id on the client, or `null`. */
export function readLastWorkspaceClient(): string | null {
  const fromCookie = parseLastWorkspace(readCookie(LAST_WS_COOKIE))
  if (fromCookie) return fromCookie
  try {
    if (typeof localStorage === "undefined") return null
    return parseLastWorkspace(localStorage.getItem(STORAGE_KEY))
  } catch {
    return null
  }
}

/**
 * True when `id` is the remembered last-visited workspace (client only).
 * The workspace layout uses this to tell "`/` sent me to a workspace that is
 * gone" apart from a typed-in bad URL.
 */
export function isLastWorkspace(id: string): boolean {
  if (!isWorkspaceId(id)) return false
  return readLastWorkspaceClient() === id.toLowerCase()
}

/**
 * The workspace just forgotten as unreachable, until the app has navigated
 * away from it (in-memory, this tab only). Between `forgetWorkspace()` and
 * the `/workspaces` replace landing, the page's other queries keep 403ing;
 * `AccessDeniedBoundary` checks this so they don't flash the panel.
 */
let leavingWorkspace: string | null = null

/** True while `id` was forgotten and the app is still navigating away from it. */
export function isLeavingWorkspace(id: string): boolean {
  return leavingWorkspace !== null && leavingWorkspace === id.toLowerCase()
}

/** The URL has left the forgotten workspace: stop treating it as leaving. */
export function clearLeavingWorkspace(): void {
  leavingWorkspace = null
}

/**
 * Forget `id` as the last-visited workspace (client only; no-op on the
 * server). Clears the cookie and the localStorage mirror, but only where they
 * still hold `id`, so a newer remembered workspace is never clobbered. Also
 * marks `id` as being left (see `isLeavingWorkspace`).
 */
export function forgetWorkspace(id: string): void {
  if (!isWorkspaceId(id)) return
  const value = id.toLowerCase()
  leavingWorkspace = value
  if (typeof document !== "undefined" && parseLastWorkspace(readCookie(LAST_WS_COOKIE)) === value) {
    document.cookie = `${LAST_WS_COOKIE}=; Max-Age=0; Path=/; SameSite=Lax`
  }
  try {
    if (
      typeof localStorage !== "undefined" &&
      parseLastWorkspace(localStorage.getItem(STORAGE_KEY)) === value
    ) {
      localStorage.removeItem(STORAGE_KEY)
    }
  } catch {
    // Blocked storage: nothing was mirrored there either.
  }
}

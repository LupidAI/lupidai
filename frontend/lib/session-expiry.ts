/**
 * N18 — dashboard session expiry policy, in one pure module.
 *
 * Three cooperating pieces share these helpers so the rules cannot drift:
 *
 *   - `auth.ts` `jwt()` (Path B) calls {@link applyIdlePolicy} on every
 *     session read/refresh. It slides the activity clock on `trigger ===
 *     "update"` (what `useSessionIdle()` fires on real interaction) and flags
 *     the token with `error: "RefreshTokenError"` + `errorReason: "idle"`
 *     once the 30-minute idle window is exceeded.
 *   - `proxy.ts` (Edge middleware) decodes the cookie WITHOUT running the jwt
 *     callback, so it also calls {@link isIdleExpired} directly: a session
 *     whose cookie was never rewritten after the idle cut-off is still denied
 *     on its next request. The 401 body / `/login` redirect carry the
 *     `reason` so the UI can say WHY the operator was signed out instead of
 *     bouncing silently.
 *   - `lib/api.ts` / `lib/utils.ts` (the browser egress choke points) use
 *     {@link isSessionLossResponse} to decide whether a 401 means "your
 *     dashboard session is gone → go to /login" or "the Rust API rejected
 *     the operator credential" (HMAC window skew, rotated
 *     `AGENTUM_OPERATOR_SECRET`, …). The latter used to ALSO bounce the
 *     operator to /login — re-authenticating does not fix it, and the bounce
 *     hid the real problem.
 *
 * No React, no Next imports — unit-testable from node.
 */

/** Idle (sliding) window in seconds. Absolute ceiling is `session.maxAge` (8h). */
export const IDLE_SECS = 30 * 60

export type SessionExpiryReason = "idle" | "expired"

/** Query-string key the login page reads. */
export const LOGIN_REASON_PARAM = "reason"

/** The subset of the NextAuth JWT this policy reads/writes. */
export interface IdlePolicyToken {
  /** Unix seconds of the last observed activity (seeded at sign-in). */
  lastActivityAt?: number
  error?: "RefreshTokenError"
  errorReason?: SessionExpiryReason
}

/**
 * True when `token` has an activity clock AND it is older than
 * {@link IDLE_SECS}. Tokens issued before the field existed (no
 * `lastActivityAt`) are never idle-expired — they live to `maxAge`.
 */
export function isIdleExpired(
  token: Pick<IdlePolicyToken, "lastActivityAt">,
  nowSecs: number,
): boolean {
  const last = token.lastActivityAt
  if (typeof last !== "number" || !Number.isFinite(last)) return false
  return nowSecs - last > IDLE_SECS
}

/**
 * Apply the sliding idle policy on a subsequent-request (`Path B`) jwt() call.
 *
 * Idle expiry is TERMINAL: once the token is flagged (or its activity clock
 * is already past {@link IDLE_SECS}), an `update()` call cannot revive it —
 * otherwise anyone holding an idle cookie could POST `/api/auth/session` and
 * resurrect the session, defeating the timeout. Only a fresh sign-in clears it.
 *
 * - already expired (flagged, or clock past the window) → stays expired.
 * - `trigger === "update"` on a live token → slide `lastActivityAt`.
 *
 * Returns the (possibly mutated) token and whether it is now idle-expired.
 * Mutates in place to match NextAuth's jwt() contract of returning the same
 * token object.
 */
export function applyIdlePolicy<T extends IdlePolicyToken>(
  token: T,
  nowSecs: number,
  trigger?: string,
): { token: T; expired: boolean } {
  if (token.error === "RefreshTokenError") {
    return { token, expired: true }
  }
  if (isIdleExpired(token, nowSecs)) {
    token.error = "RefreshTokenError"
    token.errorReason = "idle"
    return { token, expired: true }
  }
  if (trigger === "update") {
    token.lastActivityAt = nowSecs
  }
  return { token, expired: false }
}

/**
 * Resolve why a decoded cookie token must be treated as "no session".
 * `null` ⇒ the token is usable.
 *
 *   - `"missing"`  — no cookie / undecodable.
 *   - `"idle"`     — flagged idle by jwt() OR activity clock past the window.
 *   - `"expired"`  — any other `RefreshTokenError` (OIDC refresh failed,
 *                    user deactivated, …).
 */
export function sessionDenialReason(
  token: IdlePolicyToken | null | undefined,
  nowSecs: number,
): SessionExpiryReason | "missing" | null {
  if (!token) return "missing"
  if (token.error === "RefreshTokenError") {
    return token.errorReason === "idle" ? "idle" : "expired"
  }
  if (isIdleExpired(token, nowSecs)) return "idle"
  return null
}

/** Shape of the JSON 401 `proxy.ts` returns for `/api/*` when the session is gone. */
export interface SessionLossBody {
  error: "unauthenticated"
  message: string
  reason?: SessionExpiryReason | "missing"
}

/**
 * Decide whether a 401 means the DASHBOARD session is gone (→ /login) rather
 * than the Rust API rejecting the operator credential.
 *
 * The BFF middleware's own 401 is `{ error: "unauthenticated", … }`. The Rust
 * operator-auth 401s (`crates/agentum-api/src/middleware/auth.rs`
 * `{"error":"Unauthorized","hint":"Invalid or expired operator token"}`) always
 * carry a `hint`. Unknown 401 shapes default to "session loss" (fail-safe:
 * the historical behaviour), so ONLY the explicit backend-credential shape
 * stops bouncing the operator.
 */
export function isSessionLossResponse(status: number, body: unknown): boolean {
  if (status !== 401) return false
  if (body && typeof body === "object") {
    const b = body as { error?: unknown; hint?: unknown }
    if (b.error === "unauthenticated") return true
    if (typeof b.hint === "string" && b.hint.length > 0) return false
  }
  return true
}

/** Pull the `reason` out of a session-loss body, if any. */
export function sessionLossReason(body: unknown): SessionExpiryReason | null {
  if (!body || typeof body !== "object") return null
  const r = (body as { reason?: unknown }).reason
  return r === "idle" || r === "expired" ? r : null
}

/** Build the `/login` URL, preserving the return path and the sign-out reason. */
export function loginRedirectUrl(
  fromPathname: string,
  reason?: SessionExpiryReason | "missing" | null,
): string {
  const params = new URLSearchParams()
  if (fromPathname) params.set("from", fromPathname)
  if (reason === "idle" || reason === "expired") params.set(LOGIN_REASON_PARAM, reason)
  const q = params.toString()
  return q ? `/login?${q}` : "/login"
}

/** Message for an operator-auth 401 that is NOT a session loss. */
export function backendUnauthorizedMessage(body: unknown): string {
  const hint =
    body && typeof body === "object" && typeof (body as { hint?: unknown }).hint === "string"
      ? ((body as { hint: string }).hint)
      : ""
  return hint
    ? `The API rejected the dashboard's operator credential (${hint}). Your session is still valid — check AGENTUM_OPERATOR_SECRET / clock skew between the dashboard and the API.`
    : "The API rejected the dashboard's operator credential. Your session is still valid — check the dashboard ↔ API operator secret."
}

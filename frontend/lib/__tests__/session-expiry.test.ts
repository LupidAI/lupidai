/**
 * N18 — dashboard session expiry policy (`lib/session-expiry.ts`).
 *
 * Reproduces the live-test observation: a credentials login whose tab sat
 * mostly idle was bounced to /login with no explanation while
 * `/api/auth/session` still reported an 8h `expires`. The cut-off is the
 * 30-minute SLIDING idle window (not `maxAge`), and it is correct-by-design —
 * these tests pin (a) exactly when it fires for a freshly-seeded credentials
 * token, (b) that `update()` slides it, and (c) that the reason is carried so
 * the UI can say so instead of bouncing silently.
 */
import { describe, expect, it } from "vitest"

import {
  IDLE_SECS,
  type IdlePolicyToken,
  applyIdlePolicy,
  backendUnauthorizedMessage,
  isIdleExpired,
  isSessionLossResponse,
  loginRedirectUrl,
  sessionDenialReason,
  sessionLossReason,
} from "@/lib/session-expiry"

const T0 = 1_800_000_000 // sign-in time (unix seconds)

/** Mirrors auth.ts Path A2 (credentials sign-in) — seeds the idle clock. */
function freshCredentialsToken(): IdlePolicyToken & Record<string, unknown> {
  return {
    userId: "zitadel-user-1",
    role: "admin",
    tenant_id: "00000000-0000-0000-0000-000000000001",
    accessToken: "",
    refreshToken: "",
    accessTokenExpiresAt: T0 + 8 * 3600,
    credentialsRevalidateAt: T0 + 30 * 60,
    lastActivityAt: T0,
  }
}

describe("session-expiry (N18)", () => {
  it("IDLE_SECS is 30 minutes", () => {
    expect(IDLE_SECS).toBe(30 * 60)
  })

  it("a fresh credentials login is NOT idle-expired at 15 minutes (the observed bounce was not this policy)", () => {
    const tok = freshCredentialsToken()
    const { expired } = applyIdlePolicy(tok, T0 + 15 * 60)
    expect(expired).toBe(false)
    expect(tok.error).toBeUndefined()
  })

  it("is still live at exactly 30 minutes and expires at 30m01s with reason idle", () => {
    const tok = freshCredentialsToken()
    expect(applyIdlePolicy(tok, T0 + IDLE_SECS).expired).toBe(false)
    const r = applyIdlePolicy(tok, T0 + IDLE_SECS + 1)
    expect(r.expired).toBe(true)
    expect(tok.error).toBe("RefreshTokenError")
    expect(tok.errorReason).toBe("idle")
  })

  it("`trigger === \"update\"` (useSessionIdle bump) slides the window", () => {
    const tok = freshCredentialsToken()
    // Bump at 25 min, then check 29 min later (54 min after sign-in).
    applyIdlePolicy(tok, T0 + 25 * 60, "update")
    expect(tok.lastActivityAt).toBe(T0 + 25 * 60)
    expect(applyIdlePolicy(tok, T0 + 54 * 60).expired).toBe(false)
    expect(applyIdlePolicy(tok, T0 + 56 * 60).expired).toBe(true)
  })

  it("an update after the cut-off cannot revive a flagged session", () => {
    const tok = freshCredentialsToken()
    applyIdlePolicy(tok, T0 + 31 * 60)
    expect(tok.error).toBe("RefreshTokenError")
    const r = applyIdlePolicy(tok, T0 + 32 * 60, "update")
    expect(r.expired).toBe(true)
    expect(tok.error).toBe("RefreshTokenError")
    expect(tok.errorReason).toBe("idle")
    expect(tok.lastActivityAt).toBe(T0)
  })

  it("an update on an idle cookie that was never flagged still expires it", () => {
    const tok = freshCredentialsToken()
    // No intermediate read: the first call after the window is an update().
    const r = applyIdlePolicy(tok, T0 + 45 * 60, "update")
    expect(r.expired).toBe(true)
    expect(tok.errorReason).toBe("idle")
    expect(tok.lastActivityAt).toBe(T0)
  })

  it("a non-idle refresh error is never cleared by update()", () => {
    const tok = freshCredentialsToken()
    tok.error = "RefreshTokenError"
    tok.errorReason = "expired"
    expect(applyIdlePolicy(tok, T0 + 60, "update").expired).toBe(true)
    expect(tok.errorReason).toBe("expired")
  })

  it("legacy tokens without lastActivityAt are never idle-expired", () => {
    const tok: { lastActivityAt?: number; error?: "RefreshTokenError" } = {}
    expect(isIdleExpired(tok, T0 + 10 * 3600)).toBe(false)
    expect(applyIdlePolicy(tok, T0 + 10 * 3600).expired).toBe(false)
  })

  describe("sessionDenialReason (proxy.ts)", () => {
    it("missing token → missing", () => {
      expect(sessionDenialReason(null, T0)).toBe("missing")
    })
    it("usable token → null", () => {
      expect(sessionDenialReason(freshCredentialsToken(), T0 + 60)).toBeNull()
    })
    it("idle flag set by jwt() → idle", () => {
      expect(
        sessionDenialReason({ error: "RefreshTokenError", errorReason: "idle", lastActivityAt: T0 }, T0 + 60),
      ).toBe("idle")
    })
    it("activity clock past the window but cookie not yet rewritten → idle", () => {
      // The proxy decodes the cookie without running jwt(); it must still deny.
      expect(sessionDenialReason({ lastActivityAt: T0 }, T0 + IDLE_SECS + 5)).toBe("idle")
    })
    it("other RefreshTokenError → expired", () => {
      expect(sessionDenialReason({ error: "RefreshTokenError", lastActivityAt: T0 }, T0 + 60)).toBe("expired")
    })
  })

  describe("isSessionLossResponse (lib/api.ts choke point)", () => {
    it("proxy.ts unauthenticated body → session loss", () => {
      expect(isSessionLossResponse(401, { error: "unauthenticated", reason: "idle" })).toBe(true)
    })
    it("Rust operator-credential 401 (has hint) → NOT session loss", () => {
      expect(
        isSessionLossResponse(401, { error: "Unauthorized", hint: "Invalid or expired operator token" }),
      ).toBe(false)
    })
    it("unknown 401 shapes default to session loss (fail-safe, historical behaviour)", () => {
      expect(isSessionLossResponse(401, {})).toBe(true)
      expect(isSessionLossResponse(401, undefined)).toBe(true)
      expect(isSessionLossResponse(401, { error: "Unauthorized" })).toBe(true)
    })
    it("non-401 is never session loss", () => {
      expect(isSessionLossResponse(403, { error: "unauthenticated" })).toBe(false)
    })
  })

  it("sessionLossReason reads only known reasons", () => {
    expect(sessionLossReason({ reason: "idle" })).toBe("idle")
    expect(sessionLossReason({ reason: "expired" })).toBe("expired")
    expect(sessionLossReason({ reason: "missing" })).toBeNull()
    expect(sessionLossReason(null)).toBeNull()
  })

  it("loginRedirectUrl preserves `from` and adds `reason` only for idle/expired", () => {
    expect(loginRedirectUrl("/workspaces/a/projects/b", "idle")).toBe(
      "/login?from=%2Fworkspaces%2Fa%2Fprojects%2Fb&reason=idle",
    )
    expect(loginRedirectUrl("/x", "missing")).toBe("/login?from=%2Fx")
    expect(loginRedirectUrl("/x", null)).toBe("/login?from=%2Fx")
    expect(loginRedirectUrl("", null)).toBe("/login")
  })

  it("backendUnauthorizedMessage names the hint and says the session is still valid", () => {
    const m = backendUnauthorizedMessage({ error: "Unauthorized", hint: "Invalid or expired operator token" })
    expect(m).toContain("Invalid or expired operator token")
    expect(m).toContain("session is still valid")
  })
})

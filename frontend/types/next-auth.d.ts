/**
 * NextAuth v5 session type augmentation.
 *
 * Extends the default NextAuth Session and JWT types with Agentum-specific
 * fields that are extracted from Zitadel token claims during sign-in.
 *
 * These match the shape of DashboardUser from lib/auth.ts so downstream
 * consumers (permission-gate, proxy.ts, use-auth.ts) need minimal changes.
 */

import type { DashboardRole } from "@/lib/types"

declare module "next-auth" {
  interface User {
    role?: DashboardRole
    tenant_id?: string
  }

  interface Session {
    user: {
      id: string
      email: string
      name: string
      image?: string | null
      /** Operator role — maps from Zitadel project role claim */
      role: DashboardRole
      /** Tenant UUID — maps from Zitadel org metadata or system default */
      tenant_id: string
    }
    /** Set to "RefreshTokenError" when silent token refresh fails */
    error?: "RefreshTokenError"
    /** N18: why `error` is set — `"idle"` = 30-min inactivity cut-off. */
    error_reason?: "idle" | "expired"
    /** GR-14F: true when the session has no tenant claim (fail-closed holding state) */
    unprovisioned?: boolean
  }
}

declare module "next-auth/jwt" {
  interface JWT {
    /** Highest role from Zitadel project roles */
    role: DashboardRole
    /** Tenant UUID from Zitadel user metadata */
    tenant_id: string
    /** Zitadel internal user ID */
    userId: string
    /**
     * Presence marker for an OIDC-path access token — NOT the raw Zitadel
     * access token value. auth.ts only needs to know "this is an OIDC
     * session" (`!token.accessToken` branches to the credentials path) and
     * proxy.ts's `oidcToken` fallback never actually verifies against this
     * value (see idToken below) — so the real token is never written into
     * the session cookie. Non-empty ("zitadel") for OIDC sessions, ""
     * for Credentials sessions. Keeping the real access token out of the
     * cookie avoids re-growing the session past Node's 16KB header limit
     * if Zitadel's token size ever changes again (see accessTokenType in
     * deploy/onprem-single-tenant/files/zitadel-setup.py).
     */
    accessToken: string
    /**
     * Task K — Zitadel ID token (OIDC sessions only; "" otherwise). Forwarded
     * to the API as `X-Agentum-Oidc-Token`: it always carries `email` and the
     * project-roles claim (id-token userinfo/role assertion) and its `aud`
     * is the dashboard client + project id, which the API verifies.
     */
    idToken?: string
    /** Zitadel refresh token */
    refreshToken: string
    /** Unix timestamp when access token expires */
    accessTokenExpiresAt: number
    /** Set when token refresh fails — triggers re-login in middleware */
    error?: "RefreshTokenError"
    /** N18: `"idle"` when `error` was set by the 30-min inactivity policy
     * (`lib/session-expiry.ts`); `"expired"` for refresh/deactivation. */
    errorReason?: "idle" | "expired"
    /** Unix timestamp for next credentials re-validation (only set for credentials sessions) */
    credentialsRevalidateAt?: number
    /** GR-14F: set when Zitadel metadata had no agentum_tenant_id (tenant_id is "") */
    unprovisioned?: boolean
    /** ENT-2a: Unix seconds of last observed session activity. Drives the idle
     * timeout — jwt() flags the session for re-login once the idle window is
     * exceeded, and useSessionIdle() bumps this on real user interaction. */
    lastActivityAt?: number
  }
}

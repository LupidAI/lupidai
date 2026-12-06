/**
 * NextAuth v5 configuration — Zitadel OIDC provider.
 *
 * Architecture notes:
 * - Session strategy: "jwt" → sessions stored in encrypted cookie (AES-GCM via NEXTAUTH_SECRET).
 *   Per-request verification is pure local crypto, no network call to Zitadel.
 * - Access token refresh: happens silently when accessTokenExpiresAt passes.
 *   For a 60-minute TTL this fires at most once per hour per user (~5ms).
 * - AI agent auth (Ed25519/EdDSA in Rust) is completely separate — not touched here.
 * - The X-Agentum-Operator HMAC header format is unchanged; only the session source changes.
 */

import NextAuth from "next-auth"
import Zitadel from "next-auth/providers/zitadel"
import Credentials from "next-auth/providers/credentials"
import type { DashboardRole } from "@/lib/types"
import { resolveSessionTenant, zitadelOidcScope } from "@/lib/provisioning"
import { applyIdlePolicy } from "@/lib/session-expiry"

/** System tenant UUID — matches SYSTEM_TENANT_ID_STR in the Rust core and lib/auth.ts */
export const SYSTEM_TENANT_ID = "00000000-0000-0000-0000-000000000001"

/**
 * R<token-size-fix>: sentinel stored in `token.accessToken` for OIDC
 * sessions, in place of the real Zitadel access token.
 *
 * Nothing in this codebase decodes or forwards the access token
 * functionally — proxy.ts forwards `idToken` (verified by the Rust
 * backend); the access-token fallback there only fires for a pre-existing
 * session that predates the ID-token field and fails backend verification
 * either way (no email claim) — see proxy.ts's `oidcToken` docs. The only
 * real use of `token.accessToken` is the `!token.accessToken` truthiness
 * check in jwt() that distinguishes an OIDC session from a Credentials one.
 * Storing a short marker instead of the full token keeps the real token
 * (and however large Zitadel decides to make it) out of the session cookie.
 */
const ACCESS_TOKEN_PRESENT = "zitadel"

/**
 * Role priority order — lowest index = lowest privilege.
 *
 * WS-20b — added `"tenantauditor"` between `"viewer"` and `"operator"`.
 * TenantAuditor is read-only above viewer (cross-workspace audit-read)
 * but does NOT grant operator-tier write privileges; ranking it at 1 is
 * consistent with the tenant-sidebar ROLE_ORDER map.
 *
 * The array is rank-ordered — the index of each entry is its privilege
 * rank (viewer=0 … superadmin=7). All keys are lowercased by
 * `extractHighestRole` before the membership/index lookup; Zitadel emits
 * PascalCase project-role keys (e.g. `"Owner"`, `"TenantAuditor"`).
 *
 * RBAC-03c — `"auditor"` and `"support"` are orthogonal platform-plane roles
 * (read-only). They are ranked ABOVE the tenant roles so that for a mixed grant
 * set a platform grant wins; platform operators are normally provisioned with
 * ONLY a platform Zitadel grant, so the ordering only matters for mixed sets.
 */
const ROLE_HIERARCHY: DashboardRole[] = [
  "viewer",
  "tenantauditor",
  "operator",
  "admin",
  "owner",
  "auditor",
  "support",
  "superadmin",
]

/**
 * Zitadel project roles claim structure:
 *   { "admin": { "orgId": "org-name" }, "operator": { "orgId": "org-name" } }
 *
 * We extract the single highest-privilege role for the HMAC header.
 * If a user holds multiple roles, the most powerful one governs.
 */
function extractHighestRole(
  projectRoles: Record<string, Record<string, string>> | undefined
): DashboardRole {
  if (!projectRoles) return "viewer"

  let highest: DashboardRole = "viewer"
  for (const roleName of Object.keys(projectRoles)) {
    const normalized = roleName.toLowerCase() as DashboardRole
    if (
      ROLE_HIERARCHY.includes(normalized) &&
      ROLE_HIERARCHY.indexOf(normalized) > ROLE_HIERARCHY.indexOf(highest)
    ) {
      highest = normalized
    }
  }
  return highest
}

/**
 * Silently refresh the Zitadel access token using the stored refresh token.
 * Called from jwt() only when accessTokenExpiresAt has passed.
 *
 * On failure, sets error="RefreshTokenError" so the middleware can redirect to login.
 */
async function refreshZitadelToken(token: import("next-auth/jwt").JWT) {
  const issuer = process.env.ZITADEL_ISSUER
  if (!issuer) return { ...token, error: "RefreshTokenError" as const }

  try {
    const response = await fetch(`${issuer}/oauth/v2/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: token.refreshToken,
        client_id: process.env.ZITADEL_CLIENT_ID!,
        client_secret: process.env.ZITADEL_CLIENT_SECRET!,
      }),
    })

    if (!response.ok) {
      console.error("[auth] Token refresh failed:", response.status)
      return { ...token, error: "RefreshTokenError" as const }
    }

    const refreshed = await response.json()
    const refreshedToken = {
      ...token,
      // R<token-size-fix>: keep only the presence marker, not the real
      // (re-issued) access token — see ACCESS_TOKEN_PRESENT above.
      accessToken: refreshed.access_token ? ACCESS_TOKEN_PRESENT : "",
      // Task K: Zitadel re-issues the ID token on refresh (openid scope). If
      // it does not, drop the old one rather than forward an expired token
      // (proxy.ts then forwards the access token, which the API rejects with
      // 401 — fail-closed; the operator signs in again).
      idToken: (refreshed.id_token as string | undefined) ?? "",
      accessTokenExpiresAt: Math.floor(Date.now() / 1000) + (refreshed.expires_in as number),
      // Zitadel may rotate the refresh token — use new one if provided
      refreshToken: (refreshed.refresh_token as string | undefined) ?? token.refreshToken,
      error: undefined,
    }

    // Verify user is still active in Zitadel (fast check, ~1 Zitadel API call)
    try {
      const { getZitadelUser } = await import("@/lib/zitadel")
      const liveUser = await getZitadelUser(token.userId)
      if (!liveUser || !liveUser.is_active) {
        console.warn("[auth] refreshZitadelToken: user inactive or not found:", token.userId)
        return { ...token, error: "RefreshTokenError" as const }
      }
    } catch {
      // Don't fail the refresh on a status-check error
    }

    return refreshedToken
  } catch (err) {
    console.error("[auth] Token refresh error:", err)
    return { ...token, error: "RefreshTokenError" as const }
  }
}

/**
 * Periodically re-validate that a credentials-based user is still active in Zitadel.
 * Called from jwt() when credentialsRevalidateAt has passed.
 *
 * On deactivation: sets error="RefreshTokenError" to force re-login.
 * On transient network error: extends the revalidation window by 5 min (no forced logout).
 */
async function revalidateCredentialsUser(token: import("next-auth/jwt").JWT) {
  try {
    const { getZitadelUser } = await import("@/lib/zitadel")
    const user = await getZitadelUser(token.userId)

    if (!user || !user.is_active) {
      return { ...token, error: "RefreshTokenError" as const }
    }

    // GR-14F: re-resolve fail-closed on the mid-session refresh too — a tenant
    // unassigned (or reassigned) in Zitadel must take effect without re-login.
    const resolved = resolveSessionTenant(
      user.tenant_provisioned === false ? undefined : user.tenant_id,
      "auth",
    )
    return {
      ...token,
      role: user.role,
      tenant_id: resolved.tenant_id,
      unprovisioned: resolved.unprovisioned || undefined,
      credentialsRevalidateAt: Math.floor(Date.now() / 1000) + 30 * 60,
      error: undefined,
    }
  } catch {
    // Transient network error — extend revalidation by 5 min, don't force logout
    return {
      ...token,
      credentialsRevalidateAt: Math.floor(Date.now() / 1000) + 5 * 60,
    }
  }
}

export const { handlers, auth, signIn, signOut } = NextAuth({
  // Trust the Host header from any incoming request — required for Docker Desktop
  // (NAT port-forwarding) and any deployment where the external hostname differs
  // from what Next.js sees on the socket. Without this, NextAuth v5 throws
  // "UntrustedHost" for requests arriving via localhost:3000 → container NAT.
  // This is safe because proxy.ts (Edge Middleware) already gates all protected
  // routes, and the Rust backend verifies the HMAC-signed X-Agentum-Operator header.
  trustHost: true,
  providers: [
    Zitadel({
      clientId: process.env.ZITADEL_CLIENT_ID!,
      clientSecret: process.env.ZITADEL_CLIENT_SECRET!,
      issuer: process.env.ZITADEL_ISSUER!,
      authorization: {
        params: {
          // offline_access → refresh token; the project audience scope → project
          // role claims; the user-metadata scope → the agentum_tenant_id claim
          // read in jwt() below (without it every OIDC login is unprovisioned).
          // ZITADEL_PROJECT_ID must match the "agentum-dashboard" project created by setup-zitadel.sh.
          scope: zitadelOidcScope(process.env.ZITADEL_PROJECT_ID),
        },
      },
    }),
    (() => {
      // NextAuth v5 beta.30 bug: Credentials() stores the user-supplied authorize
      // in options.authorize but leaves the top-level authorize as () => null.
      // The handler (iv() function) calls c.authorize(...) — the top-level stub —
      // so it always returns null without ever reaching the real implementation.
      // Fix: promote options.authorize to the top-level property before NextAuth
      // consumes the provider array.
      const provider = Credentials({
        name: "Password",
        credentials: {
          email: { label: "Email", type: "email" },
          password: { label: "Password", type: "password" },
        },
        async authorize(credentials) {
          const email = credentials?.email as string
          const password = credentials?.password as string
          if (!email || !password) return null

          try {
            const { verifyZitadelCredentials, getZitadelUser } = await import("@/lib/zitadel")

            const verified = await verifyZitadelCredentials(email, password)
            if (!verified) {
              console.warn("[auth] credentials: verifyZitadelCredentials returned null for", email)
              return null
            }

            const user = await getZitadelUser(verified.userId)
            if (!user) {
              console.warn("[auth] credentials: getZitadelUser returned null for userId", verified.userId)
              return null
            }

            return {
              id: user.user_id,
              email: user.email,
              name: user.full_name,
              role: user.role,
              // GR-14F: getZitadelUser keeps the display fallback for mgmt
              // routes; the session must not inherit it. Empty string = unprovisioned.
              tenant_id: user.tenant_provisioned === false ? "" : user.tenant_id,
            }
          } catch (e) {
            console.error("[auth] credentials: unexpected error:", (e as Error).message)
            return null
          }
        },
      })
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const p = provider as any
      if (typeof p.options?.authorize === "function") {
        p.authorize = p.options.authorize
      }
      return provider
    })(),
  ],

  session: {
    strategy: "jwt",
    // ENT-2a: absolute ceiling (unchanged 8h). Idle/sliding expiry is enforced
    // separately in jwt() via `lastActivityAt` — this stays the hard cap.
    maxAge: 8 * 60 * 60,
    // Re-write the encrypted cookie at most once per 5 min, bounding churn from
    // the activity-driven `lastActivityAt` bumps (useSessionIdle throttles to
    // the same window).
    updateAge: 5 * 60,
  },

  callbacks: {
    /**
     * jwt() runs on three paths:
     *
     * Path A1 — Zitadel OIDC sign-in (account.type === "oidc", profile present):
     *   Extracts claims from Zitadel profile and stores in token cookie.
     *
     * Path A2 — Credentials sign-in (account.type === "credentials", user present):
     *   Stores user fields from the authorize() return value. No Zitadel OIDC
     *   token is issued — the NextAuth JWT is the only session token.
     *
     * Path B — Subsequent requests (account/profile/user absent):
     *   Returns cached token (local cookie decrypt only, no network).
     *   If access token is expired and non-empty, calls refreshZitadelToken
     *   (~5ms network once per TTL). Credentials sessions skip refresh entirely.
     */
    async jwt({ token, account, profile, user, trigger }) {
      // Path A1: Zitadel OIDC sign-in
      if (account?.type === "oidc" && profile) {
        const zp = profile as Record<string, unknown>

        // Explicitly overwrite identity fields so a prior credentials/OIDC session
        // in the cookie cannot bleed through to this new sign-in.
        token.email = (zp.email as string | undefined) ?? ""
        token.name = (zp.name as string | undefined) ?? ""
        token.userId = (zp.sub as string) ?? ""

        // R<token-size-fix>: keep only the presence marker, not the real
        // access token — see ACCESS_TOKEN_PRESENT above.
        token.accessToken = account.access_token ? ACCESS_TOKEN_PRESENT : ""
        // Task K: the ID token is what the BFF forwards for API-side OIDC
        // verification (see proxy.ts). Never logged. Without it proxy.ts
        // falls back to the access token, which the API always rejects (no
        // verified email claim) — the operator then has to sign in again.
        token.idToken = (account.id_token as string | undefined) ?? ""
        token.refreshToken = (account.refresh_token as string) ?? ""
        token.accessTokenExpiresAt = (account.expires_at as number) ?? 0

        // Zitadel project roles: { roleName: { orgId: orgName } }
        const projectRoles = zp["urn:zitadel:iam:org:project:roles"] as
          | Record<string, Record<string, string>>
          | undefined
        token.role = extractHighestRole(projectRoles)

        // tenant_id: stored in Zitadel user metadata under key "agentum_tenant_id".
        // GR-14F: fail closed — absent metadata marks the session unprovisioned
        // instead of coercing to the system tenant. Explicit system-tenant
        // metadata (real superadmins) still resolves normally.
        const rawMeta = zp["urn:zitadel:iam:user:metadata"] as
          | Record<string, string>
          | undefined
        const encodedTenantId = rawMeta?.["agentum_tenant_id"]
        const decodedTenantId = encodedTenantId
          ? Buffer.from(encodedTenantId, "base64").toString("utf8")
          : undefined
        const resolvedA1 = resolveSessionTenant(decodedTenantId, "auth")
        token.tenant_id = resolvedA1.tenant_id
        token.unprovisioned = resolvedA1.unprovisioned || undefined
        // ENT-2a: seed the idle clock at sign-in.
        token.lastActivityAt = Math.floor(Date.now() / 1000)

        // Fire-and-forget: record login timestamp + action log
        import("@/lib/zitadel").then(({ setUserMetadata, appendUserAction }) => {
          const uid = token.userId as string
          setUserMetadata(uid, "agentum_last_login", new Date().toISOString()).catch(() => {})
          appendUserAction(uid, { actor: (token.email as string) ?? uid, action: "login" }).catch(() => {})
        }).catch(() => {})

        return token
      }

      // Path A2: Credentials (password form) — user verified via Zitadel Session API
      if (account?.type === "credentials" && user) {
        const u = user as {
          id: string
          email?: string
          name?: string
          role: DashboardRole
          tenant_id: string
        }
        // Explicitly overwrite ALL identity fields — the incoming `token` is the existing
        // cookie (possibly from a prior OIDC session). If we only set userId/role/tenant_id,
        // the old token.email from the previous session leaks into the new one.
        token.email = u.email ?? ""
        token.name = u.name ?? ""
        token.userId = u.id
        token.role = u.role
        // GR-14F: empty-string tenant from authorize() means unprovisioned.
        const resolvedA2 = resolveSessionTenant(u.tenant_id || undefined, "auth")
        token.tenant_id = resolvedA2.tenant_id
        token.unprovisioned = resolvedA2.unprovisioned || undefined
        // No Zitadel OIDC token for credentials path — session is NextAuth-managed only
        token.accessToken = ""
        token.idToken = ""
        token.refreshToken = ""
        token.accessTokenExpiresAt = Math.floor(Date.now() / 1000) + 8 * 60 * 60
        token.credentialsRevalidateAt = Math.floor(Date.now() / 1000) + 30 * 60
        // ENT-2a: seed the idle clock at sign-in.
        token.lastActivityAt = Math.floor(Date.now() / 1000)

        // Fire-and-forget: record login timestamp + action log
        import("@/lib/zitadel").then(({ setUserMetadata, appendUserAction }) => {
          const uid = token.userId as string
          setUserMetadata(uid, "agentum_last_login", new Date().toISOString()).catch(() => {})
          appendUserAction(uid, { actor: (token.email as string) ?? uid, action: "login" }).catch(() => {})
        }).catch(() => {})

        return token
      }

      // Path B: subsequent requests
      const now = Math.floor(Date.now() / 1000)

      // ENT-2a / N18: activity-driven idle timeout (30 min sliding, see
      // `lib/session-expiry.ts::IDLE_SECS`). useSessionIdle() calls the client
      // `update()` on real interaction → `trigger === "update"` here → the
      // activity clock slides. Past the window the token is flagged with the
      // SAME error proxy.ts + useAuth treat as "no session", plus
      // `errorReason: "idle"` so the 401 / login redirect can say WHY
      // (login page shows "signed out after 30 minutes of inactivity").
      // Tokens without `lastActivityAt` (issued before the field) are never
      // force-expired — they live to the 8h `maxAge`.
      if (applyIdlePolicy(token, now, trigger).expired) {
        return token
      }

      // Credentials path: periodically re-validate user is still active in Zitadel
      if (!token.accessToken) {
        if (token.credentialsRevalidateAt && now >= token.credentialsRevalidateAt) {
          return revalidateCredentialsUser(token)
        }
        return token
      }

      // OIDC path: access token still valid
      if (now < token.accessTokenExpiresAt) {
        return token
      }

      // OIDC path: silently refresh expired access token
      return refreshZitadelToken(token)
    },

    /**
     * session() shapes the session object visible to client components.
     * Maps JWT token fields to session.user to match DashboardUser shape.
     */
    async session({ session, token }) {
      if (token.error === "RefreshTokenError") {
        return {
          ...session,
          error: "RefreshTokenError" as const,
          // N18: surfaced so client code can distinguish idle sign-out.
          error_reason: token.errorReason,
        }
      }

      // Always set from token explicitly — never rely on NextAuth's default
      // propagation, which can carry over stale values from a previous session.
      session.user.id = token.userId
      session.user.email = (token.email as string | undefined) ?? ""
      session.user.name = (token.name as string | undefined) ?? ""
      session.user.role = token.role
      session.user.tenant_id = token.tenant_id
      session.unprovisioned = token.unprovisioned
      return session
    },

    /**
     * WS-FE-IA Section E — stateful landing.
     *
     * Post-login resolution chain (only fires when NextAuth would otherwise
     * redirect to `baseUrl` / `baseUrl/`):
     *   1. If `lupid_last_path` cookie is present AND a HEAD probe via the
     *      HMAC-proxied `/api/v1<lastPath>` returns 200, redirect there.
     *   2. Else fetch `/api/v1/me/home` and redirect to `landing.path`.
     *   3. Else fall back to `/workspaces`.
     *
     * The `next/headers cookies()` API is the canonical way to read the
     * incoming request's cookies from a NextAuth v5 callback (the callback
     * runs inside the Next.js route handler at `/api/auth/[...nextauth]`,
     * which is a Next.js request context). The `fetch()` call from this
     * callback runs against the same Next.js server; the proxy middleware
     * (`proxy.ts`) sees the request and injects the operator HMAC header
     * AS LONG AS the NextAuth session cookie is forwarded. We forward
     * cookies via the `cookie` header explicitly because Node's server-
     * side fetch does NOT inherit incoming-request cookies.
     *
     * On ANY failure of the cookies()/fetch path, we fall through to the
     * default same-origin behavior. This is the safe degradation in case
     * the NextAuth callback context changes in a future version (the spec
     * called this out as "A4 uncertain").
     */
    async redirect({ url, baseUrl }) {
      const POST_LOGIN_URLS = new Set([baseUrl, `${baseUrl}/`])
      const isPostLogin = POST_LOGIN_URLS.has(url)

      if (isPostLogin) {
        try {
          const { cookies } = await import("next/headers")
          const cookieStore = await cookies()
          const lastPath = cookieStore.get("lupid_last_path")?.value
          // Forward the entire incoming cookie header so proxy.ts can see
          // the NextAuth session cookie and authenticate the probe / home call.
          const cookieHeader = cookieStore
            .getAll()
            .map((c) => `${c.name}=${c.value}`)
            .join("; ")

          if (lastPath && lastPath.startsWith("/")) {
            // HEAD-probe the proxied endpoint. proxy.ts handles HMAC.
            const probeUrl = `${baseUrl}/api/v1${lastPath}`
            try {
              const probe = await fetch(probeUrl, {
                method: "HEAD",
                headers: { cookie: cookieHeader },
                redirect: "manual",
              })
              if (probe.ok) {
                return `${baseUrl}${lastPath}`
              }
            } catch {
              // probe failed — fall through to /me/home
            }
          }

          // Fall back to /api/v1/me/home (proxy.ts injects HMAC).
          try {
            const homeRes = await fetch(`${baseUrl}/api/v1/me/home`, {
              headers: { cookie: cookieHeader },
              redirect: "manual",
            })
            if (homeRes.ok) {
              const home = (await homeRes.json()) as
                | { landing?: { path?: string } }
                | undefined
              if (home?.landing?.path && home.landing.path.startsWith("/")) {
                return `${baseUrl}${home.landing.path}`
              }
            }
          } catch {
            // home fetch failed — fall through to /workspaces
          }

          return `${baseUrl}/workspaces`
        } catch {
          // cookies() unreachable — fall through to default behavior below.
        }
      }

      // Default NextAuth same-origin behavior.
      if (url.startsWith("/")) return `${baseUrl}${url}`
      try {
        if (new URL(url).origin === baseUrl) return url
      } catch {
        /* malformed url — fall through */
      }
      return baseUrl
    },
  },

  pages: {
    signIn: "/login",
    error: "/login",
  },
})

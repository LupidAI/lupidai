/**
 * Next.js 16 Proxy (replaces middleware.ts) — server-side route protection.
 *
 * Single NextAuth v5 path:
 *   getToken() decrypts the AES-GCM session cookie locally (~0.15ms, no network).
 *   Works for both password (Credentials provider) and Zitadel SSO sessions.
 *
 * The X-Agentum-Operator HMAC injection block is the same regardless of which
 * NextAuth provider was used — zero Rust backend changes required.
 */

import { NextRequest, NextResponse } from "next/server"
import { resolveSessionTenant } from "@/lib/provisioning"
import { loginRedirectUrl, sessionDenialReason, type SessionLossBody } from "@/lib/session-expiry"

// ── Public path configuration (unchanged) ──────────────────────────────────

const PUBLIC_PREFIXES = [
  "/login",
  "/api/auth/",
  "/api/webhooks/",
  "/api/operator-mgmt",
  "/_next/",
  "/static/",
  "/favicon",
  "/robots.txt",
]

const PUBLIC_EXACT = new Set(["/api/v1/health"])

// Static brand assets served from /public — must bypass auth so the
// login page itself can render its logo (chicken-and-egg otherwise).
// Anything else under /public is still gated; expand this list deliberately.
const PUBLIC_FILE_EXTENSIONS = [".png", ".jpg", ".jpeg", ".svg", ".webp", ".ico", ".gif"]

// ── NEW-1 — canonical-origin redirect ────────────────────────────────────────
//
// If the console is reached on a host that differs from the configured
// canonical origin (NEXTAUTH_URL / AUTH_URL — e.g. 127.0.0.1:13000 vs
// localhost:13000), Zitadel OIDC login fails with error=Configuration: the
// PKCE cookie NextAuth sets lands on the request host, but the IdP redirects
// back to the `redirect_uri` NextAuth derived from the canonical origin — a
// different host never sees the cookie. Redirecting every request to the
// canonical origin up front (before cookies are ever set) keeps the whole
// session on one host.

/** Paths that must never be redirected — tooling that probes liveness. */
const HEALTH_PROBE_EXACT_PATHS = new Set(["/api/v1/health", "/health"])

function isHealthProbe(req: NextRequest): boolean {
  if (HEALTH_PROBE_EXACT_PATHS.has(req.nextUrl.pathname)) return true
  // kubelet httpGet probes identify themselves with this User-Agent and
  // don't follow redirects the way a browser does — never bounce them.
  const ua = req.headers.get("user-agent") ?? ""
  return ua.toLowerCase().startsWith("kube-probe")
}

/**
 * Resolve the configured canonical origin, if any. NEXTAUTH_URL takes
 * priority (it's what NextAuth itself uses to build `redirect_uri`); AUTH_URL
 * is the v5 alias some deployments set instead. Returns null when neither is
 * set or set to something that doesn't parse as an absolute URL — in which
 * case no redirect happens, preserving today's single-host-assumed behavior.
 */
function canonicalOrigin(): URL | null {
  const raw = process.env.NEXTAUTH_URL || process.env.AUTH_URL
  if (!raw) return null
  try {
    return new URL(raw)
  } catch {
    return null
  }
}

/**
 * The host the browser actually sent, as the raw `Host` request header.
 *
 * NOT `req.nextUrl.host`: Next's `NextURL` silently rewrites every
 * 127.0.0.0/8 address (and `[::1]`) to the literal string `"localhost"`
 * (`REGEX_LOCALHOST_HOSTNAME` in `next/dist/server/web/next-url.js`) — so
 * `nextUrl.host` can never observe the exact 127.0.0.1-vs-localhost mismatch
 * this redirect exists to catch. The `Host` header is untouched by that
 * normalization.
 */
function requestHost(req: NextRequest): string {
  return req.headers.get("host") ?? req.nextUrl.host
}

/**
 * Built only when the request host doesn't match the canonical origin's
 * host — null otherwise (including when no canonical origin is configured,
 * or the request is a health probe).
 */
function canonicalRedirectUrl(req: NextRequest): URL | null {
  if (isHealthProbe(req)) return null
  const canonical = canonicalOrigin()
  if (!canonical) return null
  if (requestHost(req) === canonical.host) return null
  // Build the target by assigning pathname/search onto a copy of `canonical`
  // rather than parsing `pathname + search` as a relative reference against
  // it: a path like "//evil.com/x" (or a backslash-prefixed equivalent,
  // which browsers normalize to "//evil.com") is a network-path reference
  // when parsed that way, resolving to a DIFFERENT origin than `canonical`
  // — an open redirect. Assigning to `.pathname`/`.search` can never change
  // the origin, so this is safe by construction; the origin check below is
  // defense in depth.
  const target = new URL(canonical)
  target.pathname = req.nextUrl.pathname
  target.search = req.nextUrl.search
  if (target.origin !== canonical.origin) return null
  return target
}

function isPublic(pathname: string): boolean {
  if (PUBLIC_EXACT.has(pathname)) return true
  if (PUBLIC_PREFIXES.some((p) => pathname.startsWith(p))) return true
  // Top-level static asset (no slash after the first), e.g. /lupid-mark.png.
  // We restrict to known image extensions so we don't accidentally expose
  // non-asset routes that happen to live at the URL root.
  if (PUBLIC_FILE_EXTENSIONS.some((ext) => pathname.endsWith(ext))) return true
  return false
}

// ── HMAC utilities (UNCHANGED from original — Rust backend depends on this) ─

/** 5-minute time window for HMAC replay protection (matches Rust backend). */
function currentWindow(): number {
  return Math.floor(Date.now() / 1000 / 300)
}

/**
 * Compute HMAC-SHA256 over `message` using the raw key bytes.
 * Returns lowercase hex string.
 */
async function hmacHex(keyBytes: ArrayBuffer, message: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  )
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message))
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")
}

/**
 * Decode a hex string to ArrayBuffer.
 * Throws on odd length or non-hex characters to prevent silent HMAC key truncation.
 */
function hexToBytes(hex: string): ArrayBuffer {
  if (hex.length % 2 !== 0) {
    throw new Error(`Invalid hex secret: odd length (${hex.length} chars)`)
  }
  if (!/^[0-9a-f]+$/i.test(hex)) {
    throw new Error("Invalid hex secret: contains non-hex characters")
  }
  const bytes = new Uint8Array(hex.length / 2)
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.slice(i, i + 2), 16)
  }
  return bytes.buffer
}

/**
 * Build the X-Agentum-Operator header value.
 * Format: `<email>|<role>|<tenant_id>|<window>.<hmac_hex>`
 *
 * Including tenant_id in the HMAC payload prevents a caller from
 * substituting the X-Tenant-ID header without invalidating the signature.
 * This format is verified byte-for-byte by the Rust HMAC middleware.
 */
async function buildOperatorHeader(
  email: string,
  role: string,
  tenantId: string,
  secretHex: string,
): Promise<string> {
  const window = currentWindow()
  const payload = `${email}|${role}|${tenantId}|${window}`
  const keyBytes = hexToBytes(secretHex)
  const mac = await hmacHex(keyBytes, payload)
  return `${payload}.${mac}`
}

// ── Session extraction — single NextAuth path ────────────────────────────────

interface ExtractedIdentity {
  email: string
  role: string
  tenant_id: string
  unprovisioned: boolean
  /**
   * RBAC-03d — the raw Zitadel token, when this is an OIDC session: the ID
   * token (Task K). Forwarded to the Rust API as `X-Agentum-Oidc-Token` so
   * the backend can OIDC-verify the operator's email and platform role
   * (GR-45). Empty for the Credentials (password) path, which has no Zitadel
   * token; omitted then.
   *
   * Task M #9: when a session has no ID token (created before Task K, or a
   * refresh that returned none) the ACCESS token is forwarded instead. It
   * can NOT pass the API's checks — Zitadel access tokens carry no verified
   * `email` / `email_verified` claim — so such requests get 401 and the
   * operator must sign in again. That is deliberate (fail-closed): a session
   * that holds a Zitadel token never silently degrades to HMAC-only.
   *
   * R<token-size-fix>: auth.ts no longer stores the REAL access token in
   * the session cookie (only a short presence marker, to keep the cookie
   * under Node's header-size limit — see ACCESS_TOKEN_PRESENT in auth.ts),
   * so for any session minted after that change this fallback forwards the
   * marker string, not a token. It still fails the API's checks exactly the
   * same way a real access token always did here — no behavior change, only
   * the fallback value's shape.
   */
  oidcToken: string
}

/**
 * Extract operator identity from the NextAuth v5 JWT session cookie.
 * Works for both Credentials (password form) and Zitadel OIDC sessions.
 * getToken() decrypts the AES-GCM cookie locally — no network call.
 */
/**
 * N18: `identity` is null when the request must be treated as unauthenticated;
 * `denial` then says why (`"idle"` / `"expired"` / `"missing"`) so the 401
 * body and the `/login` redirect can tell the operator instead of bouncing
 * silently.
 */
interface ExtractedSession {
  identity: ExtractedIdentity | null
  denial: "idle" | "expired" | "missing" | null
}

async function extractIdentity(req: NextRequest): Promise<ExtractedSession> {
  if (!process.env.NEXTAUTH_SECRET) return { identity: null, denial: "missing" }
  const { getToken } = await import("next-auth/jwt")
  const token = await getToken({
    req,
    secret: process.env.NEXTAUTH_SECRET,
    // Use __Secure- cookie prefix only when the request is over HTTPS.
    // NODE_ENV=production on HTTP (e.g. Docker dev) must use the non-secure name.
    secureCookie: req.nextUrl.protocol === "https:",
  })
  // N18: `getToken` decodes the cookie WITHOUT running the jwt() callback, so
  // the idle window is re-checked here too — a cookie that was never
  // rewritten after the cut-off (no session refetch happened) is still denied.
  const denial = sessionDenialReason(token, Math.floor(Date.now() / 1000))
  if (!token || denial) return { identity: null, denial: denial ?? "missing" }
  // GR-14F: `|| undefined` (not `??`) so the empty-string sentinel written by
  // auth.ts for unprovisioned sessions is treated as absent here too.
  const resolved = resolveSessionTenant((token.tenant_id as string | undefined) || undefined, "proxy")
  const identity: ExtractedIdentity = {
    email: (token.email as string) ?? "",
    role: (token.role as string) ?? "viewer",
    tenant_id: resolved.tenant_id,
    unprovisioned: resolved.unprovisioned,
    // RBAC-03d: present only for OIDC sessions. auth.ts sets idToken="" and
    // accessToken="" on the Credentials path, so `|| ""` collapses that to
    // absent downstream. Task K: the ID token is the one that verifies — it
    // carries the `email` / `email_verified` / project-roles claims the API
    // cross-checks, its `aud` contains the dashboard client id and its `azp`
    // is that client id. The access-token fallback is NOT a working
    // alternative: it fails the API's email checks (401 → re-login), which
    // is intended — see `oidcToken` above.
    oidcToken:
      (token.idToken as string | undefined) || (token.accessToken as string | undefined) || "",
  }
  return { identity, denial: null }
}

// ── G2 — super-admin/support tenant-context switcher ─────────────────────────

/**
 * Cookie carrying the acting-tenant a platform operator (superadmin / support /
 * auditor) has switched into. Set client-side by the shell's tenant switcher
 * (`components/lupi-shell.tsx`); read here to override the HMAC tenant.
 */
const ACTING_TENANT_COOKIE = "lupid_acting_tenant"

/**
 * Platform roles permitted to operate cross-tenant. The backend's G1
 * super-admin short-circuit authorizes the actions; resolution then scopes
 * resources to whatever tenant_id we sign into the HMAC. Non-platform roles
 * are ALWAYS pinned to their home tenant — the cookie is ignored for them
 * (defense-in-depth; the backend would deny the cross-tenant access anyway).
 *
 * `support` / `auditor` are the RBAC-03 platform Support and Auditor roles
 * (read-only platform plane); matched by name so the override works the moment
 * those roles ship. They ride the existing `role` field in the HMAC payload —
 * no payload shape change. The backend (RBAC-03a) scopes their cross-tenant
 * reads read-only.
 */
const PLATFORM_ROLES = new Set(["superadmin", "support", "auditor"])

/** RFC-4122 UUID shape (any version) — defends against arbitrary cookie values. */
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

/**
 * For a platform-role session, resolve the acting-tenant override from the
 * `lupid_acting_tenant` cookie. Returns the validated UUID, or null when the
 * role is not a platform role, the cookie is absent, or its value is not a
 * well-formed UUID. The home tenant is used whenever this returns null.
 */
function resolveActingTenant(req: NextRequest, role: string): string | null {
  if (!PLATFORM_ROLES.has(role)) return null
  const raw = req.cookies.get(ACTING_TENANT_COOKIE)?.value
  if (!raw || !UUID_RE.test(raw)) return null
  return raw
}

// ── WS-FE-IA Section E — last-visited path cookie ────────────────────────────

/**
 * Paths we intentionally do NOT record as "last visited" — auth flows,
 * API routes, Next internals, and onboarding (which has its own resume
 * semantics).
 */
const SKIP_LAST_PATH_PREFIXES = [
  "/login",
  "/logout",
  "/api/",
  "/_next/",
  "/onboarding",
  // GR-14F: never record the unprovisioned holding page; once the user IS
  // provisioned the post-login last-path resolution must not loop back here.
  "/unprovisioned",
]

function shouldRecordLastPath(req: NextRequest): boolean {
  if (req.method !== "GET") return false
  const path = req.nextUrl.pathname
  return !SKIP_LAST_PATH_PREFIXES.some((p) => path.startsWith(p))
}

/** Cookie name used by `auth.ts` `redirect` callback. */
const LAST_PATH_COOKIE = "lupid_last_path"

function attachLastPathCookie(req: NextRequest, res: NextResponse): void {
  if (!shouldRecordLastPath(req)) return
  res.cookies.set(LAST_PATH_COOKIE, req.nextUrl.pathname + req.nextUrl.search, {
    httpOnly: true,
    sameSite: "lax",
    path: "/",
    // Session cookie (no `expires`) — clears on browser close per Q4.
  })
}

// ── Main middleware (structure identical to original) ────────────────────────

export default async function proxy(req: NextRequest) {
  const { pathname } = req.nextUrl

  // NEW-1: redirect to the canonical origin BEFORE anything else — including
  // the public-path short-circuit — so /login itself (and the cookies it's
  // about to set) always lands on the one host NextAuth was configured for.
  const canonicalRedirect = canonicalRedirectUrl(req)
  if (canonicalRedirect) {
    return NextResponse.redirect(canonicalRedirect, 307)
  }

  if (isPublic(pathname)) {
    return NextResponse.next()
  }

  const { identity, denial } = await extractIdentity(req)

  if (!identity) {
    // M7: API callers (fetch / TanStack Query / EventSource) must SEE auth
    // loss. A 302 → /login was followed transparently by fetch and surfaced
    // as a 200 text/html body, which broke JSON parsing and hid the expiry.
    // Return a JSON 401 for every /api/* path; `fetchWithTimeout` in
    // lib/api.ts turns that into the /login redirect client-side. Page
    // navigations keep the server-side redirect below.
    // N18: carry the reason (`idle` = 30-min inactivity cut-off) so the client
    // and the login page can tell the operator why they were signed out.
    if (pathname.startsWith("/api/")) {
      const body: SessionLossBody = {
        error: "unauthenticated",
        message:
          denial === "idle"
            ? "You were signed out after 30 minutes of inactivity. Sign in again."
            : "Your dashboard session has expired or is missing. Sign in again.",
        reason: denial ?? "missing",
      }
      return NextResponse.json(body, { status: 401, headers: { "Cache-Control": "no-store" } })
    }
    const loginUrl = new URL(loginRedirectUrl(pathname, denial), req.url)
    return NextResponse.redirect(loginUrl)
  }

  // Only inject auth headers for API routes.
  //
  // R25 Phase 5: the alert-rule engine endpoints
  // (`/api/v1/alert-rules`, `/api/v1/alert-rules/:id`,
  // `/api/v1/alert-rules/test`, `/api/v1/alert-rules/:id/backtest`) and
  // the body-search params on `/api/v1/logs/events` are matched here by
  // the `/api/v1/` prefix — there is no per-route allowlist, so the
  // operator HMAC header is injected for them automatically, same as
  // every other versioned API path.
  const isApiRoute = pathname.startsWith("/api/v1/") || pathname.startsWith("/api/")

  // GR-14F: fail closed for sessions with no tenant claim. API calls get a
  // structured 403; page navigations land on the /unprovisioned holding page.
  // An unprovisioned identity can no longer reach buildOperatorHeader below.
  if (identity.unprovisioned) {
    if (isApiRoute) {
      return NextResponse.json(
        {
          error: "account_not_provisioned",
          message:
            "Your account has no tenant assigned. Ask an administrator to set the agentum_tenant_id metadata for your user in Zitadel, then sign out and back in.",
        },
        { status: 403, headers: { "Cache-Control": "no-store" } },
      )
    }
    if (pathname !== "/unprovisioned") {
      return NextResponse.redirect(new URL("/unprovisioned", req.url))
    }
    return NextResponse.next()
  }

  if (!isApiRoute) {
    const res = NextResponse.next()
    attachLastPathCookie(req, res)
    return res
  }

  const headers = new Headers(req.headers)

  const operatorSecret = process.env.AGENTUM_OPERATOR_SECRET
  if (!operatorSecret || operatorSecret.length !== 64 || !/^[0-9a-f]{64}$/i.test(operatorSecret)) {
    console.error("[proxy] AGENTUM_OPERATOR_SECRET is not set, wrong length, or contains non-hex characters (need exactly 64 hex chars)")
    return new NextResponse("Internal Server Error: operator secret not configured", { status: 500 })
  }

  // G2: for a platform operator (superadmin / support) who has switched into
  // another tenant via the shell's tenant switcher, sign the HMAC with the
  // selected acting-tenant instead of the home tenant. The backend's G1
  // super-admin short-circuit authorizes the action and resolves resources
  // within that tenant; audit rows naturally carry the acting-tenant. For any
  // non-platform role this returns null, so they stay pinned to their home
  // tenant — the cookie can never escalate a regular operator cross-tenant.
  const actingTenant = resolveActingTenant(req, identity.role)
  const effectiveTenantId = actingTenant ?? identity.tenant_id

  try {
    // UNCHANGED: same HMAC payload format the Rust backend verifies
    const operatorHeader = await buildOperatorHeader(
      identity.email,
      identity.role,
      effectiveTenantId,
      operatorSecret,
    )
    headers.set("X-Agentum-Operator", operatorHeader)
    headers.set("X-Requested-With", "XMLHttpRequest")
    if (effectiveTenantId) {
      headers.set("X-Tenant-ID", effectiveTenantId)
    }
    // RBAC-03d (GR-45) / Task K: forward the Zitadel token so the backend
    // verifies it (JWKS signature, issuer allowlist, audience, expiry), checks
    // its email against the HMAC payload and backs any platform role with the
    // project-roles claim. Present only for OIDC sessions; omitted (never
    // empty) for the Credentials path. The API rejects (401) a forwarded token
    // that does not verify — it never silently falls back to HMAC-only.
    //
    // `AGENTUM_FORWARD_OIDC_TOKEN=false` (chart: frontend.forwardOidcTokenToApi)
    // turns the forward off for installs whose API cannot reach/verify the
    // IdP; OIDC sessions are then authorised like password sessions (HMAC
    // plus the F-34 DB role-grant clamp). Default: forward. The token value is
    // never logged.
    //
    // A client-sent X-Agentum-Oidc-Token is ALWAYS dropped first: only the
    // token from the server-side session may ever reach the API.
    headers.delete("X-Agentum-Oidc-Token")
    if (identity.oidcToken && process.env.AGENTUM_FORWARD_OIDC_TOKEN !== "false") {
      headers.set("X-Agentum-Oidc-Token", identity.oidcToken)
    }
  } catch (err) {
    console.error("[proxy] AGENTUM_OPERATOR_SECRET is invalid:", (err as Error).message)
    return new NextResponse("Internal Server Error: operator secret is malformed", { status: 500 })
  }

  return NextResponse.next({ request: { headers } })
}

export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"],
}

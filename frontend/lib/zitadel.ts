/**
 * Zitadel Management API client — server-side only.
 *
 * Uses Zitadel Management API v1 for user CRUD and project role assignments.
 * All calls authenticate with ZITADEL_SERVICE_ACCOUNT_TOKEN (a Personal Access
 * Token issued to a service account with IAM_OWNER or PROJECT_OWNER rights).
 *
 * Used by /api/auth/users and /api/operator-mgmt routes.
 * Requires ZITADEL_ISSUER + ZITADEL_SERVICE_ACCOUNT_TOKEN to be set.
 *
 * Required env vars (server-side only — never NEXT_PUBLIC_):
 *   ZITADEL_ISSUER              External Zitadel URL — must match JWT iss claim (e.g. http://localhost:8080)
 *   ZITADEL_INTERNAL_URL        Docker-only: container-internal URL (e.g. http://zitadel:8080).
 *                               When set, TCP connections go here; Host header still uses ZITADEL_ISSUER.
 *   ZITADEL_SERVICE_ACCOUNT_TOKEN  Personal Access Token with management rights
 *   ZITADEL_PROJECT_ID          Project ID of the agentum-dashboard project
 *
 * Docker note: ZITADEL_ISSUER=http://localhost:8080 (external URL, matches token iss claims)
 * but inside Docker localhost doesn't resolve to Zitadel. Set ZITADEL_INTERNAL_URL=http://zitadel:8080
 * so TCP connections go to the container while Host: localhost satisfies domain validation.
 * We use Node's built-in http module (not fetch) so the Host header can be overridden.
 */

import type { IncomingMessage } from "http"
import type { DashboardRole } from "@/lib/types"

const SYSTEM_TENANT_ID = "00000000-0000-0000-0000-000000000001"
// Includes `"tenantauditor"` (read-only cross-workspace audit role) and the
// RBAC-03c platform-plane roles `"auditor"` / `"support"`. Used here as an
// allowlist for the `agentum_role` metadata value on the credentials path.
// Must stay in sync with `auth.ts` ROLE_HIERARCHY; this copy governs the
// credentials-provider path that reads roles from Zitadel metadata rather than
// the OIDC project-roles claim.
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

/** Public shape returned by /api/auth/users (matches DashboardUser in lib/auth.ts) */
export interface ZitadelPublicUser {
  user_id: string
  email: string
  full_name: string
  role: DashboardRole
  is_active: boolean
  tenant_id: string
  /**
   * GR-14F: only set by `getZitadelUser`. `true` when the `agentum_tenant_id`
   * metadata key existed; `false` when `tenant_id` is the display fallback
   * (SYSTEM_TENANT_ID) coerced for an unprovisioned user.
   */
  tenant_provisioned?: boolean
  created_at?: string
  last_login?: string
}

// ── HTTP client (Host-header-aware) ──────────────────────────────────────────

interface FetchLike {
  ok: boolean
  status: number
  json(): Promise<unknown>
  text(): Promise<string>
}

/**
 * HTTP request via Node's `http` module so we can set Host: localhost explicitly.
 *
 * When ZITADEL_ISSUER is a Docker hostname (e.g. http://zitadel:8080), the TCP
 * connection goes to that hostname, but we send Host: localhost so Zitadel's
 * instance resolver sees the expected ExternalDomain.
 *
 * Native fetch forbids overriding the Host header per the Fetch spec, so we
 * use http.request instead.
 */
async function zitadelRequest(
  path: string,
  method: "GET" | "POST" | "PUT" | "DELETE" = "GET",
  body?: unknown,
  /** Override the bearer token (defaults to ZITADEL_SERVICE_ACCOUNT_TOKEN). */
  authToken?: string,
): Promise<FetchLike> {
  const http = await import("http")
  // ZITADEL_ISSUER is the external URL (e.g. http://localhost:8080) — used for the
  // Host header so Zitadel's domain validation passes.
  // ZITADEL_INTERNAL_URL (Docker only) is the container-internal URL (e.g. http://zitadel:8080)
  // used for the actual TCP connection. Falls back to ZITADEL_ISSUER for non-Docker deploys
  // where localhost:8080 IS the Zitadel address.
  const issuerRaw = (process.env.ZITADEL_ISSUER ?? "http://localhost:8080").replace(/\/$/, "")
  const connectRaw = (process.env.ZITADEL_INTERNAL_URL ?? issuerRaw).replace(/\/$/, "")
  const issuerUrl = new URL(issuerRaw)
  const connectUrl = new URL(connectRaw)
  const token = authToken ?? process.env.ZITADEL_SERVICE_ACCOUNT_TOKEN ?? ""

  const bodyStr = body !== undefined ? JSON.stringify(body) : undefined

  const headers: Record<string, string> = {
    // Send Host matching ZITADEL_EXTERNALDOMAIN so Zitadel's instance resolver accepts
    // the request regardless of which network hostname we actually connected to.
    Host: issuerUrl.hostname,
    Authorization: `Bearer ${token}`,
    "Content-Type": "application/json",
  }
  if (bodyStr !== undefined) {
    headers["Content-Length"] = String(Buffer.byteLength(bodyStr))
  }

  return new Promise((resolve, reject) => {
    const req = http.default.request(
      {
        hostname: connectUrl.hostname,
        port: parseInt(connectUrl.port || "8080", 10),
        path,
        method,
        headers,
      },
      (res: IncomingMessage) => {
        let data = ""
        res.on("data", (chunk: Buffer) => { data += chunk.toString() })
        res.on("end", () => {
          const status = res.statusCode ?? 0
          const ok = status >= 200 && status < 300
          resolve({
            ok,
            status,
            json: () => {
              try { return Promise.resolve(JSON.parse(data)) }
              catch { return Promise.reject(new Error(`Invalid JSON: ${data.substring(0, 100)}`)) }
            },
            text: () => Promise.resolve(data),
          })
        })
      },
    )
    req.on("error", reject)
    if (bodyStr !== undefined) req.write(bodyStr)
    req.end()
  })
}

// ── Helpers ───────────────────────────────────────────────────────────────────

function projectId(): string {
  return process.env.ZITADEL_PROJECT_ID ?? ""
}


/** Throw a descriptive error from a failed Zitadel response. */
async function throwOnError(res: FetchLike, context: string): Promise<void> {
  if (!res.ok) {
    let detail = ""
    try {
      const body = await res.json() as { message?: string }
      detail = body?.message ?? ""
    } catch {
      detail = await res.text().catch(() => "")
    }
    throw new Error(`Zitadel ${context} failed (${res.status})${detail ? `: ${detail}` : ""}`)
  }
}

// ── User grants (application roles) ──────────────────────────────────────────
//
// User Grants ≠ Project Members.
// - User Grant: assigns application roles (superadmin/admin/operator/viewer) to a user.
//   These roles appear in the OIDC token as urn:zitadel:iam:org:project:roles.
// - Project Member: gives a user management rights over the project itself (PROJECT_OWNER etc).
//
// We exclusively use User Grants for role assignment.
//
// NOTE: POST /management/v1/usergrants/_search returns 404 in Zitadel v2.57.0.
// Workaround: persist agentum_role and agentum_grant_id as user metadata on every
// grant write. fetchGrantMap() reads these in parallel across all users.

/**
 * Fetch role map by reading agentum_role metadata for a list of user IDs in parallel.
 * Returns a Map<userId, DashboardRole>.
 */
async function fetchGrantMap(userIds: string[]): Promise<Map<string, DashboardRole>> {
  if (userIds.length === 0) return new Map()

  const entries = await Promise.all(
    userIds.map(async (userId) => {
      const role = await getUserMetadata(userId, "agentum_role")
      return [userId, role] as [string, string | null]
    }),
  )

  const map = new Map<string, DashboardRole>()
  for (const [userId, role] of entries) {
    if (role && ROLE_HIERARCHY.includes(role as DashboardRole)) {
      map.set(userId, role as DashboardRole)
    }
  }
  return map
}

/**
 * Fetch tenant map by reading agentum_tenant_id metadata for a list of user IDs in parallel.
 * Returns a Map<userId, tenantId>. Users without tenant metadata are omitted.
 */
async function fetchTenantMap(userIds: string[]): Promise<Map<string, string>> {
  if (userIds.length === 0) return new Map()

  const entries = await Promise.all(
    userIds.map(async (userId) => {
      const tenantId = await getUserMetadata(userId, "agentum_tenant_id")
      return [userId, tenantId] as [string, string | null]
    }),
  )

  const map = new Map<string, string>()
  for (const [userId, tenantId] of entries) {
    if (tenantId) map.set(userId, tenantId)
  }
  return map
}

/**
 * Fetch last login map by reading agentum_last_login metadata for a list of user IDs in parallel.
 * Returns a Map<userId, ISO date string>.
 */
async function fetchLastLoginMap(userIds: string[]): Promise<Map<string, string>> {
  if (userIds.length === 0) return new Map()

  const entries = await Promise.all(
    userIds.map(async (userId) => {
      const val = await getUserMetadata(userId, "agentum_last_login")
      return [userId, val] as [string, string | null]
    }),
  )

  const map = new Map<string, string>()
  for (const [userId, val] of entries) {
    if (val) map.set(userId, val)
  }
  return map
}

// ── User Action Log (stored in Zitadel user metadata) ─────────────────────────

export interface UserActionEntry {
  ts: string
  actor: string       // email of who performed the action
  action: "user_created" | "role_changed" | "deactivated" | "reactivated" | "password_reset" | "login"
  detail?: string     // e.g. "viewer → admin"
}

/** Hydrated action entry with target user context — returned by fetchAllUserActions. */
export type UserActionWithTarget = UserActionEntry & { target_user_id: string; target_email: string }

const USER_ACTIONS_KEY = "agentum_user_actions"
// R<token-size-fix>: this log lives in Zitadel user metadata, which Zitadel
// embeds (base64, as the `urn:zitadel:iam:user:metadata` claim) into BOTH
// the ID token and the access token on every login/refresh — it is not just
// an app-side cache. At 100 entries this measured ~3.5KB of claim alone per
// token on a live instance, a major contributor (with JWT-typed access
// tokens, since fixed) to the NextAuth session cookie exceeding Node's 16KB
// header limit (431 Request Header Fields Too Large). Kept small so the
// worst case stays a small fraction of the token, not a dominant share of
// it. Lower this further before raising it back up.
const MAX_ACTION_ENTRIES = 10

/**
 * Append a user action entry to the target user's metadata log.
 * Keeps only the most recent MAX_ACTION_ENTRIES entries.
 */
export async function appendUserAction(
  targetUserId: string,
  entry: Omit<UserActionEntry, "ts">,
): Promise<void> {
  let existing: UserActionEntry[] = []
  try {
    const raw = await getUserMetadata(targetUserId, USER_ACTIONS_KEY)
    if (raw) existing = JSON.parse(raw)
  } catch { /* start fresh */ }

  const full: UserActionEntry = { ts: new Date().toISOString(), ...entry }
  existing.push(full)
  if (existing.length > MAX_ACTION_ENTRIES) {
    existing = existing.slice(-MAX_ACTION_ENTRIES)
  }

  await setUserMetadata(targetUserId, USER_ACTIONS_KEY, JSON.stringify(existing))
}

/**
 * Fetch user action logs for all given user IDs in parallel.
 * Returns a flat array sorted by timestamp descending (most recent first).
 */
export async function fetchAllUserActions(
  userIds: string[],
  userEmailMap: Map<string, string>,
): Promise<UserActionWithTarget[]> {
  if (userIds.length === 0) return []

  const all = await Promise.all(
    userIds.map(async (userId) => {
      const raw = await getUserMetadata(userId, USER_ACTIONS_KEY)
      if (!raw) return []
      try {
        const entries = JSON.parse(raw) as UserActionEntry[]
        return entries.map(e => ({
          ...e,
          target_user_id: userId,
          target_email: userEmailMap.get(userId) ?? userId,
        }))
      } catch { return [] }
    }),
  )

  return all.flat().sort((a, b) => b.ts.localeCompare(a.ts))
}

/**
 * Find the user grant ID for a given userId.
 * Reads from agentum_grant_id metadata — avoids the broken /usergrants/_search endpoint.
 */
async function findGrantId(userId: string): Promise<string | null> {
  return getUserMetadata(userId, "agentum_grant_id")
}

/**
 * Find an existing user grant for the configured project by querying the per-user
 * grants endpoint. This is a fallback when agentum_grant_id metadata is missing or
 * stale, preventing duplicate grant creation.
 *
 * Uses GET /management/v1/users/{userId}/grants (not the broken /usergrants/_search).
 * Returns the grant ID if found, null otherwise.
 */
async function findGrantByProject(userId: string): Promise<string | null> {
  const pid = projectId()
  if (!pid) return null

  const res = await zitadelRequest(`/management/v1/users/${userId}/grants`)
  if (!res.ok) return null

  try {
    const data = await res.json() as {
      result?: Array<{ id: string; projectId?: string; roleKeys?: string[] }>
    }
    const grant = (data.result ?? []).find((g) => g.projectId === pid)
    return grant?.id ?? null
  } catch {
    return null
  }
}

/** Assign a user grant (project role) to a user. Creates or replaces. */
async function grantRole(userId: string, role: DashboardRole): Promise<void> {
  const pid = projectId()
  if (!pid) return

  // First, try to find the grant ID from cached metadata.
  let existingGrantId = await findGrantId(userId)

  // If metadata is missing or stale, fall back to querying the per-user grants
  // endpoint. This prevents duplicate grants when metadata has been cleared.
  if (!existingGrantId) {
    existingGrantId = await findGrantByProject(userId)
    if (existingGrantId) {
      // Re-cache the discovered grant ID so future calls are fast again.
      await setUserMetadata(userId, "agentum_grant_id", existingGrantId).catch(() => {})
    }
  }

  if (existingGrantId) {
    const res = await zitadelRequest(
      `/management/v1/users/${userId}/grants/${existingGrantId}`,
      "PUT",
      { roleKeys: [role] },
    )
    await throwOnError(res, "updateGrant")
  } else {
    const res = await zitadelRequest(`/management/v1/users/${userId}/grants`, "POST", {
      projectId: pid,
      roleKeys: [role],
    })
    await throwOnError(res, "createGrant")
    const created = await res.json() as { userGrantId?: string }
    const grantId = created.userGrantId
    if (grantId) {
      // Cache the grant ID in metadata for future updates (best-effort, non-critical).
      await setUserMetadata(userId, "agentum_grant_id", grantId)
    }
  }

  // Always persist role in metadata so fetchGrantMap() can read it in O(n) parallel.
  await setUserMetadata(userId, "agentum_role", role)
}

// ── User metadata ─────────────────────────────────────────────────────────────

async function getUserMetadata(userId: string, key: string): Promise<string | null> {
  const res = await zitadelRequest(`/management/v1/users/${userId}/metadata/${key}`)
  if (!res.ok) return null

  const data = await res.json() as { metadata?: { value?: string } }
  const encoded = data.metadata?.value
  if (!encoded) return null

  try {
    return Buffer.from(encoded, "base64").toString("utf8")
  } catch {
    return null
  }
}

export async function setUserMetadata(userId: string, key: string, value: string): Promise<void> {
  const encoded = Buffer.from(value, "utf8").toString("base64")
  const res = await zitadelRequest(`/management/v1/users/${userId}/metadata/${key}`, "POST", { value: encoded })
  await throwOnError(res, `setMetadata(${key})`)
}

// ── Public API ────────────────────────────────────────────────────────────────

/**
 * Verify username + password against Zitadel using the v2beta Session API.
 * Creates a transient session with both user and password checks, reads the
 * resulting userId/loginName, then deletes the session (best-effort cleanup).
 *
 * Returns { userId, userEmail } on success, null on any failure.
 */
export async function verifyZitadelCredentials(
  email: string,
  password: string,
): Promise<{ userId: string; userEmail: string } | null> {
  // Single call: create session with both user + password checks
  const createRes = await zitadelRequest("/v2beta/sessions", "POST", {
    checks: {
      user: { loginName: email },
      password: { password },
    },
  })

  if (!createRes.ok) {
    const errBody = await createRes.text().catch(() => "")
    console.error(`[zitadel] verifyCredentials POST failed (${createRes.status}):`, errBody.substring(0, 200))
    return null
  }

  const createData = await createRes.json() as { sessionId?: string; sessionToken?: string }
  const sessionId = createData.sessionId
  const sessionToken = createData.sessionToken
  if (!sessionId || !sessionToken) {
    console.error("[zitadel] verifyCredentials: missing sessionId or sessionToken in POST response")
    return null
  }

  // Get session details for userId — must use the session token, not the service account token.
  // The /v2beta/sessions endpoint is Session API (not Management API) and requires the
  // session-specific bearer token returned by the POST.
  const sessionRes = await zitadelRequest(`/v2beta/sessions/${sessionId}`, "GET", undefined, sessionToken)

  // Clean up session async (best-effort)
  zitadelRequest(`/v2beta/sessions/${sessionId}`, "DELETE", undefined, sessionToken).catch(() => {})

  if (!sessionRes.ok) {
    const errBody = await sessionRes.text().catch(() => "")
    console.error(`[zitadel] verifyCredentials GET session failed (${sessionRes.status}):`, errBody.substring(0, 200))
    return null
  }

  const sd = await sessionRes.json() as {
    session?: { factors?: { user?: { id?: string; loginName?: string } } }
  }
  const userId = sd.session?.factors?.user?.id ?? ""
  const userEmail = sd.session?.factors?.user?.loginName ?? email

  if (!userId) return null
  return { userId, userEmail }
}

/**
 * List human users in the Zitadel instance with their Agentum roles and tenant IDs.
 *
 * @param filterTenantId — When provided, only return users belonging to that tenant.
 *   Pass undefined (or omit) to return all users (superadmin only).
 */
export async function listZitadelUsers(filterTenantId?: string): Promise<ZitadelPublicUser[]> {
  const res = await zitadelRequest("/management/v1/users/_search", "POST", {
    pageSize: 500,
    queries: [{ typeQuery: { type: "TYPE_HUMAN" } }],
  })
  await throwOnError(res, "listUsers")

  const data = await res.json() as { result?: ZRawUser[] }
  const rawUsers = data.result ?? []

  const userIds = rawUsers.map((u) => u.id)

  // Fetch role, tenant, and last-login metadata in parallel.
  const [grantMap, tenantMap, lastLoginMap] = await Promise.all([
    fetchGrantMap(userIds),
    fetchTenantMap(userIds),
    fetchLastLoginMap(userIds),
  ])

  const mapped: ZitadelPublicUser[] = rawUsers.map((u) => ({
    user_id: u.id,
    email: extractEmail(u.human?.email),
    full_name: u.human?.profile?.displayName ?? `${u.human?.profile?.firstName ?? ""} ${u.human?.profile?.lastName ?? ""}`.trim(),
    role: grantMap.get(u.id) ?? "viewer",
    is_active: isActiveState(u.state),
    tenant_id: tenantMap.get(u.id) ?? SYSTEM_TENANT_ID,
    created_at: u.details?.creationDate,
    last_login: lastLoginMap.get(u.id),
  }))

  if (!filterTenantId) return mapped
  return mapped.filter((u) => u.tenant_id === filterTenantId)
}

/**
 * Create a human user in Zitadel with project role and tenant metadata.
 * Throws if email already exists.
 */
export async function createZitadelUser(
  fullName: string,
  email: string,
  password: string,
  role: DashboardRole,
  tenantId: string,
): Promise<ZitadelPublicUser> {
  const parts = fullName.trim().split(/\s+/)
  const firstName = parts[0]
  const lastName = parts.slice(1).join(" ") || parts[0]

  const res = await zitadelRequest("/management/v1/users/human", "POST", {
    userName: email,
    profile: { firstName, lastName, displayName: fullName },
    email: { email, isEmailVerified: true },
    // Use initialPassword (not password) so the user starts in USER_STATE_ACTIVE.
    // Sending `password` leaves users in USER_STATE_INITIAL in Zitadel v2.57.0.
    initialPassword: password,
    passwordChangeRequired: false,
  })

  if (res.status === 409) {
    throw new Error("A user with this email already exists")
  }
  // Zitadel returns 400 for password policy violations with a human-readable message.
  // Surface these directly so callers can return a 400 (not a 502) to the browser.
  if (res.status === 400) {
    const errBody = await res.json() as { message?: string }
    // Strip Zitadel internal error ID suffix like " (COMMA-XyZ)" for a cleaner user message.
    const raw = errBody.message ?? "Password does not meet policy requirements"
    throw new Error(`PasswordPolicy: ${raw.replace(/\s*\([A-Z]+-[A-Za-z0-9]+\)\s*$/, "")}`)
  }
  await throwOnError(res, "createUser")

  const created = await res.json() as { userId: string }
  const userId = created.userId

  // Store Agentum tenant ID as base64 metadata
  await setUserMetadata(userId, "agentum_tenant_id", tenantId)

  // Assign project role via user grant
  await grantRole(userId, role)

  return { user_id: userId, email, full_name: fullName, role, is_active: true, tenant_id: tenantId }
}

/** Update a user's project role, active status, or display name. */
export async function updateZitadelUserRole(
  userId: string,
  updates: { role?: DashboardRole; is_active?: boolean; full_name?: string },
): Promise<void> {
  if (updates.role !== undefined) {
    await grantRole(userId, updates.role)
  }

  if (updates.is_active === false) {
    await deactivateZitadelUser(userId)
  } else if (updates.is_active === true) {
    await reactivateZitadelUser(userId)
  }

  if (updates.full_name !== undefined) {
    const parts = updates.full_name.trim().split(/\s+/)
    const firstName = parts[0]
    const lastName = parts.slice(1).join(" ") || parts[0]

    const res = await zitadelRequest(`/management/v1/users/${userId}/profile`, "PUT", {
      firstName,
      lastName,
      displayName: updates.full_name,
    })
    await throwOnError(res, "updateProfile")
  }
}

/** Delete a Zitadel user permanently. Used for rollback on partial failures. */
export async function deleteZitadelUser(userId: string): Promise<void> {
  const res = await zitadelRequest(`/management/v1/users/${userId}`, "DELETE")
  await throwOnError(res, "deleteUser")
}

/** Deactivate a Zitadel user (reversible soft-delete). */
export async function deactivateZitadelUser(userId: string): Promise<void> {
  // POST /management/v1/users/{id}/deactivate returns 404 in Zitadel v2.57.0.
  // Use the v2beta endpoint which works correctly.
  const res = await zitadelRequest(`/v2beta/users/${userId}/deactivate`, "POST")
  await throwOnError(res, "deactivateUser")
}

/** Reactivate a previously deactivated Zitadel user. */
export async function reactivateZitadelUser(userId: string): Promise<void> {
  // POST /management/v1/users/{id}/reactivate returns 404 in Zitadel v2.57.0.
  // Use the v2beta endpoint which works correctly.
  const res = await zitadelRequest(`/v2beta/users/${userId}/reactivate`, "POST")
  await throwOnError(res, "reactivateUser")
}

/**
 * Admin password reset — sets a new password without requiring the old one.
 * For self-service password change, users go through the Zitadel account portal.
 */
export async function resetZitadelPassword(userId: string, newPassword: string): Promise<void> {
  const res = await zitadelRequest(`/management/v1/users/${userId}/password`, "POST", {
    password: newPassword,
    noChangeRequired: true,
  })
  if (res.status === 400) {
    const errBody = await res.json() as { message?: string }
    const raw = errBody.message ?? "Password does not meet policy requirements"
    throw new Error(`PasswordPolicy: ${raw.replace(/\s*\([A-Z]+-[A-Za-z0-9]+\)\s*$/, "")}`)
  }
  await throwOnError(res, "resetPassword")
}

/**
 * Get a single Zitadel user with their tenant_id (includes metadata fetch).
 * Slower than listZitadelUsers — use only when full metadata is needed.
 */
export async function getZitadelUser(userId: string): Promise<ZitadelPublicUser | null> {
  const res = await zitadelRequest(`/management/v1/users/${userId}`)
  if (res.status === 404) return null
  await throwOnError(res, "getUser")

  const data = await res.json() as { user: ZRawUser }
  const u = data.user

  const [grantMap, rawTenantId, lastLogin] = await Promise.all([
    fetchGrantMap([u.id]),
    getUserMetadata(userId, "agentum_tenant_id"),
    getUserMetadata(userId, "agentum_last_login"),
  ])

  return {
    user_id: u.id,
    email: extractEmail(u.human?.email),
    full_name: u.human?.profile?.displayName ?? `${u.human?.profile?.firstName ?? ""} ${u.human?.profile?.lastName ?? ""}`.trim(),
    role: grantMap.get(u.id) ?? "viewer",
    is_active: isActiveState(u.state),
    // GR-14F: keep the display fallback for existing callers (e.g.
    // app/api/auth/users/[id]/route.ts depends on a valid-UUID tenant_id),
    // but expose provenance so auth.ts can distinguish explicit-system-tenant
    // from coerced/unprovisioned.
    tenant_id: rawTenantId ?? SYSTEM_TENANT_ID,
    tenant_provisioned: rawTenantId != null,
    created_at: u.details?.creationDate,
    last_login: lastLogin ?? undefined,
  }
}

/**
 * Find a Zitadel user ID by email address.
 * Uses the loginName search query which matches on email/username.
 * Returns the userId string or null if not found.
 */
export async function findZitadelUserByEmail(email: string): Promise<string | null> {
  const res = await zitadelRequest("/management/v1/users/_search", "POST", {
    pageSize: 1,
    queries: [{ loginNameQuery: { loginName: email, method: "TEXT_QUERY_METHOD_EQUALS" } }],
  })
  if (!res.ok) return null

  const data = await res.json() as { result?: ZRawUser[] }
  const users = data.result ?? []
  return users.length > 0 ? users[0].id : null
}

// ── Internal types & helpers ──────────────────────────────────────────────────

interface ZRawUser {
  id: string
  state: string
  details?: {
    creationDate?: string
    changeDate?: string
  }
  human?: {
    // Zitadel Management API v1 nests profile + email under human.profile / human.email
    profile?: {
      firstName?: string
      lastName?: string
      displayName?: string
    }
    // Zitadel v2 returns email as {email, isEmailVerified} object, not a plain string.
    email?: { email?: string; isEmailVerified?: boolean } | string
  }
}

/**
 * Extract a plain email string from Zitadel's email field.
 * Zitadel v2 returns `human.email` as `{email: string, isEmailVerified: bool}`, not a string.
 */
function extractEmail(field: { email?: string; isEmailVerified?: boolean } | string | undefined): string {
  if (!field) return ""
  if (typeof field === "string") return field
  return field.email ?? ""
}

/**
 * Whether a Zitadel user state counts as "active".
 * USER_STATE_ACTIVE (2) and USER_STATE_INITIAL (6, password-change-required) are both active.
 */
function isActiveState(state: string | undefined): boolean {
  return state === "USER_STATE_ACTIVE" || state === "USER_STATE_INITIAL"
}

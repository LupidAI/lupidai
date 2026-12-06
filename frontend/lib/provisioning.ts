/**
 * Fail-closed tenant resolution for console sessions (GR-14F).
 *
 * A session with no tenant claim must NEVER silently become a system-tenant
 * operator. The only exception is the dev-only escape hatch env var below,
 * which restores the pre-GR-14F coercion for local dev with an unprovisioned
 * bootstrap Zitadel admin. Default OFF.
 *
 * Keep this module dependency-free: it is imported by `proxy.ts` (edge
 * middleware bundle) and by `auth.ts` (Node). Do not import `lib/types.ts`
 * or anything else into it.
 */

/** System tenant UUID — matches SYSTEM_TENANT_ID_STR in the Rust core, lib/types.ts:754, auth.ts:19. */
export const SYSTEM_TENANT_ID = "00000000-0000-0000-0000-000000000001"

/** Dev-only escape hatch. Read at call time so tests can stub per-case. */
export function devAllowSystemTenantFallback(): boolean {
  return process.env.LUPID_DEV_ALLOW_SYSTEM_TENANT_FALLBACK === "true"
}

export interface ResolvedTenant {
  tenant_id: string
  unprovisioned: boolean
}

/**
 * Resolve a raw tenant id (undefined/null/"" when no metadata) into the
 * fail-closed session shape. `warnTag` distinguishes the auth vs proxy plane
 * in the dev-fallback warning.
 *
 * A user whose Zitadel metadata *explicitly* contains the system tenant UUID
 * (real superadmins) passes `raw` truthy → first branch → unaffected. Only
 * absent metadata triggers unprovisioned.
 */
export function resolveSessionTenant(
  raw: string | null | undefined,
  warnTag: string,
): ResolvedTenant {
  if (raw) return { tenant_id: raw, unprovisioned: false }
  if (devAllowSystemTenantFallback()) {
    console.warn(
      `[${warnTag}] LUPID_DEV_ALLOW_SYSTEM_TENANT_FALLBACK=true — coercing unprovisioned identity to the system tenant. Dev-only escape hatch; never enable in production.`,
    )
    return { tenant_id: SYSTEM_TENANT_ID, unprovisioned: false }
  }
  return { tenant_id: "", unprovisioned: true }
}

/**
 * Zitadel reserved scope that makes Zitadel include the user's metadata
 * (base64-encoded values) in the ID token / userinfo as the
 * `urn:zitadel:iam:user:metadata` claim. auth.ts reads `agentum_tenant_id`
 * from that claim; without requesting this scope the claim is never emitted,
 * every OIDC sign-in resolves as unprovisioned and lands on /unprovisioned
 * (the password form is unaffected because it reads metadata via the
 * Management API instead).
 */
export const ZITADEL_USER_METADATA_SCOPE = "urn:zitadel:iam:user:metadata"

/**
 * OIDC scope string for the Zitadel provider.
 * - offline_access → refresh token
 * - project audience scope → project role claims in the token
 * - user metadata scope → tenant id claim (see above)
 */
export function zitadelOidcScope(projectId: string | undefined): string {
  return [
    "openid",
    "profile",
    "email",
    "offline_access",
    `urn:zitadel:iam:org:project:id:${projectId ?? ""}:aud`,
    ZITADEL_USER_METADATA_SCOPE,
  ].join(" ")
}

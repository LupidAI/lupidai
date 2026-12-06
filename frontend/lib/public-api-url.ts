/**
 * M3 — public (host-reachable) base URL of the central Rust API.
 *
 * Rendered as `--gateway` in the copy-paste install commands for the shield
 * daemon / per-app wrapper (`EnrollDeviceSheet`) and the agentum-pdp engine
 * (`AddEngineSheet`). Those binaries call `/api/v1/launcher/enroll`,
 * `/api/v1/device/enroll`, `/api/v1/policies/...` etc. DIRECTLY on the API
 * with an API key — the dashboard origin (BFF) does not serve those for
 * API-key clients, so this must NEVER fall back to `window.location.origin`.
 *
 * Source: `NEXT_PUBLIC_AGENTUM_PUBLIC_API_URL`. It is a NEXT_PUBLIC_* var, so
 * Next.js inlines it into the client bundle at BUILD time — the reference
 * below must stay the literal `process.env.NEXT_PUBLIC_AGENTUM_PUBLIC_API_URL`
 * (optional chaining / destructuring defeats the inlining). In Docker it has
 * to be a build arg (see `frontend/Dockerfile`).
 *
 * `NEXT_PUBLIC_API_BASE` is deliberately NOT consulted: docker-compose sets it
 * to the dashboard origin (`http://localhost:3000`), so it is not a reliable
 * API URL.
 *
 * Unset / invalid → an obviously-fake placeholder the operator must edit.
 */
export const PUBLIC_API_URL_PLACEHOLDER = "https://<your-agentum-api-host>:7071"

export function resolvePublicApiUrl(raw: string | undefined): string {
  const v = raw?.trim()
  if (!v || !/^https?:\/\//i.test(v)) return PUBLIC_API_URL_PLACEHOLDER
  // The CLIs append `/api/v1/...` themselves — strip a trailing slash or an
  // accidental `/api/v1` suffix so we never render `/api/v1/api/v1/...`.
  return v.replace(/\/+$/, "").replace(/\/api\/v1$/, "")
}

export function publicApiUrl(): string {
  return resolvePublicApiUrl(process.env.NEXT_PUBLIC_AGENTUM_PUBLIC_API_URL)
}

/** True when no public API URL is configured and the placeholder is shown. */
export function isPublicApiUrlPlaceholder(url: string): boolean {
  return url === PUBLIC_API_URL_PLACEHOLDER
}

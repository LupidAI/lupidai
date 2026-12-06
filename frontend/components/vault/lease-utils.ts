/**
 * Shared helpers for credential-lease display.
 *
 * A lease issued as non-expiring carries a fixed far-future `expires_at`
 * sentinel (year 9999) from the backend (`agentum_vault::non_expiring_sentinel`),
 * so the same expiry/eviction/resolution checks treat it as perpetually live.
 * The UI detects that sentinel here and renders "Never expires" instead of a
 * nonsensical year-9999 timestamp or a near-empty TTL countdown.
 */
export function isNonExpiringLease(expiresAt: string | null | undefined): boolean {
  if (!expiresAt) return false
  const d = new Date(expiresAt)
  return !Number.isNaN(d.getTime()) && d.getUTCFullYear() >= 9999
}

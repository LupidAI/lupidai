/**
 * N26 — classify `POST /revisions/:id/approve` failures that concern the
 * tenant APPROVAL KEY. The backend emits either the legacy message
 * (`no_active_approval_key: tenant <id>; provision via S2-A05`, from
 * `approval_error_to_response`) or the newer code `approval_key_missing`;
 * the transport layer (`fetchWithTimeout`) surfaces whichever `error` /
 * `message` string was sent, so both are substring-matched.
 */
export function isApprovalKeyMissingError(message: string | null | undefined): boolean {
  if (!message) return false
  const m = message.toLowerCase()
  return (
    m.includes("approval_key_missing") ||
    m.includes("no_active_approval_key") ||
    m.includes("no active approval key")
  )
}

export const APPROVAL_KEY_MISSING_COPY =
  "This tenant has no active approval key, so revisions cannot be signed yet."

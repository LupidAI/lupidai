/**
 * W2P-T6 — approval (revision-signing) key fetch helpers.
 *
 * `GET /tenants/:id/approval-keys/current` answers 404
 * (`no_active_approval_key`) when the tenant has no active key. That is the
 * expected "Approval key missing" state, not a failure. The old call sites
 * swallowed EVERY error with `.catch(() => null)`, so a 403 or 500 also read
 * as "missing", which is a wrong answer about a security control.
 *
 * Note the browser still logs a network line for any 404 response; JS can't
 * suppress that. Admin surfaces therefore read the always-200 list endpoint
 * (`hasActiveApprovalKey`) and only call `/current` once a key is known to
 * exist (or when the list is not available to the caller).
 */

import { api } from "@/lib/api"
import { isApiStatus } from "@/lib/errors"
import type { ApprovalKey, CurrentApprovalKey } from "@/lib/types"

/** The active key's public side, or `null` when the tenant has none (404). Other errors throw. */
export async function fetchCurrentApprovalKeyOrNull(
  tenantId: string,
): Promise<CurrentApprovalKey | null> {
  try {
    return await api.approvalKeys.current(tenantId)
  } catch (err) {
    if (isApiStatus(err, 404)) return null
    throw err
  }
}

/** Same notion of "active" as the backend's `get_active_for_tenant`. */
export function hasActiveApprovalKey(keys: readonly ApprovalKey[] | undefined): boolean {
  return (keys ?? []).some((k) => k.status === "active")
}

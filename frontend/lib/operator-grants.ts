/**
 * N28 — after Team › "Add User" provisions a Zitadel login, grant the chosen
 * tenant role in the Rust RBAC authority (`role_grants`) so the new operator
 * has EFFECTIVE actions, not just a login.
 *
 * Backend contract (being added by the backend agent):
 *   `POST /api/v1/tenant/operators/grants` `{ email, role }`
 * `role` is the console role vocabulary (`admin` / `operator` / `viewer`);
 * the backend maps it onto the tenant-plane `Role` enum
 * (`operators.rs::tenant_grant_role`).
 *
 * The grant is a SECOND step after the Zitadel user exists. If it fails
 * (route not deployed yet, 403, …) the Zitadel user is still created, so the
 * outcome is surfaced to the operator verbatim rather than rolled back.
 * Pure orchestration — the HTTP call is injected so it is unit-testable.
 */

export type GrantableRole = "admin" | "operator" | "viewer"

export interface OperatorGrantRequest {
  email: string
  role: GrantableRole
}

export interface OperatorGrantResponse {
  email?: string
  role?: string
  granted?: boolean
  [k: string]: unknown
}

export type GrantAfterProvisionOutcome =
  | { status: "granted"; response: OperatorGrantResponse | undefined }
  | { status: "failed"; message: string; notDeployed: boolean }

/** Heuristic: a 404/405 on the grants route means the backend doesn't ship it yet. */
export function looksLikeMissingRoute(message: string): boolean {
  return /not found|404|405|method not allowed/i.test(message)
}

/**
 * Run the grant step and classify the result for the UI.
 * Never throws — the caller already has a created Zitadel user to report.
 */
export async function grantRoleAfterProvision(
  req: OperatorGrantRequest,
  grant: (req: OperatorGrantRequest) => Promise<OperatorGrantResponse | undefined>,
): Promise<GrantAfterProvisionOutcome> {
  try {
    const response = await grant(req)
    return { status: "granted", response }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err)
    return { status: "failed", message, notDeployed: looksLikeMissingRoute(message) }
  }
}

/** Operator-facing copy for a failed grant step. */
export function grantFailureMessage(email: string, outcome: Extract<GrantAfterProvisionOutcome, { status: "failed" }>): string {
  const base = `${email} was created in Zitadel, but the tenant role grant failed`
  return outcome.notDeployed
    ? `${base}: the API has no POST /tenant/operators/grants route yet (${outcome.message}). Grant the role once the backend ships it.`
    : `${base}: ${outcome.message}`
}

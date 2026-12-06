/**
 * Foundation B (Wave 0) — the canonical shape + detector for a two-person
 * (Segregation-of-Duties) change that the backend QUEUED instead of applying.
 *
 * Critical-settings / posture / capability / DLP / policy / MCP-grant writes
 * return HTTP 202 with `{ outcome: "queued_awaiting_approval", revision_id }`
 * (or the same envelope nested under `revision`), meaning the change is NOT
 * live until a DIFFERENT operator approves the revision. Consumers MUST render
 * `<QueuedForApprovalBanner>` on this outcome and NEVER a "Saved" success —
 * per the north-star: "every critical change is 2-person + audited + visibly
 * queued." This is the generic version of the per-endpoint narrowers that were
 * copied across settings / policies / capability-manager / edit-agent-sheet /
 * vault; new surfaces (P0-6 SoD editor, SURF-4, SEC-3) consume this.
 */
export type ProposalOutcome = "applied_live" | "queued_awaiting_approval";

/**
 * Returns the queued revision id when `result` is a 202 queued envelope — in
 * either the flat `{ outcome, revision_id }` or the nested
 * `{ revision: { outcome, revision_id } }` shape the API returns — else `null`.
 */
export function queuedRevisionId(result: unknown): string | null {
  if (result == null || typeof result !== "object") return null;
  const r = result as Record<string, unknown>;
  const nested =
    r.revision && typeof r.revision === "object"
      ? (r.revision as Record<string, unknown>)
      : null;
  const outcome = (r.outcome ?? nested?.outcome) as string | undefined;
  const revisionId = (r.revision_id ?? nested?.revision_id) as
    | string
    | undefined;
  return outcome === "queued_awaiting_approval" &&
    typeof revisionId === "string" &&
    revisionId.length > 0
    ? revisionId
    : null;
}

/** `true` iff the write was queued for a second approver (i.e. NOT applied). */
export function isQueuedForApproval(result: unknown): boolean {
  return queuedRevisionId(result) !== null;
}

/**
 * H3 — provenance of the self-approval switch (Task H2
 * `allow_self_approve_low_risk_shell_source`). Never "pinned": a seeded value
 * can always be changed, through approval.
 */
export function selfApprovalSourceNote(data: import("./types").TenantSettingsRecord | undefined): string {
  const approval =
    data?.allow_self_approve_low_risk_shell_change_requires_approval === false
      ? "Changes apply directly (no carrier agent for approval yet)."
      : "Changing it needs a second approver."
  switch (data?.allow_self_approve_low_risk_shell_source) {
    case "deployment_seed":
      return "Set at install (seeded by deployment) — you can change it with approval."
    case "operator":
      return `Changed by an operator. ${approval}`
    case "default":
      return `Default (off). ${approval}`
    default:
      return approval
  }
}


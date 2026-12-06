/**
 * N25 — client-side knowledge of "did I propose this revision?".
 *
 * `Revision.submitted_by` is the submitter's ACTOR PSEUDONYM (a per-operator
 * UUID from `actor_pseudonyms`), and nothing on the wire today maps the
 * signed-in operator to their pseudonym (`/whoami` has none). The server
 * enforces segregation of duties (SoD) regardless; this module only exists
 * so the UI can disable "Sign & approve" for the proposer UP FRONT, with an
 * inline reason, instead of letting them sign first and fail after.
 *
 * How the client learns its own pseudonym(s), per signed-in email:
 *   - from a SoD rejection — the backend message is
 *     `segregation_of_duties_violation: submitter=<id> approver=<id>`; the
 *     `approver` IS the caller ({@link learnPseudonymFromSodError});
 *   - from any revision row the operator is known to have submitted
 *     ({@link rememberMyPseudonym}), e.g. a console-proposed revision.
 *
 * Persisted in `localStorage` (per browser) — a convenience, never an
 * authority. Every access is try/catch'd; with storage unavailable the
 * helpers degrade to "unknown" and the server check still applies.
 *
 * Backend follow-up that would make this exact: expose the caller's
 * pseudonym on `/whoami` (or `proposed_by_me: bool` on `RevisionWire`).
 */

const STORAGE_PREFIX = "agentum:revisions:my-pseudonyms:"
const UUID_RE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i

function key(email: string): string {
  return `${STORAGE_PREFIX}${email.trim().toLowerCase()}`
}

function read(email: string): string[] {
  if (!email || typeof window === "undefined") return []
  try {
    const raw = window.localStorage.getItem(key(email))
    const parsed: unknown = raw ? JSON.parse(raw) : []
    return Array.isArray(parsed) ? parsed.filter((v): v is string => typeof v === "string") : []
  } catch {
    return []
  }
}

function write(email: string, ids: string[]): void {
  if (!email || typeof window === "undefined") return
  try {
    window.localStorage.setItem(key(email), JSON.stringify([...new Set(ids)].slice(-8)))
  } catch {
    /* storage unavailable — degrade to unknown */
  }
}

/** Pseudonym ids this browser has learned belong to `email`. */
export function myPseudonyms(email: string): string[] {
  return read(email)
}

/** Record that `pseudonymId` is `email`'s actor pseudonym. */
export function rememberMyPseudonym(email: string, pseudonymId: string): void {
  if (!pseudonymId) return
  write(email, [...read(email), pseudonymId])
}

/**
 * True when `submittedBy` is a pseudonym this browser knows belongs to the
 * signed-in operator. `false` also means "unknown" — never "not mine".
 */
export function isMyPseudonym(email: string | null | undefined, submittedBy: string | null | undefined): boolean {
  if (!email || !submittedBy) return false
  return read(email).includes(submittedBy)
}

/**
 * Parse `approver=<uuid>` out of a backend SoD rejection and remember it as
 * the caller's pseudonym. Returns the learned id, or null when the message
 * is not a SoD violation.
 */
export function learnPseudonymFromSodError(email: string | null | undefined, message: string): string | null {
  if (!email || !/segregation/i.test(message)) return null
  const m = /approver=([^\s,;]+)/i.exec(message)
  const id = m?.[1]
  if (!id || !UUID_RE.test(id)) return null
  rememberMyPseudonym(email, id)
  return id
}

/** True for a backend SoD rejection message. */
export function isSodError(message: string): boolean {
  return /segregation/i.test(message)
}

/** Copy shown to the proposer in place of the approve action. */
export const PROPOSER_BLOCKED_REASON =
  "You proposed this revision; a different approver is required (separation of duties)."

/**
 * Who can approve, phrased from the project's approval threshold role
 * (`approval_threshold_role`, e.g. `"Admin"`). Falls back to a generic
 * sentence when the project does not carry one.
 */
export function whoCanApprove(thresholdRole: string | null | undefined): string {
  const role = thresholdRole?.trim()
  return role
    ? `Any other operator holding ${role} (or higher) on this project can sign it.`
    : "Any other operator with approve rights on this project can sign it."
}

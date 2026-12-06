/**
 * U2 (R-5) — plain-language one-liners for revision list rows and counters.
 * Pure functions, no React.
 */
import type { Revision } from "@/lib/types"
import { summarySentence } from "@/components/revisions/cedar-semantic-summary"

const ACCESS_PHRASE: Record<string, string> = {
  widens: "widens access",
  narrows: "narrows access",
  mixed: "widens and narrows access",
  no_effect: "no change to access",
  unknown: "could not be analysed — review the text",
}

/**
 * Summary line for a list row. U3 (R-5): a Cedar change with the server's
 * semantic diff reads as what it does ("Adds 2 commands for sre-agent-device:
 * journalctl (Low), …", agent names from `names`); older wires without it
 * fall back to the access direction. Posture switches return null
 * (`PostureChangeLine` covers them), as do revisions with no direction.
 */
export function revisionSummaryLine(
  r: Pick<Revision, "posture_change" | "access_change" | "semantic">,
  names: Record<string, string> = {},
): string | null {
  if (r.posture_change) return null
  if (r.semantic) {
    const sentence = summarySentence(r.semantic, names)
      .replace(/^This change /, "")
      .replace(/\.$/, "")
    return sentence.charAt(0).toUpperCase() + sentence.slice(1)
  }
  if (!r.access_change) return null
  return `Policy change · ${ACCESS_PHRASE[r.access_change] ?? r.access_change}`
}

/** "1 rule widens …" / "3 rules widen …" — the Changes panel warning. */
export function widenNote(count: number): string {
  return count === 1
    ? "1 rule widens the policy scope — review carefully before signing."
    : `${count} rules widen the policy scope — review carefully before signing.`
}

/**
 * R95-7 — validation for values compiled into a Cedar `like` pattern.
 *
 * Cedar `like` supports exactly one wildcard, `*` (any run of characters),
 * and the escape `\*` for a literal star. It is NOT a regex: a pattern such
 * as `/repos/(.*)/[a-z]+$` is matched literally and therefore matches
 * nothing real — a forbid built from it silently blocks nothing. Reject
 * regex metacharacters up front instead.
 */

const REGEX_META = /[()[\]{}+?^$|]/

export const CEDAR_LIKE_HINT = "Cedar like supports only * — not regex."

/** Returns an inline error message, or `null` when the pattern is valid. */
export function cedarLikeError(value: string): string | null {
  if (!value) return null
  const meta = value.match(REGEX_META)
  if (meta) {
    return `"${meta[0]}" is a regex character. ${CEDAR_LIKE_HINT} Use * for "anything", e.g. /repos/*/pulls.`
  }
  // A backslash is only meaningful as the `\*` escape.
  for (let i = 0; i < value.length; i++) {
    if (value[i] === "\\") {
      if (value[i + 1] === "*") {
        i++
        continue
      }
      return `Backslash is only allowed as \\* (a literal star). ${CEDAR_LIKE_HINT}`
    }
  }
  return null
}

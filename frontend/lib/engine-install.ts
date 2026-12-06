/**
 * R06/R08/R10 (issues #5, #8, #10) — the ONE copy-paste command that onboards
 * an endpoint device, built from the project enrolment token alone.
 *
 * Token wire form (mirrors `agentum_core::enrol_token` in Rust):
 *   `lpe1.<base64url-no-pad(gateway_url)>.<key>`
 * The gateway segment is only a dialling hint; central authenticates `<key>`
 * and resolves tenant / workspace / project from it server-side. No IDs and
 * no shared secrets ever appear in the command.
 *
 * Command (central serves `scripts/engine-install.sh` at /engine/install.sh):
 *   curl -fsSL <gateway>/engine/install.sh | sudo sh -s -- --token '<lpe1…>'
 * For a plain-http lab central the installer requires `--insecure-http`.
 */

const LPE1_PREFIX = "lpe1."

function base64UrlEncode(s: string): string {
  const bytes = new TextEncoder().encode(s)
  let bin = ""
  for (const b of bytes) bin += String.fromCharCode(b)
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
}

function base64UrlDecode(s: string): string | null {
  try {
    const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4))
    const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad)
    const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0))
    return new TextDecoder().decode(bytes)
  } catch {
    return null
  }
}

/** Build `lpe1.<b64(gateway)>.<key>` (trailing `/` on the gateway trimmed). */
export function encodeEnrolToken(gatewayUrl: string, key: string): string {
  const gw = gatewayUrl.trim().replace(/\/+$/, "")
  return `${LPE1_PREFIX}${base64UrlEncode(gw)}.${key}`
}

/** The gateway an lpe1 token names, or `null` for a bare / malformed key. */
export function enrolTokenGateway(token: string): string | null {
  if (!token.startsWith(LPE1_PREFIX)) return null
  const rest = token.slice(LPE1_PREFIX.length)
  const dot = rest.indexOf(".")
  if (dot <= 0 || dot === rest.length - 1) return null
  const gw = base64UrlDecode(rest.slice(0, dot))
  if (!gw || !/^https?:\/\/\S+$/i.test(gw)) return null
  return gw.replace(/\/+$/, "")
}

/**
 * The token to show: the server's `token` when present (central knows its
 * `AGENTUM_PUBLIC_API_URL`), else one built from the console's public API
 * URL + the raw key.
 */
export function resolveEnrolToken(
  serverToken: string | null | undefined,
  plaintextKey: string,
  consoleGateway: string,
): string {
  if (serverToken && enrolTokenGateway(serverToken)) return serverToken
  return encodeEnrolToken(consoleGateway, plaintextKey)
}

/** Single-quote for POSIX sh (the token alphabet never needs it, but be safe). */
function shQuote(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`
}

/** The one-command install for a Linux host. */
export function engineInstallCommand(token: string): string {
  const gw = enrolTokenGateway(token) ?? "<central>"
  const insecure = gw.toLowerCase().startsWith("http://") ? " --insecure-http" : ""
  return `curl -fsSL ${gw}/engine/install.sh | sudo sh -s -- --token ${shQuote(token)}${insecure}`
}

/** Upgrade an installed engine in place (no token needed). */
export const ENGINE_UPGRADE_COMMAND = "sudo agentum-shield upgrade"

/** Remove everything (rules, unit, files); `--purge` also drops state. */
export const ENGINE_UNINSTALL_COMMAND =
  "sudo /usr/local/share/agentum/install-shield.sh --uninstall"

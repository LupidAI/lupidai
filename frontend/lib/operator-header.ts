import crypto from "crypto"

/**
 * Build the X-Agentum-Operator header for server-to-server calls to the Rust backend.
 *
 * Format: `<email>|<role>|<tenant_id>|<window>.<hmac_hex>`
 *
 * - window   = floor(now / 300s) — 5-minute rolling window (matches Rust backend)
 * - hmac_hex = HMAC-SHA256 over the payload using the hex-encoded operator secret
 *
 * NOTE: This Node.js implementation (crypto module) is for Route Handlers only.
 * proxy.ts uses a separate Web Crypto (crypto.subtle) version for Edge runtime compatibility.
 */
export function buildOperatorHeader(email: string, role: string, tenantId: string): string {
  const secret = process.env.AGENTUM_OPERATOR_SECRET ?? ""
  const window = Math.floor(Date.now() / 1000 / 300)
  const payload = `${email}|${role}|${tenantId}|${window}`
  const keyBytes = Buffer.from(secret, "hex")
  const mac = crypto.createHmac("sha256", keyBytes).update(payload).digest("hex")
  return `${payload}.${mac}`
}

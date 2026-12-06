/**
 * Signed-identity signer (VG-14) — the SDK side of R22's `X-Agentum-Identity-Sig`
 * zero-trust identity attestation.
 *
 * # Why this exists
 *
 * R22 (`crates/agentum-pdp/src/proxy.rs`) already ships the VERIFY side: with
 * `PDP_REQUIRE_SIGNED_IDENTITY=1`, every proxied request must carry a valid
 * `X-Agentum-Identity-Sig` header — an HMAC-SHA256 (hex) over a FROZEN canonical
 * claims string keyed by `AGENTUM_SERVICE_SECRET_HEX` — else it is rejected
 * fail-CLOSED (401). Without this SDK-side signer that mode is unusable: a
 * co-located process could spoof any `customer_id` via a raw curl to the
 * loopback port. This module produces the signature the SDK's R22 header-inject
 * sites attach.
 *
 * # Canonical format — FROZEN v1 (byte-for-byte parity with Rust)
 *
 * `canonical_identity_claims` (`proxy.rs:337-359`) serializes the claims in a
 * FIXED order with a domain-separation prefix and newline-joined `key=value`
 * lines. Absent headers contribute an EMPTY value (the line is always present);
 * `dimensions` is the RAW `x-agentum-dimensions` header string VERBATIM (never
 * re-serialized), so the signer and verifier never disagree on map ordering:
 *
 * ```text
 * agentum-identity-v1
 * session_id=<x-agentum-session-id>
 * user_id=<x-agentum-user-id>
 * user_tier=<x-agentum-user-tier>
 * customer_id=<x-agentum-customer-id>
 * end_user_id=<x-agentum-end-user-id>
 * dimensions=<x-agentum-dimensions verbatim>
 * ```
 *
 * No trailing newline. Any drift here (order / newline / empty-value /
 * dimensions raw-vs-reserialized) means a 401 storm — the golden fixture in
 * `identity-signer.test.ts` and the R22 live-verify are the binding contract.
 * A v2 would require an explicit domain-separation prefix bump — do NOT add or
 * reorder fields under the v1 prefix.
 *
 * # Edge-runtime contract
 *
 * This file is reachable from `index.ts`, so it MUST NOT statically import any
 * `node:*` module (would break Cloudflare Workers / Vercel Edge / browser
 * bundles at module load). `node:crypto` is acquired SYNCHRONOUSLY via an
 * `eval`-scoped `require` (mirrors `pii/pii-key-fingerprint.ts::sha256Hex` and
 * `instrumentation/context.ts::tryAcquireRequire`). Synchronous acquisition is
 * deliberate: the R22 header-inject sites are sync-hot, so an `await import`
 * would not fit. On a runtime that cannot resolve `node:crypto` the signer
 * returns `null` and the request is forwarded UNSIGNED (R22 only enforces the
 * signature when `PDP_REQUIRE_SIGNED_IDENTITY` is on, so an unsigned request on
 * the default posture is still governed).
 */

/** The outbound header carrying the hex HMAC. Canonical casing; R22 reads it
 *  case-insensitively (`IDENTITY_SIG_HEADER` = `x-agentum-identity-sig`). */
export const IDENTITY_SIG_HEADER = "X-Agentum-Identity-Sig";

/** Domain-separation prefix — FROZEN v1. Never change without a v2 bump. */
const CANONICAL_PREFIX = "agentum-identity-v1";

/**
 * Case-insensitive single-header reader. Each interceptor supplies its own
 * (undici's flat-array / record representation, node:http's record) so this
 * module never depends on a specific header shape. Returns `undefined` when the
 * header is absent.
 */
export type IdentityHeaderReader = (name: string) => string | undefined;

/**
 * Build the FROZEN v1 canonical claims string the HMAC is computed over. Reads
 * the six identity headers by their lowercase names (the reader must be
 * case-insensitive). An absent header contributes an empty value; the line is
 * always present. `dimensions` is the raw header string verbatim.
 */
export function buildCanonicalIdentityClaims(read: IdentityHeaderReader): string {
  const v = (name: string): string => read(name) ?? "";
  return [
    CANONICAL_PREFIX,
    `session_id=${v("x-agentum-session-id")}`,
    `user_id=${v("x-agentum-user-id")}`,
    `user_tier=${v("x-agentum-user-tier")}`,
    `customer_id=${v("x-agentum-customer-id")}`,
    `end_user_id=${v("x-agentum-end-user-id")}`,
    `dimensions=${v("x-agentum-dimensions")}`,
  ].join("\n");
}

/**
 * Synchronously acquire the local CJS `require`. A top-level
 * `import { createRequire } from "node:module"` is unresolvable in some edge
 * bundlers; `eval("typeof require ...")` sees the CJS module's own `require`
 * when present (tsup CJS output, ts-jest, plain Node CJS) and yields
 * `undefined` on ESM/edge runtimes without throwing at module load. Mirrors
 * `pii/pii-key-fingerprint.ts` and `instrumentation/context.ts`.
 */
function tryAcquireRequire(): NodeJS.Require | undefined {
  try {
    // eslint-disable-next-line no-eval
    const r = eval("typeof require === 'function' ? require : undefined");
    return r as NodeJS.Require | undefined;
  } catch {
    return undefined;
  }
}

/**
 * HMAC-SHA256 (hex) over `canonical`, keyed by the HEX-decoded `keyHex` (64 hex
 * chars → 32 raw bytes, matching Rust `config.rs::service_secret_bytes` which
 * `hex::decode`s the same env value). Returns `null` when `node:crypto` cannot
 * be resolved (edge / browser) — the caller forwards unsigned. `keyHex` is
 * assumed pre-validated by `identity-signing-secret.ts`; a malformed hex here
 * decodes to a short/empty buffer and the resulting signature simply fails R22
 * verification (fail-CLOSED at the verifier), never throws on the hot path.
 */
export function signIdentityHex(canonical: string, keyHex: string): string | null {
  const req = tryAcquireRequire();
  if (!req) return null;
  try {
    const mod = req("node:crypto") as {
      createHmac: (
        alg: string,
        key: Buffer,
      ) => { update: (data: string, enc: string) => { digest: (enc: string) => string } };
    };
    const key = Buffer.from(keyHex, "hex");
    return mod.createHmac("sha256", key).update(canonical, "utf8").digest("hex");
  } catch {
    return null;
  }
}

/**
 * Convenience: build the canonical claims from `read` and sign them. Returns the
 * hex signature, or `null` when signing is unavailable (no crypto). The FINAL
 * merged outbound headers must be passed via `read` — signing
 * `contextToProxyHeaders` output alone omits app-set `customer-id` / `user-tier`
 * / `end-user-id` and would fail R22 verification (the known VG-14 trap).
 */
export function signIdentityHeaders(
  read: IdentityHeaderReader,
  keyHex: string,
): string | null {
  return signIdentityHex(buildCanonicalIdentityClaims(read), keyHex);
}

/**
 * Signed-identity signing-secret loader + default-selection logic (VG-14).
 *
 * Resolves the HMAC key for `X-Agentum-Identity-Sig` and decides whether the
 * SDK signs identity for a given deployment. Both are pure functions over an
 * injected `env` map (mirrors `pii/secrets.ts::loadPiiSecrets`) so tests drive
 * them with a synthetic env; `init()` is the only production caller.
 *
 * # Key resolution
 *
 * Prefers the dedicated `AGENTUM_IDENTITY_SIGNING_SECRET_HEX`, falling back to
 * `AGENTUM_SERVICE_SECRET_HEX` (the same env R22's verifier keys on —
 * `config.rs::service_secret_bytes`). Both are 64 hex chars (32 bytes). A set
 * but malformed value is warned-once and treated as absent (unsigned), never
 * throws.
 *
 * # Default selection (baked, VG-14)
 *
 *   - `AGENTUM_SIGN_IDENTITY=1` forces signing ON (even on loopback).
 *   - Otherwise ON when `AGENTUM_PDP_PROXY_URL` is NON-loopback AND a key is
 *     present.
 *   - OFF on a loopback proxy (back-compat: the historical single-host posture
 *     trusts co-located claims per ADR-0011).
 *   - Enabled but no key → warn once + forward UNSIGNED (do not crash). R22
 *     ignores/strips the sig when its own verification is off, so default-ON is
 *     safe: an unsigned request against a non-enforcing R22 still succeeds.
 *
 * No `node:*` import — this file is reachable from `init.ts` only, but staying
 * edge-clean keeps the module graph uniform. `AGENTUM_PDP_PROXY_URL` loopback
 * detection uses the global `URL`.
 */

const DEDICATED_ENV = "AGENTUM_IDENTITY_SIGNING_SECRET_HEX";
const FALLBACK_ENV = "AGENTUM_SERVICE_SECRET_HEX";
const FORCE_ENV = "AGENTUM_SIGN_IDENTITY";
const REQUIRED_HEX_CHARS = 64;

const HEX_RE = /^[0-9a-fA-F]+$/;

/**
 * Load the signing key hex from the env, preferring the dedicated var over the
 * shared service secret. Returns the lowercased 64-char hex, or `null` when
 * unset/empty or malformed (with a one-time `console.warn` on malformed —
 * mirrors `pii/secrets.ts::decodeSecret`). `console.warn` is the SDK's only
 * sanctioned console use for boot-time warnings.
 */
export function loadIdentitySigningKeyHex(
  env: Record<string, string | undefined>,
): string | null {
  const dedicated = pickHex(DEDICATED_ENV, env[DEDICATED_ENV]);
  if (dedicated !== undefined) return dedicated;
  const fallback = pickHex(FALLBACK_ENV, env[FALLBACK_ENV]);
  return fallback ?? null;
}

/**
 * Validate one hex env value. `undefined`/empty → `undefined` (silently unset).
 * Wrong length or non-hex → `undefined` with a one-time warn (the operator
 * clearly intended a secret; silently dropping it would surface later as a
 * confusing verification failure).
 */
function pickHex(envName: string, raw: string | undefined): string | undefined {
  if (raw === undefined || raw === "") return undefined;
  const trimmed = raw.trim();
  if (trimmed.length !== REQUIRED_HEX_CHARS || !HEX_RE.test(trimmed)) {
    // eslint-disable-next-line no-console
    console.warn(
      `[agentum] ${envName} is set but is not 64 hex chars (32 bytes); ` +
        `treating as unset — identity signing will be UNSIGNED. Generate one ` +
        `with \`openssl rand -hex 32\` and match it to the R22 ` +
        `AGENTUM_SERVICE_SECRET_HEX.`,
    );
    return undefined;
  }
  return trimmed.toLowerCase();
}

/** Is the PDP proxy URL a loopback target? Loopback ⇒ back-compat trust ⇒ no
 *  signing by default. Non-parseable URLs are treated as NON-loopback (safer:
 *  a real remote proxy that we failed to parse should still sign). */
export function isLoopbackProxyUrl(url: string | undefined): boolean {
  if (!url) return false;
  let host: string;
  try {
    host = new URL(url).hostname.toLowerCase();
  } catch {
    return false;
  }
  // Strip IPv6 brackets if the URL parser left them (it does not, but be safe).
  const h = host.replace(/^\[|\]$/g, "");
  return h === "localhost" || h === "::1" || h.startsWith("127.");
}

export interface IdentitySigningDecision {
  /** Whether the deployment is configured to sign. When `true` but `keyHex` is
   *  `null`, signing was requested but no key is available → forward unsigned. */
  enabled: boolean;
  /** The resolved signing key hex, or `null` when absent/malformed. */
  keyHex: string | null;
}

/**
 * Decide whether — and with which key — the SDK signs identity for this
 * deployment. See the module header for the baked default-selection rules.
 * Emits a one-time warn when signing is enabled but no usable key was found.
 */
export function resolveIdentitySigning(params: {
  pdpProxyUrl: string | undefined;
  env: Record<string, string | undefined>;
  logger?: Pick<Console, "warn">;
}): IdentitySigningDecision {
  const { pdpProxyUrl, env } = params;
  const logger = params.logger ?? console;
  const keyHex = loadIdentitySigningKeyHex(env);
  const forced = isTruthy(env[FORCE_ENV]);
  const nonLoopbackProxy = pdpProxyUrl !== undefined && !isLoopbackProxyUrl(pdpProxyUrl);

  const enabled = forced || (nonLoopbackProxy && keyHex !== null);

  if (enabled && keyHex === null) {
    logger.warn(
      `[agentum] identity signing is enabled (${forced ? `${FORCE_ENV}=1` : "non-loopback PDP proxy"}) ` +
        `but no signing key is set (${DEDICATED_ENV} / ${FALLBACK_ENV}); ` +
        `requests are forwarded UNSIGNED. If R22 has PDP_REQUIRE_SIGNED_IDENTITY=1 ` +
        `they will be rejected (401).`,
    );
  }

  return { enabled, keyHex };
}

function isTruthy(v: string | undefined): boolean {
  if (v === undefined) return false;
  const s = v.trim().toLowerCase();
  return s === "1" || s === "true";
}

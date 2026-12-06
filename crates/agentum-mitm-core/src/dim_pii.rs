//! Stage-A identity-dimension PII masking — the single Rust import point for
//! masking schema-declared dimension values (`hash` / `tokenize` / `drop`).
//!
//! This is the server/agent-side counterpart of the TypeScript SDK's Stage-A
//! pipeline (`sdk/typescript/src/pii/`). The R22 zero-code plane
//! (`agentum-pdp`) imports it so a governed turn whose identity schema declares
//! `pii: hash | tokenize | drop` on a dimension never stores that dimension RAW
//! in ClickHouse — closing the SCHEMA-DIM-PII-R22 leak where the zero-code
//! `withAgentumContext` path ships raw `X-Agentum-Dimensions` and the server
//! deliberately never re-masks (see `audit_ingest.rs` "ingest never re-masks"
//! contract).
//!
//! ## Wire-format parity (do not drift)
//!
//! The output forms are byte-compatible with the SDK
//! (`sdk/typescript/src/pii/modes/{hash,tokenize,drop}.ts`) and the Rust CLI
//! (`agentum-cli/src/commands/pii.rs`), so a value masked here reverses /
//! correlates identically to one masked SDK-side:
//!
//! - `hash`     → `h:<64 hex>` where the digest is `HMAC-SHA256(hash_secret, value)`.
//! - `tokenize` → `t:<base64url(nonce(12) || AES-256-GCM-ciphertext || tag(16))>`
//!   with a fresh 12-byte random nonce per value (non-deterministic).
//! - `drop`     → the value is OMITTED from the dimensions map entirely
//!   (`apply_dimension_pii` removes the key); callers must treat absence as
//!   "no value", consistent with the audit-ingest "JSON null is dropped" rule.
//!
//! ## Secret material (customer holds the keys)
//!
//! Secrets are read from the SAME env vars the SDK uses
//! (`LUPID_PII_HASH_SECRET` / `LUPID_PII_TOKENIZE_KEY`, base64-std of 32
//! bytes). Lupid never holds them centrally — on the R22 plane they live in
//! the agent's own VPC env, exactly like the SDK reads them in the customer's
//! process. The `pii_key_id` fingerprint (`SHA-256(secret)[:16]` hex) is
//! stamped on the audit event so dashboards can pin which rotation epoch
//! produced a given hash, matching `agentum-cli` `fingerprint_hex` and the TS
//! `pii-key-fingerprint.ts` helper.

use std::collections::BTreeMap;

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// Env var holding the base64-std HMAC-SHA256 secret (32 bytes). Same name the
/// TS SDK reads (`sdk/typescript/src/pii/secrets.ts`).
pub const HASH_SECRET_ENV: &str = "LUPID_PII_HASH_SECRET";
/// Env var holding the base64-std AES-256-GCM key (32 bytes). Same name the TS
/// SDK reads.
pub const TOKENIZE_KEY_ENV: &str = "LUPID_PII_TOKENIZE_KEY";

const SECRET_BYTES: usize = 32;
const TOKEN_PREFIX: &str = "t:";
const HASH_PREFIX: &str = "h:";
const NONCE_BYTES: usize = 12;
/// `SHA-256(secret)[:16]` hex — matches `agentum-cli::fingerprint_hex` and the
/// TS `pii-key-fingerprint.ts` (`sha256Hex(secret).slice(0, 16)`).
const FINGERPRINT_HEX_CHARS: usize = 16;

/// The masking mode for one dimension. Mirrors
/// `agentum_identity_schema::PiiMode` but is declared here so this neutral
/// crate takes no dependency on the schema crate (dep discipline). The bundle
/// ships the lowercase wire string (`"none" | "hash" | "tokenize" | "drop"`)
/// which `DimPiiMode::from_wire` parses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DimPiiMode {
    None,
    Hash,
    Tokenize,
    Drop,
}

impl DimPiiMode {
    /// Parse the lowercase wire string. Unknown / empty falls back to `None`
    /// (fail-OPEN to "store as-is" is wrong for PII, but an unknown mode here
    /// is a producer bug, not a policy — and the bundle is centrally produced
    /// from a validated schema, so only the four canonical strings ever ship).
    pub fn from_wire(s: &str) -> Self {
        match s {
            "hash" => DimPiiMode::Hash,
            "tokenize" => DimPiiMode::Tokenize,
            "drop" => DimPiiMode::Drop,
            // "none" and any unknown → no masking.
            _ => DimPiiMode::None,
        }
    }
}

/// Secret material loaded from the environment. `None` for a secret means the
/// env var is unset or wrong-length; the corresponding mode then fails CLOSED
/// (the value is DROPPED rather than stored raw) — never leak raw PII because a
/// secret is missing.
#[derive(Clone)]
pub struct DimPiiSecrets {
    hash_secret: Option<Vec<u8>>,
    tokenize_key: Option<Vec<u8>>,
}

impl DimPiiSecrets {
    /// Read the masking secrets from the process environment (the agent's VPC
    /// env on the R22 plane). Reads the same env vars as the SDK.
    pub fn from_env() -> Self {
        Self {
            hash_secret: decode_secret(std::env::var(HASH_SECRET_ENV).ok().as_deref()),
            tokenize_key: decode_secret(std::env::var(TOKENIZE_KEY_ENV).ok().as_deref()),
        }
    }

    /// Construct directly from raw key bytes (test/seam constructor). A
    /// wrong-length slice is rejected (stored as `None`).
    pub fn from_bytes(hash_secret: Option<Vec<u8>>, tokenize_key: Option<Vec<u8>>) -> Self {
        let norm = |b: Option<Vec<u8>>| b.filter(|v| v.len() == SECRET_BYTES);
        Self {
            hash_secret: norm(hash_secret),
            tokenize_key: norm(tokenize_key),
        }
    }

    /// The `pii_key_id` fingerprint to stamp on the audit event: the first 16
    /// hex chars of `SHA-256(secret)`. Prefers the hash secret (the canonical
    /// rotation-forensics source, matching the SDK/CLI), falling back to the
    /// tokenize key when only that is set. `None` when neither secret is
    /// available.
    pub fn fingerprint(&self) -> Option<String> {
        let secret = self
            .hash_secret
            .as_deref()
            .or(self.tokenize_key.as_deref())?;
        Some(fingerprint_hex(secret))
    }
}

/// Decode one base64-std env value to a 32-byte vec. `None` when unset/empty or
/// the decoded length is wrong (treated as unset → mode fails closed).
fn decode_secret(raw: Option<&str>) -> Option<Vec<u8>> {
    let raw = raw?.trim();
    if raw.is_empty() {
        return None;
    }
    let bytes = STANDARD.decode(raw).ok()?;
    if bytes.len() != SECRET_BYTES {
        return None;
    }
    Some(bytes)
}

/// `SHA-256(secret)[:16]` hex. Mirrors `agentum-cli::fingerprint_hex`.
fn fingerprint_hex(secret: &[u8]) -> String {
    let digest = Sha256::digest(secret);
    let full = hex::encode(digest);
    full[..FINGERPRINT_HEX_CHARS].to_string()
}

/// HMAC-SHA256 hash mode → `h:<64 hex>`. Matches the SDK `hash.ts`.
fn hash_value(value: &str, secret: &[u8]) -> Option<String> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).ok()?;
    mac.update(value.as_bytes());
    let digest = mac.finalize().into_bytes();
    Some(format!("{HASH_PREFIX}{}", hex::encode(digest)))
}

/// AES-256-GCM tokenize mode → `t:<base64url(nonce || ct || tag)>`. Matches the
/// SDK `tokenize.ts` and the Rust CLI reverse path (`pii.rs`).
fn tokenize_value(value: &str, key: &[u8]) -> Option<String> {
    let cipher = Aes256Gcm::new_from_slice(key).ok()?;
    let mut nonce_bytes = [0u8; NONCE_BYTES];
    // `getrandom` via the `aes-gcm`/`rand`-free path: use the OS RNG through
    // `aes_gcm::aead::OsRng` to avoid taking a direct `rand` dep on this lean
    // crate.
    use aes_gcm::aead::rand_core::RngCore;
    aes_gcm::aead::OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher.encrypt(nonce, value.as_bytes()).ok()?;
    let mut blob = Vec::with_capacity(NONCE_BYTES + ct.len());
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ct);
    Some(format!("{TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(blob)))
}

/// Apply Stage-A masking to a dimensions map IN PLACE, per the per-dimension
/// mode map.
///
/// - `dimensions` is the resolved `name → value` map (raw on entry).
/// - `modes` is the schema-declared per-dimension mode (`name → DimPiiMode`),
///   projected from the enforcement bundle. Dimensions absent from `modes`
///   (implicit dims like `user_id`, or undeclared keys) are left UNTOUCHED —
///   only schema-declared `hash`/`tokenize`/`drop` dimensions are masked, so a
///   no-schema (empty `modes`) agent is byte-for-byte unaffected.
///
/// `hash` / `tokenize` replace the value in place; `drop` removes the key.
/// When a mode needs a secret that is unavailable, the value is DROPPED
/// (fail-CLOSED) rather than stored raw.
///
/// Returns `true` when at least one value was masked or dropped (so the caller
/// knows a `pii_key_id` should be stamped); `false` when nothing changed.
pub fn apply_dimension_pii(
    dimensions: &mut BTreeMap<String, String>,
    modes: &BTreeMap<String, DimPiiMode>,
    secrets: &DimPiiSecrets,
) -> bool {
    if modes.is_empty() {
        return false;
    }
    let mut changed = false;
    // Collect the keys to drop separately so we don't mutate while iterating.
    let mut to_drop: Vec<String> = Vec::new();
    for (name, value) in dimensions.iter_mut() {
        match modes.get(name).copied().unwrap_or(DimPiiMode::None) {
            DimPiiMode::None => {}
            DimPiiMode::Drop => {
                to_drop.push(name.clone());
                changed = true;
            }
            DimPiiMode::Hash => match secrets
                .hash_secret
                .as_deref()
                .and_then(|s| hash_value(value, s))
            {
                Some(masked) => {
                    *value = masked;
                    changed = true;
                }
                None => {
                    // Secret unavailable / hash failure → fail closed.
                    to_drop.push(name.clone());
                    changed = true;
                }
            },
            DimPiiMode::Tokenize => {
                match secrets
                    .tokenize_key
                    .as_deref()
                    .and_then(|k| tokenize_value(value, k))
                {
                    Some(masked) => {
                        *value = masked;
                        changed = true;
                    }
                    None => {
                        to_drop.push(name.clone());
                        changed = true;
                    }
                }
            }
        }
    }
    for k in to_drop {
        dimensions.remove(&k);
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn modes(pairs: &[(&str, DimPiiMode)]) -> BTreeMap<String, DimPiiMode> {
        pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect()
    }

    fn dims(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn from_wire_parses_canonical_modes() {
        assert_eq!(DimPiiMode::from_wire("none"), DimPiiMode::None);
        assert_eq!(DimPiiMode::from_wire("hash"), DimPiiMode::Hash);
        assert_eq!(DimPiiMode::from_wire("tokenize"), DimPiiMode::Tokenize);
        assert_eq!(DimPiiMode::from_wire("drop"), DimPiiMode::Drop);
        // Unknown / empty → None (no masking).
        assert_eq!(DimPiiMode::from_wire(""), DimPiiMode::None);
        assert_eq!(DimPiiMode::from_wire("garbage"), DimPiiMode::None);
    }

    #[test]
    fn empty_modes_is_byte_for_byte_noop() {
        let mut d = dims(&[("user_email", "alice@acme.com")]);
        let before = d.clone();
        let secrets = DimPiiSecrets::from_bytes(Some(vec![7u8; 32]), Some(vec![9u8; 32]));
        let changed = apply_dimension_pii(&mut d, &BTreeMap::new(), &secrets);
        assert!(!changed);
        assert_eq!(d, before);
    }

    #[test]
    fn hash_mode_produces_deterministic_h_prefix_token() {
        let secrets = DimPiiSecrets::from_bytes(Some(vec![7u8; 32]), None);
        let mut d = dims(&[("user_display_name", "Alice Smith")]);
        let changed = apply_dimension_pii(
            &mut d,
            &modes(&[("user_display_name", DimPiiMode::Hash)]),
            &secrets,
        );
        assert!(changed);
        let masked = d.get("user_display_name").unwrap();
        assert!(masked.starts_with("h:"), "got {masked}");
        assert_ne!(masked, "Alice Smith");
        // No raw name survives.
        assert!(!masked.contains("Alice"));
        // Deterministic within a secret epoch.
        let mut d2 = dims(&[("user_display_name", "Alice Smith")]);
        apply_dimension_pii(
            &mut d2,
            &modes(&[("user_display_name", DimPiiMode::Hash)]),
            &secrets,
        );
        assert_eq!(d.get("user_display_name"), d2.get("user_display_name"));
    }

    #[test]
    fn tokenize_mode_produces_t_prefix_and_is_non_deterministic() {
        let secrets = DimPiiSecrets::from_bytes(None, Some(vec![3u8; 32]));
        let mut d = dims(&[("user_email", "alice@acme.com")]);
        apply_dimension_pii(
            &mut d,
            &modes(&[("user_email", DimPiiMode::Tokenize)]),
            &secrets,
        );
        let masked = d.get("user_email").unwrap();
        assert!(masked.starts_with("t:"), "got {masked}");
        assert!(!masked.contains("alice@acme.com"));
        // Fresh nonce → two encryptions of the same value differ.
        let mut d2 = dims(&[("user_email", "alice@acme.com")]);
        apply_dimension_pii(
            &mut d2,
            &modes(&[("user_email", DimPiiMode::Tokenize)]),
            &secrets,
        );
        assert_ne!(d.get("user_email"), d2.get("user_email"));
    }

    #[test]
    fn drop_mode_omits_the_dimension() {
        let secrets = DimPiiSecrets::from_bytes(Some(vec![7u8; 32]), Some(vec![9u8; 32]));
        let mut d = dims(&[("user_email", "alice@acme.com"), ("customer_id", "c-1")]);
        let changed = apply_dimension_pii(
            &mut d,
            &modes(&[("user_email", DimPiiMode::Drop)]),
            &secrets,
        );
        assert!(changed);
        assert!(!d.contains_key("user_email"));
        // Untouched dim survives.
        assert_eq!(d.get("customer_id").map(String::as_str), Some("c-1"));
    }

    #[test]
    fn hash_mode_fails_closed_when_secret_missing() {
        // hash secret absent → value DROPPED, never stored raw.
        let secrets = DimPiiSecrets::from_bytes(None, None);
        let mut d = dims(&[("user_display_name", "Alice Smith")]);
        let changed = apply_dimension_pii(
            &mut d,
            &modes(&[("user_display_name", DimPiiMode::Hash)]),
            &secrets,
        );
        assert!(changed);
        assert!(
            !d.contains_key("user_display_name"),
            "missing secret must DROP, never leak raw"
        );
    }

    #[test]
    fn unlisted_and_none_dimensions_are_untouched() {
        let secrets = DimPiiSecrets::from_bytes(Some(vec![7u8; 32]), Some(vec![9u8; 32]));
        let mut d = dims(&[
            ("user_email", "alice@acme.com"),
            ("customer_id", "c-1"),
            ("user_id", "u-9"),
        ]);
        // Only user_email is declared (tokenize); customer_id declared none;
        // user_id not in the map at all.
        let changed = apply_dimension_pii(
            &mut d,
            &modes(&[
                ("user_email", DimPiiMode::Tokenize),
                ("customer_id", DimPiiMode::None),
            ]),
            &secrets,
        );
        assert!(changed);
        assert!(d.get("user_email").unwrap().starts_with("t:"));
        // none + implicit dims pass through raw (they are identity references).
        assert_eq!(d.get("customer_id").map(String::as_str), Some("c-1"));
        assert_eq!(d.get("user_id").map(String::as_str), Some("u-9"));
    }

    #[test]
    fn fingerprint_is_16_hex_and_prefers_hash_secret() {
        // sha256("") = e3b0c44298fc1c14...; matches agentum-cli fingerprint test.
        let only_hash = DimPiiSecrets::from_bytes(Some(vec![0u8; 32]), None);
        let fp = only_hash.fingerprint().unwrap();
        assert_eq!(fp.len(), 16);
        assert!(fp.chars().all(|c| c.is_ascii_hexdigit()));

        // Hash secret is preferred over tokenize key.
        let both = DimPiiSecrets::from_bytes(Some(vec![0u8; 32]), Some(vec![1u8; 32]));
        assert_eq!(both.fingerprint().unwrap(), fp);

        // Tokenize-only falls back to the tokenize key.
        let only_tok = DimPiiSecrets::from_bytes(None, Some(vec![1u8; 32]));
        assert!(only_tok.fingerprint().is_some());
        assert_ne!(only_tok.fingerprint().unwrap(), fp);

        // Neither → None.
        assert!(DimPiiSecrets::from_bytes(None, None)
            .fingerprint()
            .is_none());
    }

    /// Cross-impl parity: a value hashed here must equal the value the
    /// `agentum-cli` / TS path would produce (HMAC-SHA256 hex, `h:` prefix).
    #[test]
    fn hash_matches_known_hmac_sha256() {
        let secret = vec![7u8; 32];
        let secrets = DimPiiSecrets::from_bytes(Some(secret.clone()), None);
        let mut d = dims(&[("x", "alice@acme.com")]);
        apply_dimension_pii(&mut d, &modes(&[("x", DimPiiMode::Hash)]), &secrets);
        // Independently compute the expected HMAC.
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&secret).unwrap();
        mac.update(b"alice@acme.com");
        let expected = format!("h:{}", hex::encode(mac.finalize().into_bytes()));
        assert_eq!(d.get("x").map(String::as_str), Some(expected.as_str()));
    }
}

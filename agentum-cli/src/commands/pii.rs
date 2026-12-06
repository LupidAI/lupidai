//! `lupid pii {generate-secrets, test, validate, reverse}` — operator tooling
//! for the Spec 5 PII masking pipeline.
//!
//! Four operations, each surgical:
//!
//! - `generate-secrets`  — mint fresh 32-byte `LUPID_PII_HASH_SECRET` /
//!   `LUPID_PII_TOKENIZE_KEY` values (base64-std-encoded) and print the
//!   matching `pii_key_id` fingerprint so operators know exactly which 16-hex
//!   tag will appear in `audit_events.pii_key_id` after the secret rotates.
//!   The fingerprint algorithm mirrors the TS SDK
//!   (`sdk/typescript/src/pii/pii-key-fingerprint.ts`): `SHA-256(secret)[:16]`
//!   hex — 64 bits, enough to disambiguate rotation epochs without enabling an
//!   offline preimage search on the secret.
//!
//! - `test <pattern_id> <input>` — run a single canonical pattern from
//!   `pii-patterns/default.yaml` against an input string and exit 0 on MATCH
//!   (printing the matched substring) or 1 on NO MATCH. Useful for
//!   `lupid pii test email "user@example.com"` smoke tests in CI.
//!
//! - `validate <manifest.yaml>` — parse a manifest file and run the
//!   `agentum-manifest` validator, surfacing only the `pii:` section's issues
//!   with their canonical paths. Exits 0 when no errors are present.
//!
//! - `reverse <token>` — reverse a tokenized value (`t:<base64url>`) back to
//!   the original plaintext using `LUPID_PII_TOKENIZE_KEY` from the
//!   environment. Privileged: prints a banner warning first because this is a
//!   lawful-access workflow only, not a general-purpose decryptor.
//!
//! The Rust reverse path mirrors the TS implementation byte-for-byte
//! (`sdk/typescript/src/pii/modes/tokenize.ts`): 12-byte random nonce ||
//! AES-256-GCM ciphertext || 16-byte tag, base64url-encoded with a `t:`
//! prefix. Cross-language parity is part of Y09's CI gate.

use std::path::{Path, PathBuf};

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use clap::Subcommand;
use rand::RngCore;
use sha2::{Digest, Sha256};

use agentum_dlp::Detector;

const TOKEN_PREFIX: &str = "t:";
const NONCE_BYTES: usize = 12;
const TAG_BYTES: usize = 16;
const SECRET_BYTES: usize = 32;
const FINGERPRINT_HEX_CHARS: usize = 16;

#[derive(Debug, Subcommand)]
pub enum PiiCmd {
    /// Generate fresh PII secrets and print the matching pii_key_id fingerprint.
    GenerateSecrets {
        /// Best-effort: emit terminal control codes to wipe scrollback after
        /// printing. Use when piping the output to a secret store and you
        /// don't want the values to linger in the terminal buffer.
        #[arg(long)]
        wipe: bool,
    },
    /// Test a single built-in pattern against an input string. Exits 0 on
    /// MATCH, 1 on NO MATCH.
    Test {
        /// Pattern id from `pii-patterns/default.yaml` (e.g. `email`,
        /// `ssn_us`, `credit_card`).
        pattern_id: String,
        /// Input string to scan.
        input: String,
    },
    /// Validate the `pii:` block of a manifest YAML file. Exits 0 when no
    /// errors are present.
    Validate {
        /// Path to the manifest YAML file.
        manifest: PathBuf,
    },
    /// Reverse a tokenized value (operator-only, lawful-access workflows).
    ///
    /// Reads `LUPID_PII_TOKENIZE_KEY` from the environment (base64-std,
    /// 32-byte key after decoding). Prints the original plaintext to stdout.
    Reverse {
        /// Tokenized value in `t:<base64url>` form.
        token: String,
    },
}

pub fn run(cmd: PiiCmd) -> Result<()> {
    match cmd {
        PiiCmd::GenerateSecrets { wipe } => generate_secrets(wipe),
        PiiCmd::Test { pattern_id, input } => test_pattern(&pattern_id, &input),
        PiiCmd::Validate { manifest } => validate_manifest(&manifest),
        PiiCmd::Reverse { token } => reverse_token(&token),
    }
}

// ── generate-secrets ────────────────────────────────────────────────────────

fn generate_secrets(wipe: bool) -> Result<()> {
    let mut hash_secret = [0u8; SECRET_BYTES];
    let mut tokenize_key = [0u8; SECRET_BYTES];
    rand::thread_rng().fill_bytes(&mut hash_secret);
    rand::thread_rng().fill_bytes(&mut tokenize_key);

    let hash_b64 = STANDARD.encode(hash_secret);
    let tokenize_b64 = STANDARD.encode(tokenize_key);
    // The fingerprint is derived from the hash secret (canonical
    // rotation-forensics source). Tokenize key gets its own derivation for
    // operator reference; the SDK's runtime fingerprint is `hash` unless
    // hash is unset (matches `pii-key-fingerprint.ts`).
    let hash_fp = fingerprint_hex(&hash_secret);
    let tokenize_fp = fingerprint_hex(&tokenize_key);

    println!("# Add to your .env / Kubernetes Secret / cloud secret store:");
    println!("LUPID_PII_HASH_SECRET={hash_b64}");
    println!("LUPID_PII_TOKENIZE_KEY={tokenize_b64}");
    println!("# Expected pii_key_id in audit_events (when hash mode fires): {hash_fp}");
    println!("# Tokenize-key fingerprint (fallback id if hash secret is unset): {tokenize_fp}");

    if wipe {
        // ESC[3J wipes scrollback, ESC[H homes the cursor, ESC[2J clears the
        // visible screen. Best-effort — only honoured by xterm-style
        // terminals; harmless no-op elsewhere.
        print!("\x1B[3J\x1B[H\x1B[2J");
    }
    Ok(())
}

/// SHA-256(secret) truncated to the first 16 hex chars. Mirrors the TS
/// helper `sha256Hex(secret).slice(0, 16)`.
fn fingerprint_hex(secret: &[u8]) -> String {
    let digest = Sha256::digest(secret);
    let full = hex::encode(digest);
    full[..FINGERPRINT_HEX_CHARS].to_string()
}

// ── test ────────────────────────────────────────────────────────────────────

fn test_pattern(pattern_id: &str, input: &str) -> Result<()> {
    // `Detector::default_builtins` is the same registry the gateway + the TS
    // SDK consume; reusing it keeps the CLI's match semantics identical to
    // production. We do an existence check up-front so an unknown
    // pattern id yields a clear error rather than a silent NO MATCH.
    if !pattern_id_known(pattern_id) {
        return Err(anyhow!(
            "unknown pattern id `{pattern_id}`; see `pii-patterns/default.yaml` for the canonical list"
        ));
    }

    let detector = Detector::default_builtins();
    // `Detector::scan` runs every registered classifier; filter the report
    // down to the requested pattern id so the operator's stated intent
    // ("does email fire on this input?") is honoured precisely.
    let report = detector.scan(input);
    let matched = report
        .findings
        .iter()
        .find(|f| f.kind.snake_tag() == pattern_id)
        .map(|f| {
            let bytes = &input.as_bytes()[f.span.start..f.span.end.min(input.len())];
            String::from_utf8_lossy(bytes).into_owned()
        });

    match matched {
        Some(text) => {
            println!("MATCH: {text:?}");
            Ok(())
        }
        None => {
            println!("NO MATCH");
            std::process::exit(1);
        }
    }
}

/// The canonical 14 built-in ids (kept in sync with
/// `crates/agentum-dlp/src/detector.rs::EXPECTED_IDS`). Listed here so the
/// CLI can validate the operator's input without instantiating the full
/// regex set.
const KNOWN_PATTERN_IDS: &[&str] = &[
    "email",
    "phone_us",
    "ssn_us",
    "credit_card",
    "ip_address",
    "aws_access_key_id",
    "aws_secret_access_key",
    "github_token",
    "slack_token",
    "openai_key",
    "anthropic_key",
    "google_api_key",
    "jwt_token",
    "private_key_pem",
];

fn pattern_id_known(id: &str) -> bool {
    KNOWN_PATTERN_IDS.contains(&id)
}

// ── validate ────────────────────────────────────────────────────────────────

fn validate_manifest(path: &Path) -> Result<()> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading manifest at {}", path.display()))?;
    let manifest = agentum_manifest::parse(&raw)
        .map_err(|e| anyhow!("parse error in {}: {e}", path.display()))?;
    let issues = agentum_manifest::validate(&manifest);

    // Only surface issues whose `path` is rooted in `/spec/pii` — Y08's
    // `validate` command is scoped to PII; other issues belong to
    // `lupid revision validate`.
    let pii_issues: Vec<_> = issues
        .iter()
        .filter(|i| i.path.starts_with("/spec/pii"))
        .collect();

    let rule_count = manifest
        .spec
        .pii
        .as_ref()
        .map(|p| p.rules.len())
        .unwrap_or(0);

    let errors: Vec<_> = pii_issues
        .iter()
        .filter(|i| i.severity == agentum_manifest::Severity::Error)
        .collect();

    if errors.is_empty() {
        // Surface warnings even on the happy path so operators see them.
        for issue in pii_issues
            .iter()
            .filter(|i| i.severity == agentum_manifest::Severity::Warning)
        {
            eprintln!("WARNING: {}: {}", issue.path, issue.message);
        }
        println!("OK: {rule_count} pii rule(s) validated");
        Ok(())
    } else {
        for issue in &errors {
            eprintln!("ERROR: {}: {}", issue.path, issue.message);
        }
        std::process::exit(1);
    }
}

// ── reverse ─────────────────────────────────────────────────────────────────

fn reverse_token(token: &str) -> Result<()> {
    // Banner first — write to stderr so a piped consumer of stdout still
    // gets just the plaintext, but a human operator sees the warning
    // before output appears.
    eprintln!(
        "# WARNING: This command reveals tokenized PII. Use only for lawful-access workflows."
    );

    let key_b64 = std::env::var("LUPID_PII_TOKENIZE_KEY")
        .map_err(|_| anyhow!("LUPID_PII_TOKENIZE_KEY is not set in the environment"))?;
    let key = STANDARD
        .decode(key_b64.trim())
        .map_err(|e| anyhow!("LUPID_PII_TOKENIZE_KEY is not valid base64: {e}"))?;
    if key.len() != SECRET_BYTES {
        return Err(anyhow!(
            "LUPID_PII_TOKENIZE_KEY decodes to {} bytes; expected {SECRET_BYTES}",
            key.len()
        ));
    }

    let plaintext = reverse_token_inner(token, &key)?;
    println!("{plaintext}");
    Ok(())
}

/// Pure decryption helper — separated from `reverse_token` so the unit
/// tests can exercise the AES path without setting environment state.
fn reverse_token_inner(token: &str, key: &[u8]) -> Result<String> {
    let payload = token
        .strip_prefix(TOKEN_PREFIX)
        .ok_or_else(|| anyhow!("token missing required `{TOKEN_PREFIX}` prefix"))?;
    let blob = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|e| anyhow!("token base64 decode failed: {e}"))?;
    if blob.len() < NONCE_BYTES + TAG_BYTES {
        return Err(anyhow!(
            "token too short ({} bytes); expected at least {} (nonce + tag)",
            blob.len(),
            NONCE_BYTES + TAG_BYTES
        ));
    }

    let nonce_bytes = &blob[..NONCE_BYTES];
    let ciphertext_and_tag = &blob[NONCE_BYTES..];

    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|e| anyhow!("AES-GCM key init failed: {e}"))?;
    let nonce = Nonce::from_slice(nonce_bytes);
    let plaintext = cipher
        .decrypt(nonce, ciphertext_and_tag)
        .map_err(|_| anyhow!("token did not authenticate; wrong key or corrupted token"))?;
    String::from_utf8(plaintext).map_err(|e| anyhow!("plaintext is not valid UTF-8: {e}"))
}

// ── tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::aead::Aead;

    /// Round-trip: encrypt with the TS-compatible format, then decrypt with
    /// `reverse_token_inner`. Locks the wire shape we share with the SDK.
    fn tokenize_for_test(plaintext: &str, key: &[u8]) -> String {
        let cipher = Aes256Gcm::new_from_slice(key).expect("key");
        let mut nonce_bytes = [0u8; NONCE_BYTES];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ct = cipher
            .encrypt(nonce, plaintext.as_bytes())
            .expect("encrypt");
        let mut blob = Vec::with_capacity(NONCE_BYTES + ct.len());
        blob.extend_from_slice(&nonce_bytes);
        blob.extend_from_slice(&ct);
        format!("{TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(blob))
    }

    #[test]
    fn fingerprint_hex_is_16_chars_lowercase() {
        let fp = fingerprint_hex(b"some-secret-bytes");
        assert_eq!(fp.len(), FINGERPRINT_HEX_CHARS);
        assert!(fp
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    }

    #[test]
    fn fingerprint_hex_matches_known_sha256_truncation() {
        // sha256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
        assert_eq!(fingerprint_hex(b""), "e3b0c44298fc1c14");
    }

    #[test]
    fn reverse_token_round_trip_recovers_plaintext() {
        let key = [7u8; SECRET_BYTES];
        let token = tokenize_for_test("alice@example.com", &key);
        let recovered = reverse_token_inner(&token, &key).expect("decrypt");
        assert_eq!(recovered, "alice@example.com");
    }

    #[test]
    fn reverse_token_rejects_missing_prefix() {
        let key = [0u8; SECRET_BYTES];
        let err = reverse_token_inner("not-a-token", &key).unwrap_err();
        assert!(err.to_string().contains("prefix"), "got: {err}");
    }

    #[test]
    fn reverse_token_rejects_short_blob() {
        let key = [0u8; SECRET_BYTES];
        // Valid base64url for 4 bytes — shorter than NONCE + TAG.
        let token = format!("{TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode([1, 2, 3, 4]));
        let err = reverse_token_inner(&token, &key).unwrap_err();
        assert!(err.to_string().contains("too short"), "got: {err}");
    }

    #[test]
    fn reverse_token_rejects_wrong_key() {
        let token = tokenize_for_test("secret-value", &[1u8; SECRET_BYTES]);
        let err = reverse_token_inner(&token, &[2u8; SECRET_BYTES]).unwrap_err();
        assert!(err.to_string().contains("authenticate"), "got: {err}");
    }

    #[test]
    fn reverse_token_rejects_malformed_base64() {
        let key = [0u8; SECRET_BYTES];
        let err = reverse_token_inner("t:not!valid!base64*", &key).unwrap_err();
        assert!(err.to_string().contains("base64"), "got: {err}");
    }

    #[test]
    fn pattern_id_known_matches_canonical_list() {
        assert!(pattern_id_known("email"));
        assert!(pattern_id_known("ssn_us"));
        assert!(pattern_id_known("credit_card"));
        assert!(!pattern_id_known("nonsense"));
        // Spot-check that the CLI's list and the DLP detector agree on
        // cardinality (full ordering equality lives in the DLP unit tests).
        assert_eq!(KNOWN_PATTERN_IDS.len(), 14);
    }
}

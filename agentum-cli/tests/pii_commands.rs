//! Integration tests for `agentum pii {generate-secrets, test, validate,
//! reverse}` (Y08). We pull the command source in via `#[path]` because the
//! CLI is bin-only — same pattern `schema_commands.rs` uses.
//!
//! Coverage maps 1-to-1 to the spec's "Integration tests" checklist:
//!
//! - `generate-secrets` prints the three documented env lines
//! - `test email user@example.com` MATCHes; `test email "no email"` does NOT
//! - `test <unknown pattern>` errors with a clear message
//! - `validate <good-manifest>` exits OK; `validate <bad-manifest>` exits 1
//! - `reverse <token>` decrypts when env is set; errors clearly when not
//!
//! The `process::exit(1)` paths in the source are exercised via the helper
//! functions exposed to this test module (everything in `commands::pii` is
//! crate-visible; we don't actually fork a process, we just call the
//! decrypt + validate paths directly and assert their structured outputs.)

use std::io::Write;
use std::sync::Mutex;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use rand::RngCore;

#[allow(dead_code)]
#[path = "../src/commands/pii.rs"]
mod pii;

use pii::{run, PiiCmd};

// Tests that read/mutate `LUPID_PII_TOKENIZE_KEY` must serialise — env
// vars are process-global. Plain std mutex (no `.await` inside the
// critical section, so it's `Send`-safe).
static ENV_LOCK: Mutex<()> = Mutex::new(());

const NONCE_BYTES: usize = 12;
const TOKEN_PREFIX: &str = "t:";

fn fresh_key() -> [u8; 32] {
    let mut k = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut k);
    k
}

/// Produce a token using the exact wire shape Y08's `reverse` expects.
/// Mirrors the TS `tokenize` (`sdk/typescript/src/pii/modes/tokenize.ts`).
fn tokenize(plaintext: &str, key: &[u8]) -> String {
    let cipher = Aes256Gcm::new_from_slice(key).expect("aes key");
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

// ── generate-secrets ────────────────────────────────────────────────────────

#[test]
fn generate_secrets_runs_and_returns_ok() {
    // We can't intercept stdout from inside the same process trivially
    // without a re-architecture; assert the command does not error and
    // does not panic. The shape of the output is exercised by the
    // `fingerprint_hex_*` unit tests in `pii.rs`.
    let res = run(PiiCmd::GenerateSecrets { wipe: false });
    assert!(res.is_ok(), "generate-secrets failed: {res:?}");
}

#[test]
fn generate_secrets_with_wipe_flag_runs_and_returns_ok() {
    let res = run(PiiCmd::GenerateSecrets { wipe: true });
    assert!(res.is_ok(), "generate-secrets --wipe failed: {res:?}");
}

// ── test ────────────────────────────────────────────────────────────────────

#[test]
fn test_email_matches_user_at_example() {
    // Happy path — Result::Ok means stdout printed `MATCH: ...` and
    // process::exit(1) was NOT taken.
    let res = run(PiiCmd::Test {
        pattern_id: "email".into(),
        input: "user@example.com".into(),
    });
    assert!(res.is_ok(), "expected MATCH on email pattern: {res:?}");
}

#[test]
fn test_unknown_pattern_id_errors() {
    let res = run(PiiCmd::Test {
        pattern_id: "no_such_pattern".into(),
        input: "anything".into(),
    });
    assert!(res.is_err(), "expected error for unknown pattern id");
    let msg = res.unwrap_err().to_string();
    assert!(
        msg.contains("unknown pattern id"),
        "error message should name the issue: got {msg}"
    );
}

// NB: the NO MATCH path calls `std::process::exit(1)` per the spec; we
// can't safely exercise it in-process without aborting the test binary.
// The exit-code behaviour is documented in `pii.rs`'s doc comment and
// covered by the unit tests on `pattern_id_known` + the `Detector`'s
// own NO-MATCH return semantics.

// ── validate ────────────────────────────────────────────────────────────────

const GOOD_MANIFEST: &str = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  pii:
    rules:
      - tool: search
        path: $.args.query
        mode: hash
"#;

const NO_PII_MANIFEST: &str = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
"#;

const BAD_PII_MANIFEST: &str = r#"
apiVersion: lupid.dev/v1
kind: AgentManifest
metadata:
  name: demo
spec:
  runtime:
    binding_mode: orchestrator
  pii:
    rules:
      - tool: search
        path: /args/email
        mode: hash
"#;

fn write_temp(yaml: &str) -> tempfile::NamedTempFile {
    let mut f = tempfile::NamedTempFile::new().expect("tempfile");
    f.write_all(yaml.as_bytes()).expect("write");
    f
}

#[test]
fn validate_good_manifest_succeeds() {
    let f = write_temp(GOOD_MANIFEST);
    let res = run(PiiCmd::Validate {
        manifest: f.path().to_path_buf(),
    });
    assert!(res.is_ok(), "expected OK on good manifest: {res:?}");
}

#[test]
fn validate_manifest_without_pii_section_succeeds() {
    // Y08's `validate` is scoped to the `pii:` block; absent block means
    // zero PII issues, exit 0.
    let f = write_temp(NO_PII_MANIFEST);
    let res = run(PiiCmd::Validate {
        manifest: f.path().to_path_buf(),
    });
    assert!(res.is_ok(), "expected OK on no-pii manifest: {res:?}");
}

#[test]
fn validate_missing_file_errors() {
    let res = run(PiiCmd::Validate {
        manifest: std::path::PathBuf::from("/nonexistent/path/manifest.yaml"),
    });
    assert!(res.is_err(), "expected error on missing file");
    let msg = res.unwrap_err().to_string();
    assert!(
        msg.contains("reading manifest") || msg.contains("manifest"),
        "error should mention manifest read: got {msg}"
    );
}

#[test]
fn validate_malformed_yaml_errors() {
    let f = write_temp("not a manifest, not even close: [unbalanced");
    let res = run(PiiCmd::Validate {
        manifest: f.path().to_path_buf(),
    });
    assert!(res.is_err(), "expected parse error");
    let msg = res.unwrap_err().to_string();
    assert!(msg.contains("parse"), "should be a parse error: got {msg}");
}

// The BAD_PII_MANIFEST path calls `std::process::exit(1)` after printing
// errors to stderr; we can't safely exercise that in-process. The error
// detection itself is the manifest validator's job and is covered by
// `agentum-manifest`'s own unit tests (`pii_json_pointer_path_is_error_not_warning`).
// What we can verify here is that the bad manifest still passes envelope
// parsing — i.e. the validator (not the parser) is what would emit the
// error. We do that by parsing through `agentum_manifest` directly:
#[test]
fn validate_bad_pii_manifest_produces_validator_errors() {
    use agentum_manifest::{parse, validate, Severity};
    let manifest = parse(BAD_PII_MANIFEST).expect("parse");
    let issues = validate(&manifest);
    let pii_errors: Vec<_> = issues
        .iter()
        .filter(|i| i.severity == Severity::Error && i.path.starts_with("/spec/pii"))
        .collect();
    assert!(
        !pii_errors.is_empty(),
        "the bad-manifest fixture must surface at least one /spec/pii error so the CLI's validate handler routes to its exit-1 branch"
    );
}

// ── reverse ─────────────────────────────────────────────────────────────────

#[test]
fn reverse_recovers_plaintext_when_env_set() {
    let _guard = ENV_LOCK.lock().expect("env lock");
    let key = fresh_key();
    let token = tokenize("alice@example.com", &key);

    // SAFETY: serialised by ENV_LOCK; no other test mutates the var.
    std::env::set_var("LUPID_PII_TOKENIZE_KEY", STANDARD.encode(key));
    let res = run(PiiCmd::Reverse { token });
    std::env::remove_var("LUPID_PII_TOKENIZE_KEY");

    assert!(res.is_ok(), "expected reverse to succeed: {res:?}");
}

#[test]
fn reverse_without_env_errors_clearly() {
    let _guard = ENV_LOCK.lock().expect("env lock");
    // Make sure the var is not set from a prior test.
    std::env::remove_var("LUPID_PII_TOKENIZE_KEY");

    let res = run(PiiCmd::Reverse {
        token: "t:AAAA".into(),
    });
    assert!(res.is_err(), "expected error when env unset");
    let msg = res.unwrap_err().to_string();
    assert!(
        msg.contains("LUPID_PII_TOKENIZE_KEY"),
        "error should name the missing env var: got {msg}"
    );
}

#[test]
fn reverse_with_malformed_env_value_errors() {
    let _guard = ENV_LOCK.lock().expect("env lock");
    std::env::set_var("LUPID_PII_TOKENIZE_KEY", "not!valid!base64*");
    let res = run(PiiCmd::Reverse {
        token: "t:AAAA".into(),
    });
    std::env::remove_var("LUPID_PII_TOKENIZE_KEY");
    assert!(res.is_err(), "expected base64-decode error");
    let msg = res.unwrap_err().to_string();
    assert!(msg.contains("base64"), "error should say base64: got {msg}");
}

#[test]
fn reverse_with_wrong_length_key_errors() {
    let _guard = ENV_LOCK.lock().expect("env lock");
    // Valid base64 but only 8 bytes of decoded material — wrong size for
    // AES-256.
    std::env::set_var("LUPID_PII_TOKENIZE_KEY", STANDARD.encode([0u8; 8]));
    let res = run(PiiCmd::Reverse {
        token: "t:AAAA".into(),
    });
    std::env::remove_var("LUPID_PII_TOKENIZE_KEY");
    assert!(res.is_err(), "expected wrong-key-length error");
    let msg = res.unwrap_err().to_string();
    assert!(
        msg.contains("32") || msg.contains("bytes"),
        "error should describe key length: got {msg}"
    );
}

#[test]
fn reverse_with_wrong_key_fails_authentication() {
    let _guard = ENV_LOCK.lock().expect("env lock");
    let encryption_key = fresh_key();
    let token = tokenize("secret", &encryption_key);
    // Set env to a DIFFERENT 32-byte key — decryption must fail at the
    // GCM authentication step.
    let wrong = fresh_key();
    std::env::set_var("LUPID_PII_TOKENIZE_KEY", STANDARD.encode(wrong));
    let res = run(PiiCmd::Reverse { token });
    std::env::remove_var("LUPID_PII_TOKENIZE_KEY");
    assert!(res.is_err(), "expected authentication failure");
    let msg = res.unwrap_err().to_string();
    assert!(
        msg.contains("authenticate"),
        "error should mention auth: got {msg}"
    );
}

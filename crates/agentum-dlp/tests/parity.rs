//! Y09 — Rust side of the Rust/TS PII parity gate.
//!
//! Reads `pii-patterns/parity-tests.yaml` (the cross-language fixture
//! corpus), runs `Detector::match_named_all` against each non-shadowed
//! entry, and asserts the returned match set equals `expected_matches`.
//! The TS counterpart (Y09b — `sdk/typescript/tests/pii/parity.test.ts`)
//! reads the same YAML and asserts the same shape; CI runs both inside
//! `.github/workflows/pii-parity.yml`.
//!
//! Shadowed fixtures (where a multi-pattern run masks one regex with
//! another, e.g. `openai_key` shadows `anthropic_key`) are skipped — they
//! exist in the YAML to document the relationship for future contributors.

use agentum_dlp::Detector;
use serde::Deserialize;

const PARITY_YAML: &str = include_str!("../../../pii-patterns/parity-tests.yaml");

#[derive(Debug, Deserialize)]
struct ParityFile {
    #[allow(dead_code)]
    version: u32,
    #[allow(dead_code)]
    #[serde(default)]
    description: Option<String>,
    fixtures: Vec<Fixture>,
}

#[derive(Debug, Deserialize)]
struct Fixture {
    pattern_id: String,
    input: String,
    expected_matches: Vec<String>,
    #[serde(default)]
    shadowed_by: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    note: Option<String>,
}

fn load() -> ParityFile {
    serde_yaml::from_str(PARITY_YAML).expect("pii-patterns/parity-tests.yaml must parse")
}

#[test]
fn parity_yaml_loads_with_at_least_one_fixture_per_canonical_pattern() {
    let file = load();
    assert!(!file.fixtures.is_empty(), "no parity fixtures present");

    // Every canonical id must appear at least once in the active
    // (non-shadowed) corpus so the gate exercises the full pack.
    let canonical = [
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
    for id in canonical {
        let covered = file
            .fixtures
            .iter()
            .any(|f| f.pattern_id == id && f.shadowed_by.is_none());
        assert!(covered, "no active fixture for pattern id `{id}`");
    }
}

#[test]
fn rust_matches_parity_fixtures() {
    let file = load();
    let mut checked = 0usize;
    for f in &file.fixtures {
        if f.shadowed_by.is_some() {
            // Shadowed cases are documented but skipped — see YAML header.
            continue;
        }
        let actual = Detector::match_named_all(&f.pattern_id, &f.input);
        assert_eq!(
            actual, f.expected_matches,
            "Rust parity miss for id={} input={:?} expected={:?} actual={:?}",
            f.pattern_id, f.input, f.expected_matches, actual,
        );
        checked += 1;
    }
    assert!(checked > 0, "no non-shadowed fixtures were exercised");
}

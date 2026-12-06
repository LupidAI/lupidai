//! Fixture-driven validation tests.
//!
//! Layout:
//! ```text
//! tests/fixtures/pass/*.yaml      — must parse + validate with zero
//!                                    `Severity::Error` issues.
//! tests/fixtures/fail/*.yaml      — paired with a sibling
//! tests/fixtures/fail/*.expected.json
//!                                 — parse failure → emit a single synthetic
//!                                   issue with the parse-error code, OR
//!                                   validation runs and produces the
//!                                   expected `Severity::Error` set.
//! ```
//!
//! The expected-issue shape is `{ code: "PascalCase", severity: "Error",
//! path: "/spec/..." }` — we don't match `message` since the wording is
//! free to evolve.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use agentum_manifest::{parse, validate, ParseError, Severity, ValidationIssueCode};

#[derive(Debug, Clone, serde::Deserialize, PartialEq, Eq, Hash)]
struct ExpectedIssue {
    code: String,
    severity: String,
    path: String,
}

fn severity_as_str(s: Severity) -> &'static str {
    match s {
        Severity::Error => "Error",
        Severity::Warning => "Warning",
        Severity::Info => "Info",
    }
}

fn fixture_dir(sub: &str) -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.push("tests");
    p.push("fixtures");
    p.push(sub);
    p
}

fn collect_yaml_files(dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read_dir {dir:?}: {e}"))
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("yaml"))
        .collect();
    out.sort();
    out
}

#[test]
fn fixture_pass_cases_produce_no_errors() {
    let dir = fixture_dir("pass");
    let files = collect_yaml_files(&dir);
    assert!(!files.is_empty(), "no pass fixtures found in {dir:?}");
    for path in files {
        let yaml = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path:?}: {e}"));
        let manifest = parse(&yaml).unwrap_or_else(|e| panic!("parse failed for {path:?}: {e:?}"));
        let issues = validate(&manifest);
        let errors: Vec<_> = issues
            .iter()
            .filter(|i| i.severity == Severity::Error)
            .collect();
        assert!(errors.is_empty(), "{path:?}: unexpected errors {errors:#?}");
    }
}

#[test]
fn fixture_fail_cases_produce_expected_errors() {
    let dir = fixture_dir("fail");
    let files = collect_yaml_files(&dir);
    assert!(!files.is_empty(), "no fail fixtures found in {dir:?}");
    for path in files {
        let yaml = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path:?}: {e}"));
        let expected_path = path.with_extension("expected.json");
        let expected_raw = fs::read_to_string(&expected_path)
            .unwrap_or_else(|e| panic!("read {expected_path:?}: {e}"));
        let expected: Vec<ExpectedIssue> = serde_json::from_str(&expected_raw)
            .unwrap_or_else(|e| panic!("parse expected JSON for {expected_path:?}: {e}"));
        let expected_set: HashSet<ExpectedIssue> = expected.into_iter().collect();

        let actual_set: HashSet<ExpectedIssue> = match parse(&yaml) {
            Ok(m) => validate(&m)
                .into_iter()
                .filter(|i| i.severity == Severity::Error)
                .map(|i| ExpectedIssue {
                    code: i.code.as_str().to_string(),
                    severity: severity_as_str(i.severity).to_string(),
                    path: i.path,
                })
                .collect(),
            Err(e) => {
                let (code, path_s) = parse_error_to_code_and_path(&e);
                let mut s = HashSet::new();
                s.insert(ExpectedIssue {
                    code: code.to_string(),
                    severity: "Error".to_string(),
                    path: path_s,
                });
                s
            }
        };

        assert!(
            expected_set.is_subset(&actual_set),
            "{path:?}: missing expected issues.\n  expected: {expected_set:#?}\n  actual: {actual_set:#?}"
        );
    }
}

fn parse_error_to_code_and_path(e: &ParseError) -> (&'static str, String) {
    match e {
        ParseError::YamlSyntax(_) => (
            ValidationIssueCode::KindMissingOrWrong.as_str(),
            String::new(),
        ),
        ParseError::UnsupportedApiVersion(_) => (
            ValidationIssueCode::ApiVersionMissingOrWrong.as_str(),
            "/apiVersion".to_string(),
        ),
        ParseError::UnsupportedKind(_) => (
            ValidationIssueCode::KindMissingOrWrong.as_str(),
            "/kind".to_string(),
        ),
    }
}

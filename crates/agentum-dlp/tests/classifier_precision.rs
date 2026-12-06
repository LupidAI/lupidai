//! High-precision regression tests. Each classifier gets a positive
//! corpus (must match exactly these tokens) and a negative corpus
//! (must NOT match any of these). Keeps false-positive rate tight.

use agentum_dlp::{Detector, FindingKind};

fn finds_kinds(text: &str) -> Vec<FindingKind> {
    let d = Detector::default_builtins();
    d.scan(text).findings.into_iter().map(|f| f.kind).collect()
}

fn contains_kind(text: &str, kind: FindingKind) -> bool {
    finds_kinds(text).contains(&kind)
}

#[test]
fn email_positive() {
    for s in &[
        "contact me at alice@example.com please",
        "dotted.name+tag@sub.example.co.uk",
        "AllCaps@EXAMPLE.COM",
    ] {
        assert!(contains_kind(s, FindingKind::Email), "missed: {s}");
    }
}

#[test]
fn email_negative() {
    for s in &["not-an-email@localhost", "@@example.com", "@.com"] {
        assert!(!contains_kind(s, FindingKind::Email), "false-pos: {s}");
    }
}

#[test]
fn ssn_positive() {
    for s in &["SSN: 123-45-6789", "ssn=123456789", "tax id 123 45 6789"] {
        assert!(contains_kind(s, FindingKind::SsnUs), "missed: {s}");
    }
}

#[test]
fn ssn_rejects_invalid_areas() {
    // 000, 666, 9xx area codes are invalid SSNs.
    for s in &["SSN: 000-12-3456", "SSN: 666-12-3456", "SSN: 900-12-3456"] {
        assert!(!contains_kind(s, FindingKind::SsnUs), "false-pos: {s}");
    }
}

#[test]
fn credit_card_requires_luhn() {
    // Real Visa test number — passes Luhn.
    assert!(contains_kind(
        "card 4111-1111-1111-1111",
        FindingKind::CreditCard
    ));
    // Same 16 digits with last one bumped — fails Luhn.
    assert!(!contains_kind(
        "id 4111-1111-1111-1112",
        FindingKind::CreditCard
    ));
    // Random 16-digit run that LOOKS like a CC but fails Luhn.
    assert!(!contains_kind(
        "id 1234567890123456",
        FindingKind::CreditCard
    ));
}

#[test]
fn aws_access_key() {
    assert!(contains_kind(
        "AKIAIOSFODNN7EXAMPLE",
        FindingKind::AwsAccessKeyId
    ));
    assert!(contains_kind(
        "access_key = ASIAI44QH8DHBEXAMPLE",
        FindingKind::AwsAccessKeyId
    ));
    // Lowercase — AWS keys are SHOUTY, so this must NOT match.
    assert!(!contains_kind(
        "akiaiosfodnn7example",
        FindingKind::AwsAccessKeyId
    ));
}

#[test]
fn openai_key() {
    assert!(contains_kind(
        "OPENAI_API_KEY=sk-abc123def456ghi789jkl012mno345pq",
        FindingKind::OpenAiKey
    ));
    assert!(contains_kind(
        "use sk-proj-AAAABBBBCCCCDDDDEEEEFFFFGGGGHHHHIIIIJJJJKKKK",
        FindingKind::OpenAiKey
    ));
    // Random "sk-" prefix on unrelated text must not fire.
    assert!(!contains_kind("sk-short", FindingKind::OpenAiKey));
}

#[test]
fn anthropic_key() {
    let sample = format!("ANTHROPIC_API_KEY=sk-ant-api03-{}", "A".repeat(95));
    assert!(contains_kind(&sample, FindingKind::AnthropicKey));
}

#[test]
fn github_token() {
    for s in &[
        "ghp_0123456789abcdefghijklmnopqrstuvwxyz",
        "ghs_abcdefghijklmnopqrstuvwxyz0123456789",
        "gho_abcdefghijklmnopqrstuvwxyz0123456789",
    ] {
        assert!(contains_kind(s, FindingKind::GithubToken), "missed: {s}");
    }
}

#[test]
fn jwt_token() {
    let sample =
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMiLCJuYW1lIjoiQWxpY2UifQ.signature_part_signature";
    assert!(contains_kind(sample, FindingKind::JwtToken));
}

#[test]
fn private_key_pem_header() {
    let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...";
    assert!(contains_kind(pem, FindingKind::PrivateKeyPem));
    assert!(contains_kind(
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        FindingKind::PrivateKeyPem
    ));
}

#[test]
fn redaction_replaces_span_with_tag() {
    let d = Detector::default_builtins();
    let text = "sign in as alice@example.com please";
    let report = d.scan(text);
    let out = d.redact(text, &report);
    assert_eq!(out, "sign in as [REDACTED:EMAIL] please");
}

#[test]
fn redaction_handles_multiple_findings() {
    let d = Detector::default_builtins();
    let text = "creds: AKIAIOSFODNN7EXAMPLE / sk-abc123def456ghi789jkl012mno345pq";
    let report = d.scan(text);
    let out = d.redact(text, &report);
    assert!(out.contains("[REDACTED:AWS_ACCESS_KEY_ID]"), "got: {out}");
    assert!(out.contains("[REDACTED:OPENAI_KEY]"), "got: {out}");
    assert!(!out.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(!out.contains("sk-abc123def456ghi789jkl012mno345pq"));
}

#[test]
fn redaction_preserves_surrounding_text_byte_for_byte() {
    let d = Detector::default_builtins();
    let text = "prefix alice@example.com suffix";
    let report = d.scan(text);
    let out = d.redact(text, &report);
    assert!(out.starts_with("prefix "));
    assert!(out.ends_with(" suffix"));
}

#[test]
fn scan_report_tracks_highest_severity() {
    use agentum_dlp::Severity;
    let d = Detector::default_builtins();
    // Email = Medium, OpenAI key = Critical
    let text = "send alice@example.com and sk-abcdefghijklmnopqrstuvwxyz123456";
    let report = d.scan(text);
    assert_eq!(report.highest_severity, Severity::Critical);
}

#[test]
fn finding_hash_is_blake3_hex_of_matched_bytes() {
    let d = Detector::default_builtins();
    let text = "email: alice@example.com";
    let report = d.scan(text);
    let f = report
        .findings
        .iter()
        .find(|f| f.kind == FindingKind::Email)
        .unwrap();
    let matched = &text[f.span.start..f.span.end];
    let expected = blake3::hash(matched.as_bytes());
    let got_bytes = hex::decode(&f.hash_hex).unwrap();
    assert_eq!(got_bytes.as_slice(), expected.as_bytes());
}

#[test]
fn empty_text_produces_no_findings() {
    let d = Detector::default_builtins();
    let report = d.scan("");
    assert!(report.findings.is_empty());
}

#[test]
fn benign_prose_produces_no_findings() {
    let d = Detector::default_builtins();
    let benign = "This is some prose about the weather today. Nothing sensitive here at all.";
    let report = d.scan(benign);
    assert!(
        report.findings.is_empty(),
        "false-pos: {:?}",
        report.findings
    );
}

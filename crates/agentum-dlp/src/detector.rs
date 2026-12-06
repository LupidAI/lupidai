//! `Detector` — compose classifiers + produce a `ScanReport`.
//!
//! Hot-path contract: one pass per classifier, overlapping findings
//! kept (operator can choose to coalesce in their policy layer);
//! deduplication of identical (kind, span) tuples; deterministic
//! ordering (by span start, then by kind) so downstream diffs are
//! stable.

use std::sync::Arc;

use serde::Deserialize;

use crate::classifier::{Classifier, Finding, FindingKind, Severity, Span};

pub struct Detector {
    classifiers: Vec<Arc<dyn Classifier>>,
}

/// DLP-1 — one operator-authored DLP pattern, as carried in an enforcement
/// bundle's `dlp.custom_regex[]`. Mirrors that wire shape so callers can map
/// straight across without depending on a bundle type.
///
/// `kind` must name an existing [`FindingKind`] in its serde form (e.g.
/// `"email"`, `"phone_number"`, `"generic_high_entropy"`). Custom patterns
/// classify AS an existing kind rather than introducing new ones, because the
/// per-kind action table, severity floor and `[REDACTED:…]` tag are all keyed on
/// that closed enum. Practical consequence: an operator adding a region-specific
/// identifier (Aadhaar, PAN, GSTIN, +91 phone shapes) declares it as the closest
/// existing kind and inherits that kind's action.
#[derive(Debug, Clone)]
pub struct CustomPatternSpec {
    /// Human-readable label (used only in error messages / audit).
    pub name: String,
    /// The regex source, operator-supplied and therefore untrusted.
    pub pattern: String,
    /// Serde name of the existing [`FindingKind`] matches are classified as.
    pub kind: String,
}

/// Parse a [`FindingKind`] from its serde tag (the same spelling used in bundle
/// `dlp.per_kind` keys and `custom_regex[].kind`). Returns `None` for anything
/// unrecognised so callers can report a precise operator-facing error instead of
/// failing a whole bundle.
pub fn kind_from_tag(tag: &str) -> Option<FindingKind> {
    serde_json::from_str::<FindingKind>(&format!("\"{}\"", tag.trim())).ok()
}

impl Detector {
    pub fn new(classifiers: Vec<Arc<dyn Classifier>>) -> Self {
        Self { classifiers }
    }

    /// All built-in classifiers registered in D.1. Default entry
    /// point — operators who want to trim the set build their own.
    ///
    /// Patterns are sourced from the workspace-root YAML pack at
    /// `pii-patterns/default.yaml` (see `BUILTIN_PATTERNS_YAML`).
    /// That file is the single source of truth shared with the TS
    /// SDK (Y04) and the parity CI gate (Y09).
    pub fn default_builtins() -> Self {
        let mut built: Vec<Arc<dyn Classifier>> = Vec::with_capacity(BUILTIN_PATTERNS.len());
        for def in BUILTIN_PATTERNS.iter() {
            built.push(classifier_for(def));
        }
        Self::new(built)
    }

    /// DLP-1 — builtins PLUS operator-authored patterns.
    ///
    /// Closes the gap where a bundle's `dlp.custom_regex` entries were parsed,
    /// hashed and surfaced in the console but **never compiled into any
    /// detector**, so operator patterns silently matched nothing. This is the
    /// compile step.
    ///
    /// Contract, deliberately non-panicking (operator input is untrusted and a
    /// bad pattern must never take down the proxy):
    /// * A pattern whose regex fails to compile, whose `kind` is unknown, or
    ///   whose regex is pathologically large is **SKIPPED**, and a
    ///   human-readable reason is returned in the second tuple element.
    /// * Every accepted pattern is classified as its declared **existing**
    ///   [`FindingKind`] (the closed enum is intentional — action tables,
    ///   severity floors and redaction tags are all keyed on it), which is why
    ///   `DlpCustomRegex` carries a `kind` field.
    /// * Builtins always come first, so an operator pattern can only ADD
    ///   findings — it can never suppress a built-in detection.
    ///
    /// Returns `(detector, errors)`; callers should log `errors` so a typo is
    /// visible rather than silently reducing coverage.
    pub fn with_custom_patterns(specs: &[CustomPatternSpec]) -> (Self, Vec<String>) {
        // Regex size cap: a compiled program bigger than this is refused rather
        // than allowed to burn CPU on every scanned body on the hot path.
        const MAX_REGEX_SIZE_BYTES: usize = 64 * 1024;

        let mut built: Vec<Arc<dyn Classifier>> = Vec::with_capacity(BUILTIN_PATTERNS.len());
        for def in BUILTIN_PATTERNS.iter() {
            built.push(classifier_for(def));
        }
        let mut errors: Vec<String> = Vec::new();
        for spec in specs {
            let Some(kind) = kind_from_tag(&spec.kind) else {
                errors.push(format!(
                    "custom DLP pattern `{}` skipped: unknown kind `{}`",
                    spec.name, spec.kind
                ));
                continue;
            };
            match regex::RegexBuilder::new(&spec.pattern)
                .size_limit(MAX_REGEX_SIZE_BYTES)
                .build()
            {
                Ok(re) => built.push(Arc::new(RegexClassifier { kind, re })),
                Err(e) => errors.push(format!(
                    "custom DLP pattern `{}` skipped: invalid regex ({e})",
                    spec.name
                )),
            }
        }
        (Self::new(built), errors)
    }

    pub fn scan(&self, text: &str) -> ScanReport {
        let mut findings: Vec<Finding> = Vec::new();
        for c in &self.classifiers {
            let kind = c.kind();
            let sev = kind.default_severity();
            for span in c.scan(text) {
                if span.is_empty() {
                    continue;
                }
                let bytes = &text.as_bytes()[span.start..span.end.min(text.len())];
                findings.push(Finding {
                    kind,
                    span,
                    severity: sev,
                    hash_hex: hex(blake3::hash(bytes).as_bytes()),
                });
            }
        }
        // Deterministic order: span start ascending, then kind.
        findings.sort_by_key(|f| (f.span.start, f.kind));
        findings.dedup_by(|a, b| a.kind == b.kind && a.span == b.span);
        let highest = findings
            .iter()
            .map(|f| f.severity)
            .max()
            .unwrap_or(Severity::Low);
        ScanReport {
            findings,
            highest_severity: highest,
        }
    }

    /// Y09 parity helper — return every matched substring for one
    /// canonical pattern id (the YAML id, e.g. `email`, `openai_key`,
    /// `phone_us`) against `input`, in left-to-right order.
    ///
    /// Builds a single-classifier detector for the requested id, so
    /// shadowing between patterns does not affect the result; callers
    /// that want full-pack behaviour should use [`scan`] instead.
    ///
    /// Returns an empty Vec if the id is not present in the built-in
    /// pattern set. Used by `tests/parity.rs` and the future TS
    /// counterpart (Y09b) to assert identical match sets across
    /// language boundaries.
    pub fn match_named_all(id: &str, input: &str) -> Vec<String> {
        let Some(def) = BUILTIN_PATTERNS.iter().find(|p| p.id == id) else {
            return Vec::new();
        };
        let single = Self::new(vec![classifier_for(def)]);
        let report = single.scan(input);
        report
            .findings
            .into_iter()
            .filter_map(|f| {
                let bytes = input.as_bytes();
                let end = f.span.end.min(bytes.len());
                let start = f.span.start.min(end);
                std::str::from_utf8(&bytes[start..end])
                    .ok()
                    .map(|s| s.to_string())
            })
            .collect()
    }

    /// Apply redaction in-place. Returns the new string. Performs a
    /// single allocation proportional to the input size. Spans are
    /// assumed non-overlapping within a kind (enforced by dedup);
    /// overlapping spans ACROSS kinds are handled by replacing the
    /// widest-first and skipping shorter nested spans.
    pub fn redact(&self, text: &str, report: &ScanReport) -> String {
        crate::redact::redact_in_place(text, &report.findings)
    }

    /// Y07 — diagnostic deep-scan over a JSON detail blob, walking every
    /// string leaf and running every classifier on it. Records one
    /// `HealthFinding` per match with the JSON path of the offending
    /// field plus a masked token derived from the match (for triage).
    /// Designed for the 1% server-side sampler at `/audit/ingest` —
    /// operators can see what PII the SDK pipeline failed to mask before
    /// the central `sanitize_detail_json` defence-in-depth caught it.
    ///
    /// `raw_detail_json` must be a valid JSON document (object, array,
    /// or scalar). A parse failure yields an empty vec — the sampler
    /// path is best-effort and must never panic.
    ///
    /// `sample_token` carries a blake3-prefix + char-count token (see
    /// [`HealthFinding::sample_token`]). It contains NO raw PII (OPEN-07,
    /// `pii.md` rule 7).
    pub fn scan_for_health(&self, raw_detail_json: &str) -> Vec<HealthFinding> {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(raw_detail_json) else {
            return Vec::new();
        };
        let mut out: Vec<HealthFinding> = Vec::new();
        self.walk_health(&value, "detail", &mut out);
        out
    }

    fn walk_health(&self, value: &serde_json::Value, path: &str, out: &mut Vec<HealthFinding>) {
        match value {
            serde_json::Value::String(s) => {
                let report = self.scan(s);
                for f in report.findings {
                    let start = f.span.start.min(s.len());
                    let end = f.span.end.min(s.len());
                    // OPEN-07 — masked token instead of raw span content
                    // (`pii.md` rule 7). blake3 digest prefix (32 bits) for
                    // cross-event correlation + char count for triage; no
                    // recoverable PII stored.
                    let span = &s[start..end];
                    let digest = blake3::hash(span.as_bytes());
                    let bytes = digest.as_bytes();
                    let digest_hex = format!(
                        "{:02x}{:02x}{:02x}{:02x}",
                        bytes[0], bytes[1], bytes[2], bytes[3]
                    );
                    let char_count = span.chars().count().min(30);
                    let sample_token = format!("{digest_hex}/{char_count}c");
                    out.push(HealthFinding {
                        pattern_id: f.kind.snake_tag().to_string(),
                        field_path: path.to_string(),
                        severity: severity_str(f.severity).to_string(),
                        sample_token,
                    });
                }
            }
            serde_json::Value::Array(arr) => {
                for (i, v) in arr.iter().enumerate() {
                    let p = format!("{path}[{i}]");
                    self.walk_health(v, &p, out);
                }
            }
            serde_json::Value::Object(obj) => {
                for (k, v) in obj {
                    let p = format!("{path}.{k}");
                    self.walk_health(v, &p, out);
                }
            }
            _ => {}
        }
    }
}

/// One pattern hit observed by [`Detector::scan_for_health`]. Carries the
/// canonical pattern id (matches the YAML id in `pii-patterns/default.yaml`),
/// the JSON path inside the original detail blob, the severity string
/// (`low`/`medium`/`high`/`critical`), and a masked token in place of the
/// matched substring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthFinding {
    pub pattern_id: String,
    pub field_path: String,
    pub severity: String,
    /// Masked token: `"<8-hex-blake3-prefix>/<char_count>c"` (e.g.
    /// `"a3f8b2c1/22c"`). Contains NO raw PII (OPEN-07, `pii.md` rule 7) —
    /// the blake3 prefix allows cross-event correlation without
    /// reversibility; the char count distinguishes match lengths.
    pub sample_token: String,
}

fn severity_str(s: crate::classifier::Severity) -> &'static str {
    match s {
        crate::classifier::Severity::Low => "low",
        crate::classifier::Severity::Medium => "medium",
        crate::classifier::Severity::High => "high",
        crate::classifier::Severity::Critical => "critical",
    }
}

#[derive(Debug, Clone, Default)]
pub struct ScanReport {
    pub findings: Vec<Finding>,
    pub highest_severity: Severity,
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

// ── YAML-sourced pattern registry ───────────────────────────────────────────
//
// The 16 built-in patterns live in `pii-patterns/default.yaml` at the repo
// root. We `include_str!` it so the YAML is baked into the binary at compile
// time — there is no runtime file lookup, and a malformed YAML fails the
// build via the test `default_yaml_parses` (and panics at first call to
// `default_builtins` if somehow shipped). Both behaviours are correct: the
// YAML is a build-time invariant, not operator-tunable input.
//
// Path sensitivity: this `../../../` is hard-wired to the workspace layout
// (`crates/agentum-dlp/src/detector.rs` → repo root). If the YAML or this
// file ever moves, both `BUILTIN_PATTERNS_YAML` and the README under
// `pii-patterns/` must be updated together. The README documents the
// canonical location.

/// The raw YAML text, embedded at compile time.
pub(crate) const BUILTIN_PATTERNS_YAML: &str = include_str!("../../../pii-patterns/default.yaml");

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct PatternFile {
    #[allow(dead_code)]
    pub version: u32,
    #[allow(dead_code)]
    #[serde(default)]
    pub description: Option<String>,
    pub patterns: Vec<PatternDef>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct PatternDef {
    pub id: String,
    #[allow(dead_code)]
    pub label: String,
    pub pattern: String,
    #[allow(dead_code)]
    pub severity: Severity,
    #[allow(dead_code)]
    #[serde(default)]
    pub description: Option<String>,
}

/// Parsed once at first use. `expect` is acceptable here because a
/// malformed `default.yaml` is a build-time invariant violation — the
/// file is part of the source tree and the `default_yaml_parses` unit
/// test runs every `cargo test`. If we ever made the YAML operator-
/// tunable we would replace this with a fallible loader.
pub(crate) static BUILTIN_PATTERNS: once_cell::sync::Lazy<Vec<PatternDef>> =
    once_cell::sync::Lazy::new(|| {
        let parsed: PatternFile = serde_yaml::from_str(BUILTIN_PATTERNS_YAML)
            .expect("pii-patterns/default.yaml malformed at build time");
        parsed.patterns
    });

/// Look up a built-in pattern's regex source by id. Used by the
/// algorithmic classifiers (`SsnUsClassifier`, `CreditCardClassifier`)
/// so the YAML stays the single source of truth even for kinds that
/// have a code-side validator on top of the regex match.
pub(crate) fn pattern_source(id: &str) -> &'static str {
    BUILTIN_PATTERNS
        .iter()
        .find(|p| p.id == id)
        .map(|p| p.pattern.as_str())
        .unwrap_or_else(|| panic!("pii pattern id `{id}` not present in default.yaml"))
}

fn classifier_for(def: &PatternDef) -> Arc<dyn Classifier> {
    match def.id.as_str() {
        // Algorithmic classifiers: regex shape + code-side validator.
        "ssn_us" => Arc::new(SsnUsClassifier),
        "credit_card" => Arc::new(CreditCardClassifier),
        "generic_high_entropy" => Arc::new(HighEntropyClassifier),
        // Pure regex classifiers — map id → FindingKind.
        other => {
            let kind = kind_for_id(other);
            regex_classifier(kind, &def.pattern)
        }
    }
}

/// Map a YAML pattern id to its `FindingKind`. The ids in the YAML are
/// the wire/serde form of the enum where possible (`email`, `ip_address`,
/// `aws_access_key_id`, …) plus three legacy aliases the TS SDK will
/// also recognise (`phone_us` → PhoneNumber, `openai_key` → OpenAiKey,
/// `jwt_token` → JwtToken).
fn kind_for_id(id: &str) -> FindingKind {
    match id {
        "email" => FindingKind::Email,
        "phone_us" => FindingKind::PhoneNumber,
        "ssn_us" => FindingKind::SsnUs,
        "credit_card" => FindingKind::CreditCard,
        "ip_address" => FindingKind::IpAddress,
        "aws_access_key_id" => FindingKind::AwsAccessKeyId,
        "aws_secret_access_key" => FindingKind::AwsSecretAccessKey,
        "github_token" => FindingKind::GithubToken,
        "slack_token" => FindingKind::SlackToken,
        "openai_key" => FindingKind::OpenAiKey,
        "anthropic_key" => FindingKind::AnthropicKey,
        "google_api_key" => FindingKind::GoogleApiKey,
        "jwt_token" => FindingKind::JwtToken,
        "private_key_pem" => FindingKind::PrivateKeyPem,
        "bearer_token" => FindingKind::BearerToken,
        "generic_high_entropy" => FindingKind::GenericHighEntropy,
        other => panic!("pii pattern id `{other}` has no FindingKind mapping"),
    }
}

// ── Regex-based classifier factory ──────────────────────────────────────────

fn regex_classifier(kind: FindingKind, pattern: &str) -> Arc<dyn Classifier> {
    Arc::new(RegexClassifier {
        kind,
        re: regex::Regex::new(pattern).expect("built-in regex must compile"),
    })
}

struct RegexClassifier {
    kind: FindingKind,
    re: regex::Regex,
}

impl Classifier for RegexClassifier {
    fn kind(&self) -> FindingKind {
        self.kind
    }
    fn scan(&self, text: &str) -> Vec<Span> {
        self.re
            .find_iter(text)
            .map(|m| Span {
                start: m.start(),
                end: m.end(),
            })
            .collect()
    }
}

// ── SSN — regex shape (from YAML) + SSA validity rules ─────────────────────

struct SsnUsClassifier;

impl Classifier for SsnUsClassifier {
    fn kind(&self) -> FindingKind {
        FindingKind::SsnUs
    }
    fn scan(&self, text: &str) -> Vec<Span> {
        static RE: once_cell::sync::Lazy<regex::Regex> = once_cell::sync::Lazy::new(|| {
            regex::Regex::new(pattern_source("ssn_us")).expect("SSN regex")
        });
        let mut spans = Vec::new();
        for caps in RE.captures_iter(text) {
            let m = caps.get(0).unwrap();
            let area: u32 = caps[1].parse().unwrap_or(0);
            let group: u32 = caps[2].parse().unwrap_or(0);
            let serial: u32 = caps[3].parse().unwrap_or(0);
            // SSA-invalid areas: 000, 666, 900-999.
            if area == 0 || area == 666 || (900..=999).contains(&area) {
                continue;
            }
            // Group 00 or serial 0000 = invalid by SSA.
            if group == 0 || serial == 0 {
                continue;
            }
            spans.push(Span {
                start: m.start(),
                end: m.end(),
            });
        }
        spans
    }
}

// ── Generic high-entropy secret — regex shape (from YAML) + randomness check ─
//
// The bare shape (`[A-Za-z0-9+/]{40,}`) also matches git commit SHAs,
// SHA-256 digests, long CamelCase identifiers and path-like runs — and the
// kind is Critical (block by default), so a developer pasting a commit hash
// into a coding agent got the request blocked (found live with Claude Code,
// 2026-10-06). A match counts when it is introduced by a credential keyword
// (`SECRET_HEX=…`, `token: …` — any shape, hex included) or, without one,
// when it actually looks random.

struct HighEntropyClassifier;

/// Credential keywords that, right before a long run, mark it as a secret
/// whatever its shape (hex keys, single-case tokens).
const SECRET_KEYWORDS: [&str; 10] = [
    "key",
    "secret",
    "token",
    "passw",
    "pwd",
    "credential",
    "auth",
    "bearer",
    "private",
    "signature",
];

/// True when the 32 bytes before a match (on the same line) contain a
/// credential keyword, e.g. `AGENTUM_SERVICE_SECRET_HEX=` or `api_key: "`.
pub(crate) fn secret_keyword_before(prefix: &str) -> bool {
    let line = prefix.rsplit('\n').next().unwrap_or("");
    let start = line.len().saturating_sub(32);
    let start = (start..line.len())
        .find(|&i| line.is_char_boundary(i))
        .unwrap_or(line.len());
    let window = line[start..].to_ascii_lowercase();
    SECRET_KEYWORDS.iter().any(|k| window.contains(k))
}

/// True when `s` (one regex match, padding stripped) looks like a random
/// token rather than a digest, identifier or path.
pub(crate) fn looks_like_random_secret(s: &str) -> bool {
    let b = s.trim_end_matches('=').as_bytes();
    if b.len() < 40 {
        return false;
    }
    // Pure hex: commit SHAs, digests, UUIDs without dashes.
    if b.iter().all(u8::is_ascii_hexdigit) {
        return false;
    }
    let (mut upper, mut lower, mut digit) = (0usize, 0usize, 0usize);
    for c in b {
        if c.is_ascii_uppercase() {
            upper += 1;
        } else if c.is_ascii_lowercase() {
            lower += 1;
        } else if c.is_ascii_digit() {
            digit += 1;
        }
    }
    if upper == 0 || lower == 0 || digit == 0 {
        return false;
    }
    // Shannon entropy in bits per character.
    let mut counts = [0u32; 256];
    for &c in b {
        counts[c as usize] += 1;
    }
    let n = b.len() as f64;
    let entropy: f64 = counts
        .iter()
        .filter(|&&k| k > 0)
        .map(|&k| {
            let p = f64::from(k) / n;
            -p * p.log2()
        })
        .sum();
    if entropy < 4.0 {
        return false;
    }
    // Random tokens switch character class constantly; words and
    // CamelCase identifiers switch about once per word.
    let class = |c: u8| -> u8 {
        if c.is_ascii_uppercase() {
            0
        } else if c.is_ascii_lowercase() {
            1
        } else if c.is_ascii_digit() {
            2
        } else {
            3
        }
    };
    // Threshold 0.4: random base64 switches ~65% of the time (falls below
    // 0.4 in ~0.1% of 40-char draws); CamelCase identifiers sit near 0.27.
    let switches = b.windows(2).filter(|w| class(w[0]) != class(w[1])).count();
    switches * 5 >= b.len() * 2
}

impl Classifier for HighEntropyClassifier {
    fn kind(&self) -> FindingKind {
        FindingKind::GenericHighEntropy
    }
    fn scan(&self, text: &str) -> Vec<Span> {
        static RE: once_cell::sync::Lazy<regex::Regex> = once_cell::sync::Lazy::new(|| {
            regex::Regex::new(pattern_source("generic_high_entropy")).expect("high-entropy regex")
        });
        RE.find_iter(text)
            .filter(|m| {
                secret_keyword_before(&text[..m.start()]) || looks_like_random_secret(m.as_str())
            })
            .map(|m| Span {
                start: m.start(),
                end: m.end(),
            })
            .collect()
    }
}

// ── Credit card — regex (from YAML) + Luhn ─────────────────────────────────

struct CreditCardClassifier;

impl Classifier for CreditCardClassifier {
    fn kind(&self) -> FindingKind {
        FindingKind::CreditCard
    }

    fn scan(&self, text: &str) -> Vec<Span> {
        // 13–19 digit run with optional spaces/hyphens (YAML-sourced).
        static RE: once_cell::sync::Lazy<regex::Regex> = once_cell::sync::Lazy::new(|| {
            regex::Regex::new(pattern_source("credit_card")).expect("CC regex compiles")
        });
        let mut spans = Vec::new();
        for m in RE.find_iter(text) {
            let digits: String = m.as_str().chars().filter(|c| c.is_ascii_digit()).collect();
            if (13..=19).contains(&digits.len()) && luhn_valid(&digits) {
                spans.push(Span {
                    start: m.start(),
                    end: m.end(),
                });
            }
        }
        spans
    }
}

fn luhn_valid(digits: &str) -> bool {
    let mut sum = 0u32;
    let mut dbl = false;
    for c in digits.chars().rev() {
        let Some(d) = c.to_digit(10) else {
            return false;
        };
        let v = if dbl {
            let x = d * 2;
            if x > 9 {
                x - 9
            } else {
                x
            }
        } else {
            d
        };
        sum += v;
        dbl = !dbl;
    }
    sum.is_multiple_of(10)
}

// ── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// Canonical list of the 16 built-in pattern IDs. Order matches
    /// the registration order in `default_builtins()` for consumer
    /// stability. Y09 (parity gate) pins the same list TS-side.
    const EXPECTED_IDS: &[&str] = &[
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
        "bearer_token",
        "generic_high_entropy",
    ];

    #[test]
    fn default_yaml_parses() {
        // Forces the Lazy and surfaces a parse failure as a unit-test
        // failure rather than a runtime panic in production.
        let n = BUILTIN_PATTERNS.len();
        assert!(n > 0, "BUILTIN_PATTERNS is empty");
    }

    #[test]
    fn default_yaml_has_exactly_sixteen_patterns() {
        assert_eq!(
            BUILTIN_PATTERNS.len(),
            16,
            "expected 16 built-in patterns, got {}",
            BUILTIN_PATTERNS.len()
        );
    }

    #[test]
    fn default_yaml_ids_match_canonical_list() {
        let got: Vec<&str> = BUILTIN_PATTERNS.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(
            got, EXPECTED_IDS,
            "pattern IDs/order drifted from the canonical list"
        );
    }

    #[test]
    fn default_yaml_ids_are_unique() {
        let set: HashSet<&str> = BUILTIN_PATTERNS.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(
            set.len(),
            BUILTIN_PATTERNS.len(),
            "duplicate pattern IDs in default.yaml"
        );
    }

    #[test]
    fn every_yaml_pattern_compiles_as_regex() {
        for p in BUILTIN_PATTERNS.iter() {
            assert!(
                regex::Regex::new(&p.pattern).is_ok(),
                "pattern `{}` does not compile: {}",
                p.id,
                p.pattern
            );
        }
    }

    // ── DLP-1: operator custom patterns actually compile & match ───────
    /// A valid operator pattern is COMPILED and its matches are reported under
    /// the declared kind. This is the regression guard for the bug where
    /// `custom_regex` was parsed and displayed but never reached any detector.
    #[test]
    fn custom_patterns_compile_and_match() {
        // An India-specific shape (PAN) declared as an existing kind — the exact
        // use-case the built-in set cannot express.
        let specs = vec![CustomPatternSpec {
            name: "pan_in".to_string(),
            pattern: r"[A-Z]{5}[0-9]{4}[A-Z]".to_string(),
            kind: "generic_high_entropy".to_string(),
        }];
        let (d, errs) = Detector::with_custom_patterns(&specs);
        assert!(errs.is_empty(), "valid pattern must not error: {errs:?}");
        assert_eq!(
            d.classifiers.len(),
            BUILTIN_PATTERNS.len() + 1,
            "custom pattern must be appended to the builtins"
        );
        let report = d.scan("my pan is ABCDE1234F ok");
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.kind == FindingKind::GenericHighEntropy),
            "custom pattern must produce a finding under its declared kind"
        );
    }

    /// Operator input is untrusted: an invalid regex and an unknown kind are
    /// SKIPPED with a reported reason — never a panic, and never a silently
    /// reduced detector.
    #[test]
    fn custom_patterns_reject_bad_input_without_panicking() {
        let specs = vec![
            CustomPatternSpec {
                name: "broken".to_string(),
                pattern: "([unclosed".to_string(),
                kind: "email".to_string(),
            },
            CustomPatternSpec {
                name: "bad_kind".to_string(),
                pattern: "abc".to_string(),
                kind: "aadhaar_number".to_string(), // not a FindingKind
            },
        ];
        let (d, errs) = Detector::with_custom_patterns(&specs);
        assert_eq!(errs.len(), 2, "both bad specs must be reported: {errs:?}");
        assert!(errs.iter().any(|e| e.contains("invalid regex")));
        assert!(errs.iter().any(|e| e.contains("unknown kind")));
        assert_eq!(
            d.classifiers.len(),
            BUILTIN_PATTERNS.len(),
            "builtins must survive intact when custom patterns are rejected"
        );
    }

    /// `kind_from_tag` accepts the serde spellings used in bundle `per_kind`
    /// keys and rejects unknown tags (so callers can error precisely).
    #[test]
    fn kind_from_tag_roundtrips_known_tags() {
        assert_eq!(super::kind_from_tag("email"), Some(FindingKind::Email));
        assert_eq!(
            super::kind_from_tag("  credit_card  "),
            Some(FindingKind::CreditCard)
        );
        assert_eq!(super::kind_from_tag("not_a_kind"), None);
    }

    #[test]
    fn default_builtins_registers_sixteen_classifiers() {
        let d = Detector::default_builtins();
        assert_eq!(d.classifiers.len(), 16);
    }

    // ── Y07 scan_for_health ───────────────────────────────────────────────

    #[test]
    fn scan_for_health_finds_email_in_nested_object() {
        let d = Detector::default_builtins();
        let detail = r#"{"args":{"body":"contact alice@example.com please"}}"#;
        let findings = d.scan_for_health(detail);
        assert!(!findings.is_empty(), "expected at least one finding");
        let email = findings
            .iter()
            .find(|f| f.pattern_id == "email")
            .expect("email pattern should fire");
        assert_eq!(email.field_path, "detail.args.body");
        assert_eq!(email.severity, "medium");
        // OPEN-07 — token shape, NOT raw PII.
        assert!(
            email.sample_token.contains('/'),
            "expected masked token, got {}",
            email.sample_token
        );
        assert!(
            !email.sample_token.contains("alice@example.com"),
            "raw PII leaked into sample_token: {}",
            email.sample_token
        );
    }

    #[test]
    fn scan_for_health_sample_token_is_masked_and_capped() {
        let d = Detector::default_builtins();
        // Private key blob is much longer than 30 chars; the char count in
        // the masked token must clip at 30.
        let pem = "-----BEGIN PRIVATE KEY-----\nMIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQDA\n-----END PRIVATE KEY-----";
        let detail = serde_json::json!({"k": pem}).to_string();
        let findings = d.scan_for_health(&detail);
        let pk = findings
            .iter()
            .find(|f| f.pattern_id == "private_key_pem")
            .expect("private_key_pem should fire");
        // Token shape: 8 hex + '/' + digits + 'c'.
        let (hex, rest) = pk
            .sample_token
            .split_once('/')
            .expect("token has a '/' separator");
        assert_eq!(hex.len(), 8, "hex prefix should be 8 chars: {hex}");
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit()));
        let count_str = rest.strip_suffix('c').expect("token ends in 'c'");
        let count: usize = count_str.parse().expect("char count is numeric");
        assert!(count <= 30, "char count exceeds 30: {count}");
    }

    #[test]
    fn scan_for_health_sample_token_is_deterministic() {
        let d = Detector::default_builtins();
        let detail = serde_json::json!({"a": "alice@example.com", "b": "alice@example.com"});
        let findings = d.scan_for_health(&detail.to_string());
        let emails: Vec<&str> = findings
            .iter()
            .filter(|f| f.pattern_id == "email")
            .map(|f| f.sample_token.as_str())
            .collect();
        assert_eq!(emails.len(), 2, "expected two email findings");
        assert_eq!(
            emails[0], emails[1],
            "equal raw spans must produce equal tokens"
        );
    }

    #[test]
    fn scan_for_health_sample_token_differs_for_distinct_spans() {
        let d = Detector::default_builtins();
        let alice = d.scan_for_health(&serde_json::json!({"a": "alice@example.com"}).to_string());
        let bob = d.scan_for_health(&serde_json::json!({"a": "bob@example.com"}).to_string());
        let a = &alice
            .iter()
            .find(|f| f.pattern_id == "email")
            .expect("alice email")
            .sample_token;
        let b = &bob
            .iter()
            .find(|f| f.pattern_id == "email")
            .expect("bob email")
            .sample_token;
        assert_ne!(a, b, "distinct raw spans must produce distinct tokens");
    }

    #[test]
    fn scan_for_health_handles_arrays() {
        let d = Detector::default_builtins();
        let detail = r#"{"messages":["hi","my ssn is 123-45-6789"]}"#;
        let findings = d.scan_for_health(detail);
        let ssn = findings
            .iter()
            .find(|f| f.pattern_id == "ssn_us")
            .expect("ssn_us should fire");
        assert_eq!(ssn.field_path, "detail.messages[1]");
    }

    #[test]
    fn scan_for_health_empty_on_invalid_json() {
        let d = Detector::default_builtins();
        let findings = d.scan_for_health("{not valid json");
        assert!(findings.is_empty());
    }

    #[test]
    fn scan_for_health_no_findings_when_clean() {
        let d = Detector::default_builtins();
        let detail = r#"{"action":"tool_call","tool":"weather"}"#;
        let findings = d.scan_for_health(detail);
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    }

    // ── OPEN-06 — bearer_token / generic_high_entropy precision ────────────

    #[test]
    fn bearer_token_fires_on_authorization_header_value() {
        let d = Detector::default_builtins();
        let r = d.scan("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.abc123");
        assert!(r
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::BearerToken));
    }

    #[test]
    fn bearer_token_does_not_fire_on_short_value() {
        let d = Detector::default_builtins();
        let r = d.scan("Bearer short");
        assert!(!r
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::BearerToken));
    }

    #[test]
    fn generic_high_entropy_fires_on_long_base64() {
        let d = Detector::default_builtins();
        // 48-char random base64 run — typical session token fragment or opaque
        // secret. (An alphabet sequence like `ABC…XYZ012…` is not random and
        // is deliberately not flagged.)
        let r = d.scan("secret=q8Zr3Lk2Vw9Tn4Bx7Mc1Hp6Yd0Fs5Gj2Ke8Rt3Uw7Ny");
        assert!(r
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::GenericHighEntropy));
    }

    #[test]
    fn generic_high_entropy_ignores_digests_identifiers_and_paths() {
        let d = Detector::default_builtins();
        for benign in [
            // git commit SHA, SHA-256 digest (lower + upper hex)
            "commit c2fce7bd1554d7a691b1106d8c1f3afa025d1fa3 fixed it",
            "sha256 9F86D081884C7D659A2FEAA0C55AD015A3BF4F1B2B0B822CD15D6C15B0F00A08",
            "digest 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            // long identifiers / paths / prose without separators
            "class HttpRequestHandlerFactoryBuilderV2Implementation {}",
            "see usr/local/lib/python3/dist/packages/agentum/handlers/base",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA1a",
        ] {
            let r = d.scan(benign);
            assert!(
                !r.findings
                    .iter()
                    .any(|f| f.kind == FindingKind::GenericHighEntropy),
                "false positive on {benign:?}"
            );
        }
        for secret in [
            // Keyword-introduced runs are secrets whatever their shape.
            "AGENTUM_SERVICE_SECRET_HEX=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            "auth_token: 0123456789abcdef0123456789abcdef01234567",
            "password=correcthorsebatterystaplecorrecthorsebattery",
            "key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY12ab3",
            "token: q8Zr3Lk2Vw9Tn4Bx7Mc1Hp6Yd0Fs5Gj2Ke8Rt3Uw7Ny4Pz",
            "dGhpcyBpcyBhIHNlY3JldCBrZXkgZm9yIHRlc3Rpbmc9PQ1x2Y3z",
        ] {
            let r = d.scan(secret);
            assert!(
                r.findings
                    .iter()
                    .any(|f| f.kind == FindingKind::GenericHighEntropy),
                "missed secret {secret:?}"
            );
        }
    }

    #[test]
    fn generic_high_entropy_does_not_fire_on_short_run() {
        let d = Detector::default_builtins();
        // 20-char run — below the 40-char minimum.
        let r = d.scan("token=ABCDEFGHIJ0123456789");
        assert!(!r
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::GenericHighEntropy));
    }
}

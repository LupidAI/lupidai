//! Core types: `Classifier`, `Finding`, `FindingKind`, `Severity`.
//!
//! A classifier is a pure function `&str → Vec<Span>` where each span
//! is a byte range that matched some sensitive-value pattern. The
//! `Detector` (next module) composes many classifiers into one pass
//! and assigns `Severity` per kind.

use serde::{Deserialize, Serialize};

/// The canonical taxonomy. Stable over time — dashboards, SIEM rules,
/// and operator-written policies key off this enum. New kinds are
/// additive. Never rename a variant: operators have rules pinned to
/// the string form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    // Identifiers
    Email,
    PhoneNumber,
    SsnUs,
    CreditCard,
    IpAddress,

    // Credentials
    AwsAccessKeyId,
    AwsSecretAccessKey,
    GithubToken,
    SlackToken,
    OpenAiKey,
    AnthropicKey,
    GoogleApiKey,
    JwtToken,
    BearerToken,
    PrivateKeyPem,
    GenericHighEntropy,
}

impl FindingKind {
    /// Display tag used inside `[REDACTED:…]` markers. Uppercase,
    /// SHOUT_CASE — matches the convention used by Secret scanners
    /// (truffleHog, gitleaks) so operators don't need a mental map.
    pub fn redact_tag(self) -> &'static str {
        match self {
            FindingKind::Email => "EMAIL",
            FindingKind::PhoneNumber => "PHONE",
            FindingKind::SsnUs => "SSN",
            FindingKind::CreditCard => "CREDIT_CARD",
            FindingKind::IpAddress => "IP_ADDRESS",
            FindingKind::AwsAccessKeyId => "AWS_ACCESS_KEY_ID",
            FindingKind::AwsSecretAccessKey => "AWS_SECRET_ACCESS_KEY",
            FindingKind::GithubToken => "GITHUB_TOKEN",
            FindingKind::SlackToken => "SLACK_TOKEN",
            FindingKind::OpenAiKey => "OPENAI_KEY",
            FindingKind::AnthropicKey => "ANTHROPIC_KEY",
            FindingKind::GoogleApiKey => "GOOGLE_API_KEY",
            FindingKind::JwtToken => "JWT",
            FindingKind::BearerToken => "BEARER",
            FindingKind::PrivateKeyPem => "PRIVATE_KEY",
            FindingKind::GenericHighEntropy => "SECRET",
        }
    }

    /// Snake-case tag matching the serde wire form (the enum derives
    /// `rename_all = "snake_case"`). Used by the prompt-body capture
    /// to emit `[REDACTED:<kind>]` markers whose tag is identical to
    /// the `pii_kinds` strings on the surrounding audit event — so
    /// dashboards can link a `[REDACTED:email]` token in the body
    /// back to the `pii_kinds: ["email"]` array without a translation
    /// table.
    pub fn snake_tag(self) -> &'static str {
        match self {
            FindingKind::Email => "email",
            FindingKind::PhoneNumber => "phone_number",
            FindingKind::SsnUs => "ssn_us",
            FindingKind::CreditCard => "credit_card",
            FindingKind::IpAddress => "ip_address",
            FindingKind::AwsAccessKeyId => "aws_access_key_id",
            FindingKind::AwsSecretAccessKey => "aws_secret_access_key",
            FindingKind::GithubToken => "github_token",
            FindingKind::SlackToken => "slack_token",
            FindingKind::OpenAiKey => "open_ai_key",
            FindingKind::AnthropicKey => "anthropic_key",
            FindingKind::GoogleApiKey => "google_api_key",
            FindingKind::JwtToken => "jwt_token",
            FindingKind::BearerToken => "bearer_token",
            FindingKind::PrivateKeyPem => "private_key_pem",
            FindingKind::GenericHighEntropy => "generic_high_entropy",
        }
    }

    pub fn default_severity(self) -> Severity {
        match self {
            // Credentials — always critical. These MUST NOT reach an LLM.
            FindingKind::AwsAccessKeyId
            | FindingKind::AwsSecretAccessKey
            | FindingKind::GithubToken
            | FindingKind::SlackToken
            | FindingKind::OpenAiKey
            | FindingKind::AnthropicKey
            | FindingKind::GoogleApiKey
            | FindingKind::PrivateKeyPem
            | FindingKind::JwtToken
            | FindingKind::BearerToken
            | FindingKind::GenericHighEntropy => Severity::Critical,

            // Regulated PII — operators typically want redact, not block.
            FindingKind::SsnUs | FindingKind::CreditCard => Severity::High,

            // Context PII — default to medium; operators tune to taste.
            FindingKind::Email | FindingKind::PhoneNumber | FindingKind::IpAddress => {
                Severity::Medium
            }
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    #[default]
    Low,
    Medium,
    High,
    Critical,
}

/// A byte range inside the scanned buffer. Half-open `[start, end)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

impl Span {
    pub fn len(&self) -> usize {
        self.end.saturating_sub(self.start)
    }
    pub fn is_empty(&self) -> bool {
        self.end <= self.start
    }
}

/// One detection. Contains the byte span, the kind tag, and a blake3
/// hash of the matched bytes. `hash` is the ONLY thing audit events
/// carry — the original PII never leaves the endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub kind: FindingKind,
    pub span: Span,
    pub severity: Severity,
    /// blake3 of the matched bytes. 32 bytes, hex-encoded.
    pub hash_hex: String,
}

/// Implement this trait for a classifier that scans a text buffer and
/// returns byte spans of matches. Classifiers are pure and MUST NOT
/// allocate in the empty-match case (no findings = no Vec allocation).
pub trait Classifier: Send + Sync {
    fn kind(&self) -> FindingKind;
    fn scan(&self, text: &str) -> Vec<Span>;
}

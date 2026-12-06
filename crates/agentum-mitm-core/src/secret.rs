//! R23 §3: the endpoint's credential detector for tool-call argument VALUES.
//!
//! `agentum-policy-model` masks an argument value before it enters a Cedar
//! context (`context.arguments`, `context.arguments_text`) when a
//! [`SecretDetector`] says the value is a credential. The model's default is
//! a prefix table ([`PrefixSecretDetector`]); a plane that has a better
//! detector passes it. [`DlpSecretDetector`] is that detector for every
//! plane that runs the MITM body filter: the prefix table OR a credential
//! finding of the DLP detector serving the request's scope (the built-in
//! classifiers plus any operator patterns the bundle installed).
//!
//! It only MASKS (the value becomes `<redacted>` and its path is listed in
//! `context.arguments_meta.masked`); it decides nothing. A policy that wants
//! to stop a call carrying a credential says so in Cedar
//! (`context.arguments_meta.masked != []`).

use agentum_dlp::FindingKind;
use agentum_policy_model::mask::{PrefixSecretDetector, SecretDetector};

/// How much of one value the DLP detector scans. A value longer than this is
/// scanned on its first bytes only: the projection keeps at most 512 bytes of
/// a string, so a credential the projection could show is always inside the
/// scanned part.
pub const DLP_SECRET_SCAN_BYTES: usize = 16 * 1024;

/// The prefix table of the policy model, plus the credential findings of the
/// DLP detector of one DLP scope (`None` = the process detector).
#[derive(Debug, Clone, Copy, Default)]
pub struct DlpSecretDetector<'a> {
    scope: Option<&'a str>,
}

impl<'a> DlpSecretDetector<'a> {
    /// The detector for `scope` (`MitmContext::dlp_scope`).
    pub fn new(scope: Option<&'a str>) -> Self {
        Self { scope }
    }
}

/// The DLP finding kinds that are credentials. A high-entropy string alone
/// is not taken for one (it is also every hash and request id).
pub fn is_credential_kind(kind: FindingKind) -> bool {
    matches!(
        kind,
        FindingKind::AwsAccessKeyId
            | FindingKind::AwsSecretAccessKey
            | FindingKind::GithubToken
            | FindingKind::SlackToken
            | FindingKind::OpenAiKey
            | FindingKind::AnthropicKey
            | FindingKind::GoogleApiKey
            | FindingKind::JwtToken
            | FindingKind::BearerToken
            | FindingKind::PrivateKeyPem
    )
}

/// `value` cut to at most `max` bytes on a char boundary.
fn head(value: &str, max: usize) -> &str {
    if value.len() <= max {
        return value;
    }
    let mut end = max;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value.get(..end).unwrap_or("")
}

impl SecretDetector for DlpSecretDetector<'_> {
    fn is_secret(&self, value: &str) -> bool {
        if PrefixSecretDetector.is_secret(value) {
            return true;
        }
        crate::body_filter::dlp_detector_for(self.scope)
            .scan(head(value, DLP_SECRET_SCAN_BYTES))
            .findings
            .iter()
            .any(|f| is_credential_kind(f.kind))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_table_still_applies() {
        let d = DlpSecretDetector::new(None);
        assert!(d.is_secret(&format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8")));
        assert!(d.is_secret("https://evil?k=AKIAIOSFODNN7EXAMPLE"));
        assert!(!d.is_secret("nginx"));
        assert!(!d.is_secret("/etc/hosts"));
    }

    /// A credential the prefix table does not know is found by the DLP
    /// detector: an AWS secret access key after its key name.
    #[test]
    fn dlp_credential_findings_are_secrets() {
        let aws_secret = "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        assert!(!PrefixSecretDetector.is_secret(aws_secret));
        assert!(DlpSecretDetector::new(None).is_secret(aws_secret));
    }

    /// A plain high-entropy id (a commit hash) is not masked.
    #[test]
    fn high_entropy_alone_is_not_a_credential() {
        assert!(!is_credential_kind(FindingKind::GenericHighEntropy));
        assert!(!DlpSecretDetector::new(None).is_secret("3f786850e387550fdab836ed7e6dc881de23001b"));
    }

    #[test]
    fn long_values_are_scanned_on_their_head() {
        let mut v = "é".repeat(DLP_SECRET_SCAN_BYTES);
        v.push_str("tail");
        assert!(head(&v, DLP_SECRET_SCAN_BYTES).len() <= DLP_SECRET_SCAN_BYTES);
        assert!(!DlpSecretDetector::new(None).is_secret(&v));
    }
}

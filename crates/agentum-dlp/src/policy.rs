//! Operator-facing DLP policy surface.
//!
//! For D.1 this is env-var + sensible defaults. D.3 will move the
//! per-device overrides into `DeviceToolPolicy` from central.

use serde::{Deserialize, Serialize};

use crate::classifier::{FindingKind, Severity};

/// Action to take when a finding fires. Applied **per finding**
/// based on the policy's kind-to-action map, with a default for
/// unmapped kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DlpAction {
    /// No-op. Useful for rollout — operators set this, observe
    /// findings in audit, tune classifiers before redact/block.
    Off,
    /// Emit an audit event; pass the content through untouched.
    Warn,
    /// Replace the matched span with `[REDACTED:<KIND>]` and emit
    /// an audit event. This is the default for most deployments.
    Redact,
    /// Refuse the request with a 400-class response + audit event.
    /// Use for credentials (never let them leave the endpoint).
    Block,
}

impl DlpAction {
    pub fn is_active(self) -> bool {
        !matches!(self, DlpAction::Off)
    }
}

/// Kind-aware policy. Operators set a default action and override
/// per kind. Unknown kinds (added in future versions) use the default.
#[derive(Debug, Clone)]
pub struct DlpPolicy {
    default: DlpAction,
    per_kind: Vec<(FindingKind, DlpAction)>,
    min_severity: Severity,
}

impl DlpPolicy {
    pub fn new(default: DlpAction) -> Self {
        Self {
            default,
            per_kind: Vec::new(),
            min_severity: Severity::Low,
        }
    }

    pub fn with_override(mut self, kind: FindingKind, action: DlpAction) -> Self {
        self.per_kind.retain(|(k, _)| *k != kind);
        self.per_kind.push((kind, action));
        self
    }

    pub fn with_min_severity(mut self, min: Severity) -> Self {
        self.min_severity = min;
        self
    }

    /// Resolve the action for a given finding.
    pub fn action_for(&self, kind: FindingKind, severity: Severity) -> DlpAction {
        if severity < self.min_severity {
            return DlpAction::Off;
        }
        self.per_kind
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, a)| *a)
            .unwrap_or(self.default)
    }

    pub fn default_action(&self) -> DlpAction {
        self.default
    }

    /// Load from env:
    /// - `AGENTUM__DLP_MODE = off | warn | redact | block` (default `redact`)
    /// - `AGENTUM__DLP_MIN_SEVERITY = low | medium | high | critical` (default `medium`)
    /// - `AGENTUM__DLP_BLOCK_KINDS = "aws_secret_access_key,openai_key,private_key_pem"`
    ///   forces these kinds to `Block` regardless of the default.
    pub fn from_env() -> Self {
        let default = match std::env::var("AGENTUM__DLP_MODE")
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str()
        {
            "off" => DlpAction::Off,
            "warn" => DlpAction::Warn,
            "block" => DlpAction::Block,
            _ => DlpAction::Redact,
        };
        let min_severity = match std::env::var("AGENTUM__DLP_MIN_SEVERITY")
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str()
        {
            "low" => Severity::Low,
            "high" => Severity::High,
            "critical" => Severity::Critical,
            _ => Severity::Medium,
        };
        let mut policy = Self::new(default).with_min_severity(min_severity);
        if let Ok(s) = std::env::var("AGENTUM__DLP_BLOCK_KINDS") {
            for name in s.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if let Ok(k) = parse_kind(name) {
                    policy = policy.with_override(k, DlpAction::Block);
                }
            }
        }
        policy
    }
}

impl Default for DlpPolicy {
    fn default() -> Self {
        // Safe production default: redact medium-and-above PII, block
        // the critical credential kinds.
        Self::new(DlpAction::Redact)
            .with_min_severity(Severity::Medium)
            .with_override(FindingKind::AwsSecretAccessKey, DlpAction::Block)
            .with_override(FindingKind::OpenAiKey, DlpAction::Block)
            .with_override(FindingKind::AnthropicKey, DlpAction::Block)
            .with_override(FindingKind::PrivateKeyPem, DlpAction::Block)
            .with_override(FindingKind::GithubToken, DlpAction::Block)
            .with_override(FindingKind::SlackToken, DlpAction::Block)
            .with_override(FindingKind::GoogleApiKey, DlpAction::Block)
            .with_override(FindingKind::BearerToken, DlpAction::Block)
            .with_override(FindingKind::GenericHighEntropy, DlpAction::Block)
    }
}

fn parse_kind(name: &str) -> Result<FindingKind, ()> {
    serde_json::from_str::<FindingKind>(&format!("\"{name}\"")).map_err(|_| ())
}

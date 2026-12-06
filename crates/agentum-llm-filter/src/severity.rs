//! The mode of an operator rule: warn, block, or block and alert.
//!
//! It used to live with the Gate-3 argument block-list (`arg_filter.rs`,
//! deleted in R23 WP-Z: an argument rule is a Cedar rule now). The endpoint
//! process rules (`agentum-shield`, `exec::rule`) still use it as their
//! mode, so it stays here, with its wire form unchanged.

use serde::{Deserialize, Serialize};

/// What a matching rule does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleSeverity {
    /// Record the match; allow.
    Warn,
    /// Deny.
    Block,
    /// Deny and raise an alert.
    BlockAndAlert,
}

impl RuleSeverity {
    /// Whether a matched rule of this severity denies.
    pub fn denies(self) -> bool {
        matches!(self, Self::Block | Self::BlockAndAlert)
    }

    /// The wire form (`warn`, `block`, `block_and_alert`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Warn => "warn",
            Self::Block => "block",
            Self::BlockAndAlert => "block_and_alert",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_form_is_unchanged() {
        for (s, sev) in [
            ("warn", RuleSeverity::Warn),
            ("block", RuleSeverity::Block),
            ("block_and_alert", RuleSeverity::BlockAndAlert),
        ] {
            assert_eq!(sev.as_str(), s);
            let json = serde_json::to_string(&sev).expect("serialize");
            assert_eq!(json, format!("\"{s}\""));
            let back: RuleSeverity = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(back, sev);
        }
        assert!(!RuleSeverity::Warn.denies());
        assert!(RuleSeverity::Block.denies());
        assert!(RuleSeverity::BlockAndAlert.denies());
    }
}

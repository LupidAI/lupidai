//! V.2c — on-wire shape of a V.2b `ProcessRule` for the policy
//! distribution pipeline.
//!
//! Lives in `agentum-core` (the neutral crate that bridges endpoint +
//! cloud) so both sides share one serde contract. Memory
//! `feedback_endpoint_gateway_zero_overlap` — endpoint
//! (`agentum-shield`) and cloud (`agentum-api`) never depend on each
//! other, only on neutral crates like this one.
//!
//! # Why a separate wire type
//!
//! The endpoint compiles these into `ProcessRule` (with a
//! `regex::Regex` baked in + a bespoke `GlobMatcher`) — neither of
//! which is serde-friendly. The wire shape is plain strings; the
//! compile-step lives entirely on the endpoint side so central never
//! has to link the regex engine into the admin API.
//!
//! # Mode vocabulary
//!
//! Mode ships as a plain string rather than a typed enum so a future
//! tier (e.g. `warn_and_alert`, `observe_only`) can land without a
//! schema migration. The endpoint's loader (`process_rule_loader`)
//! parses via `ModeSpec` and falls back to `warn` on unrecognized
//! values with a log-warn. This matches the fail-soft discipline
//! every other policy-distribution field already uses (e.g.
//! `DeviceToolPolicy::on_no_visibility`).
//!
//! Recognized values:
//!
//!   * `"warn"` — audit-only; ExecConsumer emits `ProcessExecBlocked`
//!     with `killed=false`.
//!   * `"block"` — under `GatewayMode::Enforce`, ExecConsumer calls
//!     `kill(pid, SIGKILL)`. Under `Observe`, audit-only.
//!   * `"block_and_alert"` — same as `block` but the paired audit
//!     event sets `alert=true` so dashboards route to SIEM.
//!
//! Unknown strings are treated as `"warn"` (safer default; never
//! auto-promotes to a kill).
//!
//! # Graceful degrade
//!
//! Older central deployments that pre-date V.2c MAY omit the
//! `process_rules` field entirely from the manifest. The endpoint's
//! deserializer uses `#[serde(default)]` so a missing field
//! deserializes as an empty Vec — no kills, no errors. Forward-
//! compatible in both directions.

use serde::{Deserialize, Serialize};

/// On-wire shape of a single process-exec rule. Fields map 1:1 to the
/// columns in the `device_process_rules` DB table.
///
/// Serialized names are snake_case, matching the YAML fallback's schema
/// (`process_rule_loader::RuleSpec`). An operator who authored a rule
/// in `/etc/agentum/process-rules.yaml` sees the exact same field
/// names when inspecting the manifest body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessRuleWire {
    /// Glob pattern over the absolute exe path. Only `*` is special
    /// (matches any run of characters); every other character is
    /// literal. `*/bash`, `/usr/bin/*`, `/bin/sh` are all well-formed.
    pub exe_pattern: String,

    /// Optional `regex::Regex` (as plain string) matched against the
    /// NUL-separated argv blob (same layout as `/proc/<pid>/cmdline`).
    /// `None` or empty string means "match any argv for this exe".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argv_pattern: Option<String>,

    /// Mode string. See the module doc for the recognized vocabulary
    /// + fallback semantics.
    pub mode: String,

    /// Operator-authored label. Surfaces in the block audit event's
    /// `alert_label` field so dashboards can group by rule without
    /// correlating back to the source-of-truth table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_label: Option<String>,
}

impl ProcessRuleWire {
    /// Build a wire rule from raw DB column strings. Used by the cloud
    /// side when assembling the manifest body; the endpoint deserializes
    /// directly via serde.
    pub fn new(
        exe_pattern: impl Into<String>,
        argv_pattern: Option<String>,
        mode: impl Into<String>,
        alert_label: Option<String>,
    ) -> Self {
        Self {
            exe_pattern: exe_pattern.into(),
            argv_pattern: argv_pattern.filter(|s| !s.is_empty()),
            mode: mode.into(),
            alert_label: alert_label.filter(|s| !s.is_empty()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_minimal_rule() {
        let w = ProcessRuleWire {
            exe_pattern: "*/bash".into(),
            argv_pattern: None,
            mode: "warn".into(),
            alert_label: None,
        };
        let j = serde_json::to_string(&w).expect("serialize");
        // Optional None fields must be omitted (matches YAML loader's shape).
        assert!(!j.contains("argv_pattern"));
        assert!(!j.contains("alert_label"));
        let back: ProcessRuleWire = serde_json::from_str(&j).expect("deserialize");
        assert_eq!(back, w);
    }

    #[test]
    fn roundtrip_full_rule() {
        let w = ProcessRuleWire::new(
            "*/bash",
            Some("pwd".into()),
            "block",
            Some("codex_shell_pwd".into()),
        );
        let j = serde_json::to_string(&w).expect("serialize");
        assert!(j.contains("\"exe_pattern\":\"*/bash\""));
        assert!(j.contains("\"argv_pattern\":\"pwd\""));
        assert!(j.contains("\"mode\":\"block\""));
        assert!(j.contains("\"alert_label\":\"codex_shell_pwd\""));
        let back: ProcessRuleWire = serde_json::from_str(&j).expect("deserialize");
        assert_eq!(back, w);
    }

    #[test]
    fn block_and_alert_roundtrips_without_typed_enum() {
        let w = ProcessRuleWire::new("*/nc", None, "block_and_alert", Some("exfil_nc".into()));
        let j = serde_json::to_string(&w).expect("serialize");
        let back: ProcessRuleWire = serde_json::from_str(&j).expect("deserialize");
        assert_eq!(back.mode, "block_and_alert");
        assert_eq!(back, w);
    }

    #[test]
    fn new_treats_empty_argv_pattern_as_none() {
        // Operators who leave the YAML field blank ship an empty
        // string; the wire shape normalizes that to None so the
        // endpoint's compile step doesn't try to build an empty
        // regex.
        let w = ProcessRuleWire::new("*/bash", Some(String::new()), "warn", None);
        assert_eq!(w.argv_pattern, None);
    }

    #[test]
    fn new_treats_empty_alert_label_as_none() {
        let w = ProcessRuleWire::new("*/bash", None, "warn", Some(String::new()));
        assert_eq!(w.alert_label, None);
    }

    #[test]
    fn missing_fields_deserialize_with_defaults() {
        // Older central / hand-authored manifest body with only the
        // two required fields — must load cleanly.
        let j = r#"{"exe_pattern":"*/bash","mode":"warn"}"#;
        let w: ProcessRuleWire = serde_json::from_str(j).expect("deserialize");
        assert_eq!(w.exe_pattern, "*/bash");
        assert_eq!(w.argv_pattern, None);
        assert_eq!(w.alert_label, None);
    }

    #[test]
    fn unknown_mode_string_preserved_roundtrip() {
        // Unknown modes round-trip; the endpoint's loader decides the
        // fallback (defaults to warn with a log-warn). Central must
        // never reject rules just because it doesn't recognize the
        // mode — forward compatibility for new tiers.
        let j = r#"{"exe_pattern":"*/bash","mode":"observe_only"}"#;
        let w: ProcessRuleWire = serde_json::from_str(j).expect("deserialize");
        assert_eq!(w.mode, "observe_only");
    }
}

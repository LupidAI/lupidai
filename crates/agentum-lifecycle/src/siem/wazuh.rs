//! Wazuh-native JSON formatter for SIEM integrations.
//!
//! Wazuh's `wazuh-integratord` is outbound-only — it pushes Wazuh alerts
//! out to Slack / PagerDuty / VirusTotal, but does not accept inbound
//! events. Inbound paths into Wazuh are:
//!
//!   - syslog → `<remote><connection>syslog</connection></remote>`
//!   - file → Wazuh agent `<localfile><log_format>json</log_format>`
//!   - direct write to the Wazuh indexer (bypasses the rule engine —
//!     events show in raw search but never fire alerts in the app UI)
//!
//! The existing `syslog_rfc5424` backend already covers the syslog path.
//! This formatter targets the file path: a small customer-side bridge
//! turns each HTTP POST into one NDJSON line that Wazuh's localfile config
//! tails. The advantage over syslog is TLS, no payload size cap, and the
//! shared retry/DLQ/HMAC machinery in `delivery.rs`.
//!
//! ### Schema rationale
//!
//! Wazuh's JSON decoder flattens any object into dotted fields. Custom
//! rules in `local_rules.xml` match those flattened fields and assign
//! Wazuh's own `rule.id` + `rule.level`. We therefore do NOT emit
//! `rule.*` keys (those are the rule engine's output, not its input);
//! we emit a stable `agentum.*` namespace that operator rules can match.
//!
//! Reference: `docs/integrations/wazuh.md`.

use chrono::Utc;
use serde_json::json;

use super::{NotificationTrigger, SIEMFormatter, SIEMPayload};

/// Wazuh-native JSON formatter.
pub struct WazuhFormatter;

impl SIEMFormatter for WazuhFormatter {
    fn format(&self, trigger: &NotificationTrigger) -> Result<SIEMPayload, anyhow::Error> {
        let event = json!({
            "@timestamp": Utc::now().to_rfc3339(),
            "integration": "agentum",
            "agentum": {
                "category": trigger.category(),
                "severity": trigger.severity(),
                "signature_id": trigger.signature_id(),
                "name": trigger.name(),
                "tenant_id": trigger.tenant_id(),
                "agent_id": trigger.agent_id(),
                "session_id": trigger.session_id(),
                "trigger": serde_json::to_value(trigger).unwrap_or(serde_json::Value::Null),
            }
        });

        Ok(SIEMPayload {
            body: serde_json::to_vec(&event)?,
            headers: vec![],
        })
    }

    fn content_type(&self) -> &str {
        "application/json"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::siem::{
        ComplianceCriticalEvent, LifecycleAlertEvent, PolicyDenyEvent, RiskThresholdEvent,
    };

    fn policy_deny() -> NotificationTrigger {
        NotificationTrigger::PolicyDeny(PolicyDenyEvent {
            tenant_id: "tenant-acme".into(),
            agent_id: "agent-42".into(),
            session_id: "sess-1".into(),
            action: "http.post".into(),
            resource: "api.openai.com".into(),
            cedar_policy_id: None,
            request_host: "api.openai.com".into(),
            timestamp: Utc::now(),
            request_summary: "POST /v1/completions".into(),
        })
    }

    fn risk(score: f64) -> NotificationTrigger {
        NotificationTrigger::RiskThreshold(RiskThresholdEvent {
            tenant_id: "tenant-acme".into(),
            agent_id: "agent-42".into(),
            session_id: "sess-1".into(),
            risk_score: score,
            threshold: 0.7,
            contributing_factors: vec!["unusual_host".into()],
            timestamp: Utc::now(),
        })
    }

    fn lifecycle() -> NotificationTrigger {
        NotificationTrigger::LifecycleAlert(LifecycleAlertEvent {
            tenant_id: "tenant-acme".into(),
            agent_id: "agent-42".into(),
            event: "suspended".into(),
            actor: "ops".into(),
            reason: "manual".into(),
            timestamp: Utc::now(),
        })
    }

    fn compliance() -> NotificationTrigger {
        NotificationTrigger::ComplianceCritical(ComplianceCriticalEvent {
            tenant_id: "tenant-acme".into(),
            agent_id: "agent-42".into(),
            session_id: "sess-1".into(),
            event_type: "EmergencyRevocation".into(),
            actor: "ops".into(),
            outcome: "success".into(),
            resource: "agent-42".into(),
            timestamp: Utc::now(),
            detail: serde_json::json!({"reason": "incident"}),
        })
    }

    #[test]
    fn shape_is_flat_agentum_prefixed() {
        let payload = WazuhFormatter.format(&policy_deny()).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&payload.body).unwrap();

        // Required top-level fields.
        assert!(v["@timestamp"].is_string());
        assert_eq!(v["integration"], "agentum");
        assert!(v["agentum"].is_object());

        // No rule.* output keys — those are produced by Wazuh's rule
        // engine, not by the source. Emitting them would collide with
        // Wazuh's own rule metadata.
        assert!(v.get("rule").is_none());
    }

    #[test]
    fn agentum_namespace_carries_all_dimensions() {
        let payload = WazuhFormatter.format(&policy_deny()).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&payload.body).unwrap();
        let a = &v["agentum"];

        assert_eq!(a["category"], "policy_deny");
        assert_eq!(a["severity"], "high");
        assert_eq!(a["signature_id"], "AG-DENY-001");
        assert_eq!(a["name"], "Cedar Policy Deny");
        assert_eq!(a["tenant_id"], "tenant-acme");
        assert_eq!(a["agent_id"], "agent-42");
        assert_eq!(a["session_id"], "sess-1");
        assert!(a["trigger"].is_object());
    }

    #[test]
    fn category_matches_trigger_variant() {
        let cases = [
            (policy_deny(), "policy_deny"),
            (risk(0.5), "risk_threshold"),
            (lifecycle(), "lifecycle"),
            (compliance(), "compliance_critical"),
        ];
        for (trigger, expected) in cases {
            let payload = WazuhFormatter.format(&trigger).unwrap();
            let v: serde_json::Value = serde_json::from_slice(&payload.body).unwrap();
            assert_eq!(v["agentum"]["category"], expected);
        }
    }

    #[test]
    fn risk_severity_scales_with_score() {
        let bands = [(0.5, "medium"), (0.75, "high"), (0.95, "critical")];
        for (score, expected) in bands {
            let payload = WazuhFormatter.format(&risk(score)).unwrap();
            let v: serde_json::Value = serde_json::from_slice(&payload.body).unwrap();
            assert_eq!(
                v["agentum"]["severity"], expected,
                "risk_score={score} expected severity={expected}",
            );
        }
    }

    #[test]
    fn compliance_severity_is_critical() {
        let payload = WazuhFormatter.format(&compliance()).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&payload.body).unwrap();
        assert_eq!(v["agentum"]["severity"], "critical");
        assert_eq!(v["agentum"]["signature_id"], "AG-COMP-001");
    }

    #[test]
    fn trigger_object_round_trips_payload() {
        let payload = WazuhFormatter.format(&policy_deny()).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&payload.body).unwrap();
        let trigger = &v["agentum"]["trigger"];
        assert!(trigger["PolicyDeny"].is_object() || trigger["trigger_type"].is_string());
    }

    #[test]
    fn content_type_is_json() {
        assert_eq!(WazuhFormatter.content_type(), "application/json");
    }
}

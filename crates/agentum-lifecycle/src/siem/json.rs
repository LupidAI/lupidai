//! Structured JSON formatter for generic SIEM webhooks (Datadog, PagerDuty, custom)
//! plus an Elastic Common Schema (ECS) mode for direct Elastic ingestion.
//!
//! Wire shape is selected by `SIEMBackend` (StructuredJson -> v1,
//! ElasticEcs -> ECS) at the dispatcher; there is no per-row `json_shape`
//! column and no public `JsonShape` enum. `default()` returns the v1 flat
//! envelope; `ecs()` returns the ECS dotted-field shape. Both are used by
//! `dispatcher.rs::load_engine_for_tenant`.

use chrono::Utc;
use serde_json::json;

use super::{NotificationTrigger, SIEMFormatter, SIEMPayload};

pub struct StructuredJSONFormatter {
    pub schema_version: String,
    /// `false` -> v1 flat envelope, `true` -> ECS dotted fields. Private so
    /// callers must go through `default()` / `ecs()` and the wire shape
    /// stays bound to the constructor chosen at dispatcher time.
    use_ecs: bool,
}

impl Default for StructuredJSONFormatter {
    fn default() -> Self {
        Self {
            schema_version: "1.0".into(),
            use_ecs: false,
        }
    }
}

impl StructuredJSONFormatter {
    pub fn ecs() -> Self {
        Self {
            schema_version: "1.0".into(),
            use_ecs: true,
        }
    }

    fn format_v1(&self, trigger: &NotificationTrigger) -> Result<SIEMPayload, anyhow::Error> {
        let event = json!({
            "schema_version": self.schema_version,
            "timestamp": Utc::now().to_rfc3339(),
            "source": "agentum",
            "event_type": trigger.category(),
            "severity": trigger.severity(),
            "tenant_id": trigger.tenant_id(),
            "agent_id": trigger.agent_id(),
            "session_id": trigger.session_id(),
            "signature_id": trigger.signature_id(),
            "payload": trigger,
        });

        Ok(SIEMPayload {
            body: serde_json::to_vec_pretty(&event)?,
            headers: vec![],
        })
    }

    /// Emit Elastic Common Schema dotted-field document.
    ///
    /// Schema choices:
    /// - `event.kind = "alert"` — Agentum events are policy/risk alerts, not raw
    ///   telemetry. Distinguishes us from `event`/`metric` ingestion paths.
    /// - `event.category` carries ECS-canonical categories so out-of-the-box
    ///   Elastic detection rules match.
    /// - `event.severity` is 0-100 (ECS convention), derived from the
    ///   CEF 0-10 severity by * 10.
    /// - `event.risk_score` is 0.0-1.0 when available (RiskThreshold only).
    /// - `agentum.*` namespace preserves the full trigger payload for
    ///   high-fidelity replay / forensics.
    fn format_ecs(&self, trigger: &NotificationTrigger) -> Result<SIEMPayload, anyhow::Error> {
        let now = Utc::now().to_rfc3339();
        let cef_sev = trigger.cef_severity();
        let event_severity = u16::from(cef_sev).saturating_mul(10);

        let (categories, outcome, message): (Vec<&str>, &str, String) = match trigger {
            NotificationTrigger::PolicyDeny(e) => (
                vec!["iam", "configuration"],
                "failure",
                format!("Cedar policy denied {} on {}", e.action, e.resource),
            ),
            NotificationTrigger::RiskThreshold(e) => (
                vec!["threat"],
                "failure",
                format!(
                    "Risk score {:.2} crossed threshold {:.2}",
                    e.risk_score, e.threshold
                ),
            ),
            NotificationTrigger::LifecycleAlert(e) => (
                vec!["iam"],
                if matches!(e.event.as_str(), "decommissioned" | "quarantined") {
                    "failure"
                } else {
                    "success"
                },
                format!("Agent {} {}", e.agent_id, e.event),
            ),
            NotificationTrigger::ComplianceCritical(e) => (
                vec!["iam", "configuration"],
                e.outcome.as_str(),
                format!("Compliance event: {}", e.event_type),
            ),
        };

        let risk = match trigger {
            NotificationTrigger::RiskThreshold(e) => Some(e.risk_score),
            _ => None,
        };

        let mut doc = json!({
            "@timestamp": now,
            "event.kind": "alert",
            "event.category": categories,
            "event.dataset": format!("agentum.{}", trigger.category()),
            "event.module": "agentum",
            "event.action": trigger.category(),
            "event.outcome": outcome,
            "event.severity": event_severity,
            "agent.id": trigger.agent_id(),
            "agent.name": "agentum-sdk",
            "organization.id": trigger.tenant_id(),
            "message": message,
            "agentum.signature_id": trigger.signature_id(),
            "agentum.severity_label": trigger.severity(),
            "agentum.trigger": trigger,
        });

        if let Some(r) = risk {
            doc["event.risk_score"] = json!(r);
        }

        Ok(SIEMPayload {
            body: serde_json::to_vec(&doc)?,
            headers: vec![],
        })
    }
}

impl SIEMFormatter for StructuredJSONFormatter {
    fn format(&self, trigger: &NotificationTrigger) -> Result<SIEMPayload, anyhow::Error> {
        if self.use_ecs {
            self.format_ecs(trigger)
        } else {
            self.format_v1(trigger)
        }
    }

    fn content_type(&self) -> &str {
        "application/json"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    #[test]
    fn json_format_lifecycle_alert() {
        let formatter = StructuredJSONFormatter::default();
        let trigger = NotificationTrigger::LifecycleAlert(super::super::LifecycleAlertEvent {
            tenant_id: "t-1".into(),
            agent_id: "a-3".into(),
            event: "decommissioned".into(),
            actor: "admin@example.com".into(),
            reason: "Security policy violation".into(),
            timestamp: Utc::now(),
        });

        let payload = formatter.format(&trigger).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&payload.body).unwrap();
        assert_eq!(parsed["schema_version"], "1.0");
        assert_eq!(parsed["source"], "agentum");
        assert_eq!(parsed["event_type"], "lifecycle");
        assert_eq!(parsed["severity"], "high");
        assert_eq!(parsed["agent_id"], "a-3");
    }

    #[test]
    fn json_format_includes_full_payload() {
        let formatter = StructuredJSONFormatter::default();
        let trigger = NotificationTrigger::PolicyDeny(super::super::PolicyDenyEvent {
            tenant_id: "t-1".into(),
            agent_id: "a-1".into(),
            session_id: "s-1".into(),
            action: "http.post".into(),
            resource: "api.openai.com".into(),
            cedar_policy_id: None,
            request_host: "api.openai.com".into(),
            timestamp: Utc::now(),
            request_summary: "POST /v1/completions".into(),
        });

        let payload = formatter.format(&trigger).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&payload.body).unwrap();
        // The nested payload should contain the full trigger details
        assert!(parsed.get("payload").is_some());
        assert_eq!(parsed["payload"]["trigger_type"], "policy_deny");
    }

    #[test]
    fn ecs_format_policy_deny_emits_dotted_fields() {
        let formatter = StructuredJSONFormatter::ecs();
        let trigger = NotificationTrigger::PolicyDeny(super::super::PolicyDenyEvent {
            tenant_id: "tenant-acme".into(),
            agent_id: "agent-42".into(),
            session_id: "sess-1".into(),
            action: "http.post".into(),
            resource: "api.openai.com".into(),
            cedar_policy_id: Some("policy-block-pii".into()),
            request_host: "api.openai.com".into(),
            timestamp: Utc::now(),
            request_summary: "POST /v1/completions".into(),
        });

        let payload = formatter.format(&trigger).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&payload.body).unwrap();

        // ECS dotted top-level fields
        assert_eq!(parsed["event.kind"], "alert");
        assert_eq!(parsed["event.action"], "policy_deny");
        assert_eq!(parsed["event.outcome"], "failure");
        assert_eq!(parsed["event.dataset"], "agentum.policy_deny");
        assert_eq!(parsed["event.module"], "agentum");
        assert_eq!(parsed["event.severity"], 70); // cef 7 * 10
        assert_eq!(parsed["agent.id"], "agent-42");
        assert_eq!(parsed["organization.id"], "tenant-acme");
        assert!(parsed["@timestamp"].is_string());

        // Categories array contains "iam"
        let categories = parsed["event.category"].as_array().expect("array");
        assert!(categories.iter().any(|v| v == "iam"));

        // Agentum-namespaced fidelity payload is present
        assert_eq!(parsed["agentum.signature_id"], "AG-DENY-001");
        assert_eq!(parsed["agentum.trigger"]["trigger_type"], "policy_deny");
    }

    #[test]
    fn ecs_format_risk_threshold_includes_risk_score() {
        let formatter = StructuredJSONFormatter::ecs();
        let trigger = NotificationTrigger::RiskThreshold(super::super::RiskThresholdEvent {
            tenant_id: "tenant-acme".into(),
            agent_id: "agent-42".into(),
            session_id: "sess-1".into(),
            risk_score: 0.92,
            threshold: 0.70,
            contributing_factors: vec!["pii_leak".into()],
            timestamp: Utc::now(),
        });

        let payload = formatter.format(&trigger).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&payload.body).unwrap();

        assert_eq!(parsed["event.action"], "risk_threshold");
        assert_eq!(parsed["event.outcome"], "failure");
        assert!((parsed["event.risk_score"].as_f64().unwrap() - 0.92).abs() < 1e-9);

        let categories = parsed["event.category"].as_array().expect("array");
        assert!(categories.iter().any(|v| v == "threat"));
    }
}

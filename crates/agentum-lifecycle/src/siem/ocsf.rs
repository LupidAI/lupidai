//! OCSF (Open Cybersecurity Schema Framework) formatter for SIEM integrations.
//! Formats `NotificationTrigger` events as OCSF-compliant JSON.

use chrono::Utc;
use serde_json::json;

use super::{NotificationTrigger, SIEMFormatter, SIEMPayload};

/// Formats audit events using the OCSF 1.0 schema.
pub struct OCSFFormatter;

impl SIEMFormatter for OCSFFormatter {
    fn format(&self, trigger: &NotificationTrigger) -> Result<SIEMPayload, anyhow::Error> {
        // OCSF base event with class_uid 3002 (Security Finding).
        let event = json!({
            "class_uid": 3002,
            "class_name": "Security Finding",
            "category_uid": 3,
            "category_name": "Identity & Access Management",
            "severity_id": ocsf_severity_id(trigger),
            "severity": trigger.severity(),
            "time": Utc::now().timestamp_millis(),
            "message": format!("{} — {}", trigger.name(), trigger.signature_id()),
            "tenant_id": trigger.tenant_id(),
            "agent_id": trigger.agent_id(),
            "finding": {
                "type": trigger.category(),
                "uid": trigger.signature_id(),
                "title": trigger.name(),
            },
            "metadata": {
                "product": {
                    "name": "Agentum",
                    "vendor_name": "Agentum",
                    "version": "1.0",
                },
                "schema_version": "1.0.0",
                "version": "1.0.0",
            },
            "raw_event": serde_json::to_value(trigger).unwrap_or_default(),
        });

        Ok(SIEMPayload {
            body: serde_json::to_vec(&event)?,
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
        })
    }

    fn content_type(&self) -> &str {
        "application/json"
    }
}

fn ocsf_severity_id(trigger: &NotificationTrigger) -> u8 {
    match trigger.severity() {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        _ => 1,
    }
}

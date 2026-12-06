//! Splunk HTTP Event Collector (HEC) formatter.

use chrono::Utc;
use serde_json::json;

use super::{NotificationTrigger, SIEMFormatter, SIEMPayload};

pub struct SplunkHECFormatter {
    pub source: String,
    pub sourcetype: String,
    pub index: String,
}

impl Default for SplunkHECFormatter {
    fn default() -> Self {
        Self {
            source: "agentum".into(),
            sourcetype: "agentum:security".into(),
            index: "main".into(),
        }
    }
}

impl SIEMFormatter for SplunkHECFormatter {
    fn format(&self, trigger: &NotificationTrigger) -> Result<SIEMPayload, anyhow::Error> {
        let event = json!({
            "time": Utc::now().timestamp(),
            "source": self.source,
            "sourcetype": self.sourcetype,
            "index": self.index,
            "event": {
                "category": trigger.category(),
                "severity": trigger.severity(),
                "agent_id": trigger.agent_id(),
                "tenant_id": trigger.tenant_id(),
                "session_id": trigger.session_id(),
                "details": trigger,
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
    use super::super::PolicyDenyEvent;
    use super::*;
    use chrono::Utc;

    #[test]
    fn splunk_format_policy_deny() {
        let formatter = SplunkHECFormatter::default();
        let trigger = NotificationTrigger::PolicyDeny(PolicyDenyEvent {
            tenant_id: "t-1".into(),
            agent_id: "a-1".into(),
            session_id: "s-1".into(),
            action: "http.post".into(),
            resource: "api.openai.com".into(),
            cedar_policy_id: Some("policy-123".into()),
            request_host: "api.openai.com".into(),
            timestamp: Utc::now(),
            request_summary: "POST /v1/chat/completions".into(),
        });

        let payload = formatter.format(&trigger).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&payload.body).unwrap();
        assert_eq!(parsed["sourcetype"], "agentum:security");
        assert_eq!(parsed["event"]["category"], "policy_deny");
        assert_eq!(parsed["event"]["severity"], "high");
        assert_eq!(parsed["event"]["agent_id"], "a-1");
    }
}

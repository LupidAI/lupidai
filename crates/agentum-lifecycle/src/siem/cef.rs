//! Common Event Format (CEF) formatter for Microsoft Sentinel and SIEM systems
//! that consume CEF/syslog.

use super::{NotificationTrigger, SIEMFormatter, SIEMPayload};

pub struct CEFFormatter;

impl SIEMFormatter for CEFFormatter {
    fn format(&self, trigger: &NotificationTrigger) -> Result<SIEMPayload, anyhow::Error> {
        // CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension
        let extension = build_extension(trigger);
        let cef = format!(
            "CEF:0|Agentum|AgentGovernance|1.0|{}|{}|{}|{}",
            trigger.signature_id(),
            trigger.name(),
            trigger.cef_severity(),
            extension,
        );

        Ok(SIEMPayload {
            body: cef.into_bytes(),
            headers: vec![],
        })
    }

    fn content_type(&self) -> &str {
        "text/plain"
    }
}

fn build_extension(trigger: &NotificationTrigger) -> String {
    // CEF extension is a set of key=value pairs
    let mut parts = vec![
        format!("cat={}", trigger.category()),
        format!("duser={}", trigger.agent_id()),
        format!("dhost={}", trigger.tenant_id()),
    ];

    match trigger {
        NotificationTrigger::PolicyDeny(e) => {
            parts.push(format!("act={}", e.action));
            parts.push(format!("dst={}", e.resource));
            parts.push(format!("msg={}", cef_escape(&e.request_summary)));
            if let Some(ref pid) = e.cedar_policy_id {
                parts.push(format!("cs1={}", pid));
                parts.push("cs1Label=CedarPolicyId".into());
            }
        }
        NotificationTrigger::RiskThreshold(e) => {
            parts.push(format!("cfp1={:.2}", e.risk_score));
            parts.push("cfp1Label=RiskScore".into());
            parts.push(format!("cfp2={:.2}", e.threshold));
            parts.push("cfp2Label=Threshold".into());
            if !e.contributing_factors.is_empty() {
                parts.push(format!(
                    "msg={}",
                    cef_escape(&e.contributing_factors.join(", "))
                ));
            }
        }
        NotificationTrigger::LifecycleAlert(e) => {
            parts.push(format!("act={}", e.event));
            parts.push(format!("suser={}", cef_escape(&e.actor)));
            parts.push(format!("msg={}", cef_escape(&e.reason)));
        }
        NotificationTrigger::ComplianceCritical(e) => {
            parts.push(format!("act={}", cef_escape(&e.event_type)));
            parts.push(format!("suser={}", cef_escape(&e.actor)));
            parts.push(format!("outcome={}", cef_escape(&e.outcome)));
            parts.push(format!("dst={}", cef_escape(&e.resource)));
        }
    }

    parts.join(" ")
}

/// Escape special characters in CEF extension values.
/// CEF requires escaping: backslash, pipe, equals, newline.
fn cef_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('=', "\\=")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

#[cfg(test)]
mod tests {
    use super::super::{PolicyDenyEvent, RiskThresholdEvent};
    use super::*;
    use chrono::Utc;

    #[test]
    fn cef_format_policy_deny() {
        let formatter = CEFFormatter;
        let trigger = NotificationTrigger::PolicyDeny(PolicyDenyEvent {
            tenant_id: "t-1".into(),
            agent_id: "a-1".into(),
            session_id: "s-1".into(),
            action: "http.post".into(),
            resource: "api.openai.com".into(),
            cedar_policy_id: Some("policy-abc".into()),
            request_host: "api.openai.com".into(),
            timestamp: Utc::now(),
            request_summary: "POST /v1/chat".into(),
        });

        let payload = formatter.format(&trigger).unwrap();
        let cef = String::from_utf8(payload.body).unwrap();
        assert!(
            cef.starts_with("CEF:0|Agentum|AgentGovernance|1.0|AG-DENY-001|Cedar Policy Deny|7|")
        );
        assert!(cef.contains("duser=a-1"));
        assert!(cef.contains("act=http.post"));
        assert!(cef.contains("cs1=policy-abc"));
    }

    #[test]
    fn cef_format_risk_threshold() {
        let formatter = CEFFormatter;
        let trigger = NotificationTrigger::RiskThreshold(RiskThresholdEvent {
            tenant_id: "t-1".into(),
            agent_id: "a-2".into(),
            session_id: "s-2".into(),
            risk_score: 0.95,
            threshold: 0.7,
            contributing_factors: vec!["unusual access pattern".into()],
            timestamp: Utc::now(),
        });

        let payload = formatter.format(&trigger).unwrap();
        let cef = String::from_utf8(payload.body).unwrap();
        assert!(cef.contains("|9|")); // severity 9 for >0.9
        assert!(cef.contains("cfp1=0.95"));
    }

    #[test]
    fn cef_escape_special_chars() {
        assert_eq!(cef_escape("a|b=c\\d\ne"), "a\\|b\\=c\\\\d\\ne");
    }
}

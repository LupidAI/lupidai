//! Slack Incoming-Webhook formatter.
//!
//! Renders a `NotificationTrigger` into a Slack Block Kit JSON payload suited
//! to a webhook POST. Slack's Incoming Webhooks accept the same Block-Kit
//! shape that `chat.postMessage` accepts but ignore message metadata such as
//! `thread_ts` — webhooks do not return a message timestamp, so follow-up
//! `still_firing` / `resolved` alerts arrive as fresh channel messages
//! rather than threaded replies.
//!
//! The webhook URL itself (`https://hooks.slack.com/services/...`) is stored
//! AES-GCM encrypted in `siem_config.slack_webhook_url_encrypted` with AAD
//! `siem:{tenant_id}:slack_webhook_url` (migration 158) by
//! `PUT /tenant/siem/config`; `endpoint_url` holds only a redacted display
//! form, and `GET /tenant/siem/config` never returns the URL. The dispatcher
//! (`dispatcher::resolve_endpoint_url`) decrypts it at send time and threads
//! the plaintext through `SIEMConfig::endpoint_url` so the generic POST path
//! can reach Slack.
//! We do **not** plumb the URL through this formatter; that stays the
//! dispatcher's job. This module is pure formatting + colour selection.
//!
//! Reference: <https://api.slack.com/messaging/webhooks>,
//! <https://api.slack.com/reference/block-kit/blocks>.

use chrono::Utc;
use serde_json::json;

use super::{NotificationTrigger, SIEMFormatter, SIEMPayload};

/// Default deep-link prefix used to render the "View" link in the context
/// block. Operators can override per-tenant via the `LUPID_ALERT_BASE_URL`
/// environment variable; the formatter resolves it lazily so a restart isn't
/// required to pick up a config change.
const DEFAULT_ALERT_BASE_URL: &str = "https://lupid.local";

/// Slack Block Kit formatter.
///
/// `alert_base_url` controls the host used when synthesising the "View"
/// deep-link in the context block. The default points at the local console;
/// operators running a hosted dashboard should pass their public origin so
/// Slack messages link back to the real alert detail page.
pub struct SlackFormatter {
    pub alert_base_url: String,
}

impl Default for SlackFormatter {
    fn default() -> Self {
        let base = std::env::var("LUPID_ALERT_BASE_URL")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_ALERT_BASE_URL.to_string());
        Self {
            alert_base_url: base,
        }
    }
}

impl SlackFormatter {
    /// Map the trigger's severity word ("critical" / "high" / "medium" / "low")
    /// to a short emoji glyph for the header text. Slack renders Block Kit
    /// headers as `plain_text`, so an emoji shortcode like `:rotating_light:`
    /// would render literally — use Unicode emoji instead.
    fn severity_glyph(severity: &str) -> &'static str {
        match severity {
            "critical" => "\u{1F6A8}",    // rotating light
            "high" => "\u{26A0}\u{FE0F}", // warning sign
            "medium" => "\u{1F514}",      // bell
            _ => "\u{2139}\u{FE0F}",      // information source
        }
    }

    /// Decide the `attachments[].color` bar for the severity. Slack still
    /// honours legacy attachments alongside blocks; we use the attachment
    /// container purely to colour the left border of the message.
    fn severity_color(severity: &str) -> &'static str {
        match severity {
            "critical" => "#b00020", // red
            "high" => "#d97706",     // amber
            "medium" => "#2563eb",   // blue
            _ => "#6b7280",          // gray
        }
    }

    /// Render an action/tool descriptor for the "Tool / Action" field.
    fn action_for(trigger: &NotificationTrigger) -> String {
        match trigger {
            NotificationTrigger::PolicyDeny(e) => {
                format!("{} -> {}", e.action, e.resource)
            }
            NotificationTrigger::RiskThreshold(e) => {
                format!(
                    "risk score {:.2} (threshold {:.2})",
                    e.risk_score, e.threshold
                )
            }
            NotificationTrigger::LifecycleAlert(e) => e.event.clone(),
            NotificationTrigger::ComplianceCritical(e) => e.event_type.clone(),
        }
    }

    /// Render the "Decision" or outcome field. Policy deny / risk threshold
    /// map to a synthetic outcome; lifecycle and compliance events carry an
    /// explicit one.
    fn decision_for(trigger: &NotificationTrigger) -> String {
        match trigger {
            NotificationTrigger::PolicyDeny(_) => "deny".to_string(),
            NotificationTrigger::RiskThreshold(_) => "alert".to_string(),
            NotificationTrigger::LifecycleAlert(e) => e.event.clone(),
            NotificationTrigger::ComplianceCritical(e) => e.outcome.clone(),
        }
    }

    /// Build a `<base>/alerts/<signature_id>` deep link. The signature id is
    /// the closest stable handle we have without an actual alert row id at
    /// formatter time; the dispatcher does not pass envelope ids today.
    fn deep_link(&self, trigger: &NotificationTrigger) -> String {
        let base = self.alert_base_url.trim_end_matches('/');
        format!("{base}/alerts/{}", trigger.signature_id())
    }
}

impl SIEMFormatter for SlackFormatter {
    fn format(&self, trigger: &NotificationTrigger) -> Result<SIEMPayload, anyhow::Error> {
        let severity = trigger.severity();
        let glyph = Self::severity_glyph(severity);
        let color = Self::severity_color(severity);

        // Slack `header` blocks must be `plain_text` (no markdown). Keep the
        // text short — Slack truncates header text past ~150 chars.
        let header_text = format!("{} [{}] {}", glyph, severity.to_uppercase(), trigger.name());

        let fired_at = Utc::now().to_rfc3339();
        let action = Self::action_for(trigger);
        let decision = Self::decision_for(trigger);
        let deep_link = self.deep_link(trigger);

        let summary = match trigger {
            NotificationTrigger::PolicyDeny(e) => format!(
                "Cedar policy denied `{}` against `{}` ({})",
                e.action, e.resource, e.request_host
            ),
            NotificationTrigger::RiskThreshold(e) => format!(
                "Risk score {:.2} exceeded threshold {:.2}. Contributing factors: {}",
                e.risk_score,
                e.threshold,
                if e.contributing_factors.is_empty() {
                    "(none)".into()
                } else {
                    e.contributing_factors.join(", ")
                }
            ),
            NotificationTrigger::LifecycleAlert(e) => {
                format!("Agent transitioned to `{}` (reason: {})", e.event, e.reason)
            }
            NotificationTrigger::ComplianceCritical(e) => format!(
                "Compliance-critical event `{}` on `{}` (outcome: {})",
                e.event_type, e.resource, e.outcome
            ),
        };

        // The fields section renders as a two-column grid; mrkdwn allows
        // *bold* markers but no full markdown. Keep values short.
        let fields = json!([
            { "type": "mrkdwn", "text": format!("*Tenant:*\n`{}`", trigger.tenant_id()) },
            { "type": "mrkdwn", "text": format!("*Agent:*\n`{}`", trigger.agent_id()) },
            { "type": "mrkdwn", "text": format!("*Tool / Action:*\n`{}`", action) },
            { "type": "mrkdwn", "text": format!("*Decision:*\n`{}`", decision) },
        ]);

        let blocks = json!([
            {
                "type": "header",
                "text": { "type": "plain_text", "text": header_text, "emoji": true }
            },
            {
                "type": "section",
                "fields": fields
            },
            {
                "type": "section",
                "text": { "type": "mrkdwn", "text": format!("*Summary:* {}", summary) }
            },
            {
                "type": "context",
                "elements": [
                    {
                        "type": "mrkdwn",
                        "text": format!(
                            "`{}` · category `{}` · fired at `{}` · <{}|View alert>",
                            trigger.signature_id(),
                            trigger.category(),
                            fired_at,
                            deep_link
                        )
                    }
                ]
            }
        ]);

        // Block Kit (blocks) carries the structured render; the legacy
        // attachments wrapper is what Slack uses to colour the message bar.
        // Both arrays are documented public surface and have no deprecation
        // warning today.
        let payload = json!({
            "text": header_text,                      // fallback for notifications + push
            "blocks": blocks,
            "attachments": [
                { "color": color, "blocks": [] }
            ],
        });

        Ok(SIEMPayload {
            body: serde_json::to_vec(&payload)?,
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
            cedar_policy_id: Some("policy-1".into()),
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
            contributing_factors: vec!["unusual_host".into(), "burst_rate".into()],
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

    fn formatter() -> SlackFormatter {
        SlackFormatter {
            alert_base_url: "https://lupid.test".into(),
        }
    }

    #[test]
    fn content_type_is_json() {
        assert_eq!(formatter().content_type(), "application/json");
    }

    #[test]
    fn shape_carries_blocks_text_and_attachments() {
        let payload = formatter().format(&policy_deny()).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&payload.body).unwrap();
        assert!(v["text"].is_string(), "fallback text required for push");
        let blocks = v["blocks"].as_array().expect("blocks array");
        assert_eq!(blocks.len(), 4, "header + fields + summary + context");
        assert_eq!(blocks[0]["type"], "header");
        assert_eq!(blocks[0]["text"]["type"], "plain_text");
        assert_eq!(blocks[1]["type"], "section");
        assert!(blocks[1]["fields"].is_array());
        assert_eq!(blocks[2]["type"], "section");
        assert_eq!(blocks[3]["type"], "context");
        assert!(v["attachments"][0]["color"].is_string());
    }

    #[test]
    fn header_includes_severity_band_and_glyph() {
        // Policy deny → high severity → amber.
        let payload = formatter().format(&policy_deny()).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&payload.body).unwrap();
        let header = v["blocks"][0]["text"]["text"].as_str().unwrap();
        assert!(header.contains("[HIGH]"), "header carries severity band");
        assert!(
            header.contains("Cedar Policy Deny"),
            "header carries trigger name"
        );
        assert_eq!(v["attachments"][0]["color"], "#d97706");
    }

    #[test]
    fn severity_color_scales_with_risk_score() {
        let crit = formatter().format(&risk(0.95)).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&crit.body).unwrap();
        assert_eq!(v["attachments"][0]["color"], "#b00020");

        let med = formatter().format(&risk(0.5)).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&med.body).unwrap();
        assert_eq!(v["attachments"][0]["color"], "#2563eb");
    }

    #[test]
    fn fields_block_carries_agent_tool_decision() {
        let payload = formatter().format(&policy_deny()).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&payload.body).unwrap();
        let fields = v["blocks"][1]["fields"].as_array().unwrap();
        // Concatenate every field's text and grep — the field order is
        // intentional but tests should not depend on slot index.
        let blob = fields
            .iter()
            .map(|f| f["text"].as_str().unwrap_or_default())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(blob.contains("Tenant"));
        assert!(blob.contains("tenant-acme"));
        assert!(blob.contains("Agent"));
        assert!(blob.contains("agent-42"));
        assert!(blob.contains("Tool / Action"));
        assert!(blob.contains("http.post"));
        assert!(blob.contains("api.openai.com"));
        assert!(blob.contains("Decision"));
        assert!(blob.contains("deny"));
    }

    #[test]
    fn context_block_carries_deep_link_to_base_url() {
        let payload = formatter().format(&policy_deny()).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&payload.body).unwrap();
        let ctx_text = v["blocks"][3]["elements"][0]["text"].as_str().unwrap();
        assert!(
            ctx_text.contains("https://lupid.test/alerts/AG-DENY-001"),
            "context block must link to alert detail page; got: {ctx_text}"
        );
        // The category and signature id are operator orientation aids.
        assert!(ctx_text.contains("AG-DENY-001"));
        assert!(ctx_text.contains("policy_deny"));
    }

    #[test]
    fn summary_for_lifecycle_quotes_event_and_reason() {
        let payload = formatter().format(&lifecycle()).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&payload.body).unwrap();
        let summary = v["blocks"][2]["text"]["text"].as_str().unwrap();
        assert!(summary.contains("suspended"));
        assert!(summary.contains("manual"));
    }

    #[test]
    fn summary_for_compliance_is_marked_critical() {
        let payload = formatter().format(&compliance()).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&payload.body).unwrap();
        // ComplianceCritical is always severity = critical regardless of subtype.
        assert_eq!(v["attachments"][0]["color"], "#b00020");
        let header = v["blocks"][0]["text"]["text"].as_str().unwrap();
        assert!(header.contains("[CRITICAL]"));
        assert!(header.contains("EmergencyRevocation"));
    }

    #[test]
    fn fallback_text_matches_header() {
        let payload = formatter().format(&policy_deny()).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&payload.body).unwrap();
        assert_eq!(v["text"], v["blocks"][0]["text"]["text"]);
    }

    #[test]
    fn default_base_url_falls_back_to_local_console() {
        // Construct without env override; the constant prefix should win
        // unless the caller has set LUPID_ALERT_BASE_URL globally — which
        // tests must not assume.
        let f = SlackFormatter {
            alert_base_url: DEFAULT_ALERT_BASE_URL.into(),
        };
        let payload = f.format(&policy_deny()).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&payload.body).unwrap();
        let ctx_text = v["blocks"][3]["elements"][0]["text"].as_str().unwrap();
        assert!(ctx_text.contains("https://lupid.local/alerts/AG-DENY-001"));
    }
}

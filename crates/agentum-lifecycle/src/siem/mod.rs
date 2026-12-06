//! SIEM outbound integration — event formatting for Splunk HEC, Microsoft
//! Sentinel (CEF), and generic structured JSON webhooks.
//!
//! The `NotificationTrigger` enum carries typed events (PolicyDeny,
//! RiskThreshold, LifecycleAlert). Each SIEM formatter implements
//! `SIEMFormatter` to serialize triggers into the target platform's format.

pub mod cef;
pub mod config;
pub mod delivery;
pub mod dispatcher;
pub mod json;
pub mod ocsf;
pub mod sentinel_dcr;
// Slack Block Kit formatter (Incoming Webhooks). The webhook URL
// is bearer-secret and lives in `slack_webhook_url_encrypted` (migration 158).
pub mod slack;
pub mod splunk;
pub mod syslog;
pub mod wazuh;

pub use dispatcher::SIEMDispatcher;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// A typed notification event that can be formatted for any SIEM platform.
/// `Deserialize` is required for operator-triggered DLQ retry to roundtrip
/// persisted payloads back into typed triggers (see `api/routes/siem::retry_dlq_entry`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "trigger_type", rename_all = "snake_case")]
pub enum NotificationTrigger {
    PolicyDeny(PolicyDenyEvent),
    RiskThreshold(RiskThresholdEvent),
    LifecycleAlert(LifecycleAlertEvent),
    /// Covers compliance-critical event types not handled by the above
    /// variants (full list matches `AuditEventType::is_compliance_critical()`):
    /// ApprovalGranted, ApprovalDenied, EmergencyRevocation,
    /// DataSubjectErased, TenantAuditKeysRotated, LegalHoldOpened,
    /// LegalHoldReleased, PromptInjectionDetected, BreachInvestigationOpened,
    /// AuditAccessed, SessionHijackDetected, MfaDisabled,
    /// AuditLoggingConfigChanged, AuditSequenceGapDetected.
    /// All are routed to SIEM with severity = CRITICAL.
    ComplianceCritical(ComplianceCriticalEvent),
}

impl NotificationTrigger {
    /// Short category string for SIEM routing.
    pub fn category(&self) -> &str {
        match self {
            NotificationTrigger::PolicyDeny(_) => "policy_deny",
            NotificationTrigger::RiskThreshold(_) => "risk_threshold",
            NotificationTrigger::LifecycleAlert(_) => "lifecycle",
            NotificationTrigger::ComplianceCritical(_) => "compliance_critical",
        }
    }

    /// Severity string: "critical", "high", "medium", "low".
    pub fn severity(&self) -> &str {
        match self {
            NotificationTrigger::PolicyDeny(_) => "high",
            NotificationTrigger::RiskThreshold(e) => {
                if e.risk_score > 0.9 {
                    "critical"
                } else if e.risk_score > 0.7 {
                    "high"
                } else {
                    "medium"
                }
            }
            NotificationTrigger::LifecycleAlert(e) => match e.event.as_str() {
                "decommissioned" | "quarantined" => "high",
                "suspended" => "medium",
                _ => "low",
            },
            NotificationTrigger::ComplianceCritical(_) => "critical",
        }
    }

    /// Numeric severity for CEF (0-10 scale).
    pub fn cef_severity(&self) -> u8 {
        match self {
            NotificationTrigger::PolicyDeny(_) => 7,
            NotificationTrigger::RiskThreshold(e) => {
                if e.risk_score > 0.9 {
                    9
                } else if e.risk_score > 0.7 {
                    6
                } else {
                    4
                }
            }
            NotificationTrigger::LifecycleAlert(e) => match e.event.as_str() {
                "decommissioned" => 5,
                "quarantined" => 6,
                "suspended" => 4,
                _ => 3,
            },
            NotificationTrigger::ComplianceCritical(_) => 9,
        }
    }

    /// Unique signature ID for CEF.
    pub fn signature_id(&self) -> &str {
        match self {
            NotificationTrigger::PolicyDeny(_) => "AG-DENY-001",
            NotificationTrigger::RiskThreshold(_) => "AG-RISK-001",
            NotificationTrigger::LifecycleAlert(_) => "AG-LIFE-001",
            NotificationTrigger::ComplianceCritical(_) => "AG-COMP-001",
        }
    }

    /// Event name for CEF Name field.
    pub fn name(&self) -> &str {
        match self {
            NotificationTrigger::PolicyDeny(_) => "Cedar Policy Deny",
            NotificationTrigger::RiskThreshold(_) => "Risk Score Threshold Breach",
            NotificationTrigger::LifecycleAlert(_) => "Agent Lifecycle Event",
            NotificationTrigger::ComplianceCritical(e) => &e.event_type,
        }
    }

    pub fn tenant_id(&self) -> &str {
        match self {
            NotificationTrigger::PolicyDeny(e) => &e.tenant_id,
            NotificationTrigger::RiskThreshold(e) => &e.tenant_id,
            NotificationTrigger::LifecycleAlert(e) => &e.tenant_id,
            NotificationTrigger::ComplianceCritical(e) => &e.tenant_id,
        }
    }

    pub fn agent_id(&self) -> &str {
        match self {
            NotificationTrigger::PolicyDeny(e) => &e.agent_id,
            NotificationTrigger::RiskThreshold(e) => &e.agent_id,
            NotificationTrigger::LifecycleAlert(e) => &e.agent_id,
            NotificationTrigger::ComplianceCritical(e) => &e.agent_id,
        }
    }

    pub fn session_id(&self) -> &str {
        match self {
            NotificationTrigger::PolicyDeny(e) => &e.session_id,
            NotificationTrigger::RiskThreshold(e) => &e.session_id,
            NotificationTrigger::LifecycleAlert(_) => "",
            NotificationTrigger::ComplianceCritical(e) => &e.session_id,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyDenyEvent {
    pub tenant_id: String,
    pub agent_id: String,
    pub session_id: String,
    pub action: String,
    pub resource: String,
    pub cedar_policy_id: Option<String>,
    pub request_host: String,
    pub timestamp: DateTime<Utc>,
    pub request_summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskThresholdEvent {
    pub tenant_id: String,
    pub agent_id: String,
    pub session_id: String,
    pub risk_score: f64,
    pub threshold: f64,
    pub contributing_factors: Vec<String>,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LifecycleAlertEvent {
    pub tenant_id: String,
    pub agent_id: String,
    pub event: String, // "suspended", "decommissioned", etc.
    pub actor: String,
    pub reason: String,
    pub timestamp: DateTime<Utc>,
}

/// Carries compliance-critical events that don't fit PolicyDeny / RiskThreshold
/// / LifecycleAlert: ApprovalGranted/Denied, EmergencyRevocation,
/// DataSubjectErased, TenantAuditKeysRotated, LegalHoldOpened/Released,
/// PromptInjectionDetected, BreachInvestigationOpened, AuditAccessed.
///
/// These events are always routed with severity = CRITICAL so SIEM operators
/// can immediately triage them without waiting for a risk threshold breach.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceCriticalEvent {
    pub tenant_id: String,
    pub agent_id: String,
    pub session_id: String,
    /// Canonical event_type string (matches AuditEventType::to_string()).
    pub event_type: String,
    pub actor: String,
    pub outcome: String,
    pub resource: String,
    pub timestamp: DateTime<Utc>,
    /// Free-form context forwarded from the audit event's detail field.
    pub detail: serde_json::Value,
}

/// The output of a SIEM formatter — a byte payload + optional extra headers.
pub struct SIEMPayload {
    pub body: Vec<u8>,
    pub headers: Vec<(String, String)>,
}

/// Trait for formatting notification triggers into SIEM-specific payloads.
pub trait SIEMFormatter: Send + Sync {
    fn format(&self, trigger: &NotificationTrigger) -> Result<SIEMPayload, anyhow::Error>;
    fn content_type(&self) -> &str;
}

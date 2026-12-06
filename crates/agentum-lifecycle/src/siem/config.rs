//! SIEM integration configuration — per-tenant settings for outbound event delivery.

use serde::{Deserialize, Serialize};

/// Which SIEM backend to format events for.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum SIEMBackend {
    SplunkHec,
    SentinelCef,
    StructuredJson,
    Ocsf,
    /// Elastic Common Schema (ECS) JSON — same transport as `StructuredJson`
    /// but the formatter emits ECS dotted fields (`event.action`, `agent.id`,
    /// `organization.id`, …) so Elastic SIEM rules / Kibana dashboards work
    /// without hand-rolled field mapping at the destination.
    ElasticEcs,
    /// Microsoft Sentinel direct ingestion via Logs Ingestion API +
    /// Data Collection Rule. Authenticates with AAD `client_credentials`
    /// and posts to `https://{dce_host}/dataCollectionRules/{dcr_id}/streams/{stream}?api-version=…`.
    SentinelDcr,
    /// Wazuh native JSON, emitted as a flat `agentum.*`-prefixed object
    /// that Wazuh's built-in JSON decoder flattens into queryable dotted
    /// fields. The customer pairs this with a small file-bridge (POST →
    /// NDJSON file) and the `local_rules.xml` snippet from
    /// `docs/integrations/wazuh.md`. The existing `syslog_rfc5424` backend
    /// also reaches Wazuh; this backend is the upgrade path for TLS,
    /// payloads > 8 KB, and the shared retry/DLQ/HMAC machinery.
    Wazuh,
    /// Slack Incoming Webhook. The webhook URL itself is the
    /// bearer secret — operators create one per channel under
    /// `api.slack.com/apps` → Incoming Webhooks. `PUT /tenant/siem/config`
    /// stores the URL AES-GCM encrypted in the dedicated
    /// `slack_webhook_url_encrypted` column (migration 158) with AAD
    /// [`slack_webhook_url_aad`], and only its redacted display form in
    /// `endpoint_url`. The dispatcher decrypts at send time
    /// (`dispatcher::resolve_endpoint_url`) and threads the plaintext through
    /// `SIEMConfig::endpoint_url`. Rows saved before that change keep a
    /// plaintext `endpoint_url` (still delivered to, never returned by GET)
    /// until the config is next saved, which encrypts it. The delivery engine suppresses the
    /// generic `Authorization` and `X-Agentum-*` HMAC headers for Slack —
    /// the webhook URL alone is the auth surface, and Slack rejects unknown
    /// headers. The formatter (`siem::slack::SlackFormatter`) emits Block
    /// Kit JSON with the standard `text` fallback, header, fields, summary,
    /// and a context block carrying a deep-link to the alert detail page.
    Slack,
}

impl std::fmt::Display for SIEMBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SIEMBackend::SplunkHec => write!(f, "splunk_hec"),
            SIEMBackend::SentinelCef => write!(f, "sentinel_cef"),
            SIEMBackend::StructuredJson => write!(f, "structured_json"),
            SIEMBackend::Ocsf => write!(f, "ocsf"),
            SIEMBackend::ElasticEcs => write!(f, "elastic_ecs"),
            SIEMBackend::SentinelDcr => write!(f, "sentinel_dcr"),
            SIEMBackend::Wazuh => write!(f, "wazuh"),
            SIEMBackend::Slack => write!(f, "slack"),
        }
    }
}

impl SIEMBackend {
    /// Canonical wire-spellings, in the same order surfaced to clients on a
    /// 422 `accepted` list. Adding a variant requires editing this slice and
    /// `Display` together — the test `display_matches_accepted_list` at the
    /// bottom of this module guards that.
    pub const ACCEPTED: &'static [&'static str] = &[
        "splunk_hec",
        "sentinel_cef",
        "structured_json",
        "ocsf",
        "elastic_ecs",
        "sentinel_dcr",
        "wazuh",
        "slack",
    ];
}

impl std::str::FromStr for SIEMBackend {
    type Err = UnknownBackend;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "splunk_hec" => Ok(SIEMBackend::SplunkHec),
            "sentinel_cef" => Ok(SIEMBackend::SentinelCef),
            "structured_json" => Ok(SIEMBackend::StructuredJson),
            "ocsf" => Ok(SIEMBackend::Ocsf),
            "elastic_ecs" => Ok(SIEMBackend::ElasticEcs),
            "sentinel_dcr" => Ok(SIEMBackend::SentinelDcr),
            "wazuh" => Ok(SIEMBackend::Wazuh),
            "slack" => Ok(SIEMBackend::Slack),
            _ => Err(UnknownBackend(s.to_string())),
        }
    }
}

/// Returned when `SIEMBackend::from_str` (or the PUT-config validator) is
/// handed a string outside `SIEMBackend::ACCEPTED`. Carries the offending
/// value so the API layer can echo it back in the 422 body.
#[derive(Debug, Clone, PartialEq)]
pub struct UnknownBackend(pub String);

impl std::fmt::Display for UnknownBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "unknown SIEM backend: {}", self.0)
    }
}

impl std::error::Error for UnknownBackend {}

/// Which notification triggers to send to the SIEM.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum TriggerType {
    PolicyDeny,
    RiskThreshold,
    Lifecycle,
    /// Covers all compliance-critical event types not handled by the above.
    /// Full list (matches `AuditEventType::is_compliance_critical()`):
    /// ApprovalGranted/Denied, EmergencyRevocation, DataSubjectErased,
    /// TenantAuditKeysRotated, LegalHoldOpened/Released,
    /// PromptInjectionDetected, BreachInvestigationOpened, AuditAccessed,
    /// SessionHijackDetected, MfaDisabled, AuditLoggingConfigChanged,
    /// AuditSequenceGapDetected.
    /// All are routed to SIEM with severity = CRITICAL.
    ComplianceCritical,
}

/// Retry policy for failed SIEM deliveries.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetryPolicy {
    pub max_retries: u32,
    pub initial_backoff_ms: u64,
    pub max_backoff_ms: u64,
    pub backoff_multiplier: f64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: 3,
            initial_backoff_ms: 500,
            max_backoff_ms: 30_000,
            backoff_multiplier: 2.0,
        }
    }
}

/// Full SIEM configuration for a tenant.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SIEMConfig {
    pub backend: SIEMBackend,
    pub endpoint_url: String,
    /// Auth token (encrypted at rest in the DB, never logged or returned in API responses).
    #[serde(skip_serializing)]
    pub auth_token: String,
    /// Webhook HMAC secret (encrypted at rest, never logged or returned in API responses).
    /// Used to sign webhook bodies for replay-attack defense.
    #[serde(skip_serializing)]
    pub webhook_secret: String,
    pub enabled_triggers: Vec<TriggerType>,
    pub risk_threshold: f64,
    pub retry_policy: RetryPolicy,
    pub enabled: bool,
}

impl Default for SIEMConfig {
    fn default() -> Self {
        Self {
            backend: SIEMBackend::StructuredJson,
            endpoint_url: String::new(),
            auth_token: String::new(),
            webhook_secret: String::new(),
            enabled_triggers: vec![
                TriggerType::PolicyDeny,
                TriggerType::RiskThreshold,
                TriggerType::Lifecycle,
            ],
            risk_threshold: 0.7,
            retry_policy: RetryPolicy::default(),
            enabled: false,
        }
    }
}

/// Placeholder that replaces credential material in an endpoint URL handed
/// back to API callers (see [`redact_endpoint_url`]).
pub const REDACTED: &str = "****";

/// AAD binding for `siem_config.slack_webhook_url_encrypted` (migration 158).
/// Ties the ciphertext to this tenant and column, so a blob copied to another
/// tenant or column fails AEAD verification.
pub fn slack_webhook_url_aad(tenant_id: &str) -> String {
    format!("siem:{tenant_id}:slack_webhook_url")
}

/// `true` when `url` carries the [`REDACTED`] placeholder, i.e. it is a
/// display form produced by [`redact_endpoint_url`], never a deliverable URL.
pub fn is_redacted_endpoint_url(url: &str) -> bool {
    url.contains(REDACTED)
}

/// Webhook services whose URL path is itself the credential: anyone holding
/// the URL can post. Slack Incoming Webhooks (the `slack` backend) plus the
/// common chat webhooks an operator might point the generic backends at.
fn path_is_credential(backend: &SIEMBackend, url: &reqwest::Url) -> bool {
    if matches!(backend, SIEMBackend::Slack) {
        return true;
    }
    let host = url.host_str().unwrap_or("").to_ascii_lowercase();
    host == "hooks.slack.com"
        || ((host == "discord.com" || host == "discordapp.com")
            && url.path().starts_with("/api/webhooks"))
        || host.ends_with(".webhook.office.com")
}

/// Display form of a SIEM endpoint URL with every credential part replaced by
/// [`REDACTED`], for returning the configured endpoint to API callers.
///
/// * Secret-bearing webhook URLs (the `slack` backend, Slack / Discord /
///   Teams webhook hosts): everything after the host is replaced.
/// * Any other URL: user-info (`user:pass@`) and query-string values are
///   replaced; scheme, host, port, path and query keys stay visible.
///
/// Idempotent: redacting an already-redacted URL returns it unchanged, so the
/// dashboard can echo the value it was given back in a PUT (see the SIEM
/// config handler, which treats that echo as "unchanged").
pub fn redact_endpoint_url(backend: &SIEMBackend, raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let Ok(mut url) = reqwest::Url::parse(raw) else {
        // Not an absolute URL: nothing structured to strip. For a backend
        // whose URL is the credential, hide all of it.
        return if matches!(backend, SIEMBackend::Slack) {
            REDACTED.to_string()
        } else {
            raw.to_string()
        };
    };
    if path_is_credential(backend, &url) {
        return match url.host_str() {
            Some(host) => match url.port() {
                Some(port) => format!("{}://{host}:{port}/{REDACTED}", url.scheme()),
                None => format!("{}://{host}/{REDACTED}", url.scheme()),
            },
            None => REDACTED.to_string(),
        };
    }
    if !url.username().is_empty() {
        let _ = url.set_username(REDACTED);
    }
    if url.password().is_some() {
        let _ = url.set_password(Some(REDACTED));
    }
    if url.query().is_some() {
        let keys: Vec<String> = url.query_pairs().map(|(k, _)| k.into_owned()).collect();
        if keys.is_empty() {
            url.set_query(None);
        } else {
            url.query_pairs_mut()
                .clear()
                .extend_pairs(keys.iter().map(|k| (k.as_str(), REDACTED)));
        }
    }
    url.set_fragment(None);
    url.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_hides_the_whole_slack_webhook_path() {
        let url = "https://hooks.slack.com/services/T000/B000/XXXXXXXXXXXXXXXXXXXXXXXX";
        let shown = redact_endpoint_url(&SIEMBackend::Slack, url);
        assert_eq!(shown, "https://hooks.slack.com/****");
        assert!(!shown.contains("XXXX"));
        assert!(is_redacted_endpoint_url(&shown));
        // Same URL behind a generic backend is still a credential.
        assert_eq!(
            redact_endpoint_url(&SIEMBackend::StructuredJson, url),
            "https://hooks.slack.com/****"
        );
    }

    #[test]
    fn redact_hides_userinfo_and_query_values_but_keeps_the_rest() {
        let shown = redact_endpoint_url(
            &SIEMBackend::StructuredJson,
            "https://svc:hunter2@siem.example.com:8443/ingest?token=abc&source=lupid#frag",
        );
        assert_eq!(
            shown,
            "https://****:****@siem.example.com:8443/ingest?token=****&source=****"
        );
        assert!(!shown.contains("hunter2"));
        assert!(!shown.contains("abc"));
    }

    #[test]
    fn redact_leaves_plain_urls_alone() {
        for (backend, url) in [
            (
                SIEMBackend::SplunkHec,
                "https://splunk.example.com:8088/services/collector",
            ),
            (SIEMBackend::SentinelCef, "tcp://sentinel-fwd.internal:514"),
            (SIEMBackend::Wazuh, "https://wazuh-bridge.internal/"),
        ] {
            assert_eq!(redact_endpoint_url(&backend, url), url);
            assert!(!is_redacted_endpoint_url(url));
        }
        assert_eq!(redact_endpoint_url(&SIEMBackend::Slack, ""), "");
    }

    #[test]
    fn redact_is_idempotent() {
        for (backend, url) in [
            (
                SIEMBackend::Slack,
                "https://hooks.slack.com/services/T/B/secret",
            ),
            (
                SIEMBackend::StructuredJson,
                "https://u:p@siem.example.com/x?token=abc",
            ),
            (SIEMBackend::Slack, "not a url"),
        ] {
            let once = redact_endpoint_url(&backend, url);
            assert_eq!(redact_endpoint_url(&backend, &once), once, "{url}");
        }
    }

    /// `SIEMBackend` is the single source of truth for the wire shape
    /// the dispatcher will pick. An invalid string must NOT deserialize into
    /// a silently-coerced StructuredJson fallback; it has to be rejected at
    /// the boundary so the PUT handler can return a 422 + accepted list.
    #[test]
    fn deserialize_rejects_unknown_backend() {
        let err = serde_json::from_str::<SIEMBackend>("\"json\"")
            .expect_err("SIEMBackend must refuse unknown strings");
        let msg = err.to_string();
        assert!(
            msg.contains("unknown variant") || msg.contains("json"),
            "expected serde 'unknown variant' error mentioning the bad value, got: {msg}"
        );
    }

    /// Guards the invariant that `Display`, `FromStr`, and the
    /// `ACCEPTED` list never drift. Adding a variant means editing all
    /// three; this test fails loudly if anyone updates only two.
    #[test]
    fn display_matches_accepted_list() {
        use std::str::FromStr;
        for s in SIEMBackend::ACCEPTED {
            let parsed = SIEMBackend::from_str(s)
                .unwrap_or_else(|e| panic!("ACCEPTED entry {s} must parse, got {e}"));
            assert_eq!(parsed.to_string(), *s, "Display drift for {s}");
        }
        assert!(
            SIEMBackend::from_str("json").is_err(),
            "FromStr must refuse the historical bug-input value 'json'"
        );
    }

    #[test]
    fn deserialize_accepts_every_canonical_backend() {
        // Mirrors the `accepted` list the PUT handler surfaces on 422.
        for input in [
            "\"splunk_hec\"",
            "\"sentinel_cef\"",
            "\"structured_json\"",
            "\"ocsf\"",
            "\"elastic_ecs\"",
            "\"sentinel_dcr\"",
            "\"wazuh\"",
            "\"slack\"",
        ] {
            let backend: SIEMBackend = serde_json::from_str(input)
                .unwrap_or_else(|e| panic!("{input} must parse, got {e}"));
            // Round-trip through Display so a future enum-rename can't
            // silently change the wire spelling without this test catching.
            let display = backend.to_string();
            assert_eq!(
                format!("\"{display}\""),
                input,
                "Display + Deserialize must agree on wire spelling for {input}"
            );
        }
    }
}

//! Microsoft Sentinel direct ingestion via Logs Ingestion API + Data
//! Collection Rule (DCR).
//!
//! Flow:
//!   1. Acquire an AAD access token via `client_credentials` against
//!      `https://login.microsoftonline.com/{aad_tenant}/oauth2/v2.0/token`
//!      with scope `https://monitor.azure.com/.default`.
//!   2. POST a JSON array (one row per event) to
//!      `https://{dce_host}/dataCollectionRules/{dcr_immutable_id}/streams/{stream_name}?api-version=2023-01-01`
//!      with `Authorization: Bearer <token>`.
//!   3. On 401, re-acquire the token once and retry.
//!
//! The DCR is configured customer-side to route the stream into a custom
//! log table (typically `AgentumEvents_CL`). Schema mapping happens in the
//! DCR, so we emit a flat row with the high-signal fields plus the full
//! trigger as a stringified payload for forensics.
//!
//! Token caching: the `SentinelDcrAuth` struct owns a `Mutex<Option<…>>`
//! that lives on the `SIEMDeliveryEngine`. Since the dispatcher cache TTL
//! is 60s, the worst-case token-fetch frequency is once per minute per
//! tenant — well below any AAD rate limit.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use chrono::Utc;
use serde_json::json;

use super::{NotificationTrigger, SIEMFormatter, SIEMPayload};

/// Token endpoint template — `{aad_tenant}` is substituted at call time.
/// Overridable via `AGENTUM_SIEM_SENTINEL_AAD_HOST` so integration tests
/// can point at a mock AAD endpoint without hitting login.microsoftonline.com.
const AAD_TOKEN_HOST_DEFAULT: &str = "https://login.microsoftonline.com";
const AAD_SCOPE: &str = "https://monitor.azure.com/.default";

fn aad_token_host() -> String {
    std::env::var("AGENTUM_SIEM_SENTINEL_AAD_HOST")
        .unwrap_or_else(|_| AAD_TOKEN_HOST_DEFAULT.to_string())
}
/// Refresh a few minutes before AAD's stated expiry (typical 3600s) to
/// absorb clock skew and avoid a 401 mid-batch.
const TOKEN_REFRESH_SLACK: Duration = Duration::from_secs(300);

/// Inputs needed to acquire an AAD token via client_credentials.
#[derive(Debug, Clone)]
pub struct SentinelAadCredentials {
    pub aad_tenant_id: String,
    pub client_id: String,
    pub client_secret: String,
}

/// Holds the AAD-token cache for one Sentinel DCR endpoint.
pub struct SentinelDcrAuth {
    pub creds: SentinelAadCredentials,
    cache: Mutex<Option<CachedToken>>,
}

#[derive(Clone)]
struct CachedToken {
    token: String,
    expires_at: Instant,
}

impl SentinelDcrAuth {
    pub fn new(creds: SentinelAadCredentials) -> Self {
        Self {
            creds,
            cache: Mutex::new(None),
        }
    }

    /// Return a cached non-expired token if present.
    pub fn cached(&self) -> Option<String> {
        let guard = self.cache.lock().ok()?;
        let entry = guard.as_ref()?;
        if entry.expires_at > Instant::now() + TOKEN_REFRESH_SLACK {
            Some(entry.token.clone())
        } else {
            None
        }
    }

    /// Force-invalidate the cache (e.g. after a 401).
    pub fn invalidate(&self) {
        if let Ok(mut guard) = self.cache.lock() {
            *guard = None;
        }
    }

    /// Acquire a fresh token from AAD and cache it.
    pub async fn refresh(&self, client: &reqwest::Client) -> Result<String, anyhow::Error> {
        let host = aad_token_host();
        let url = format!(
            "{host}/{tenant}/oauth2/v2.0/token",
            tenant = self.creds.aad_tenant_id,
        );
        let form = [
            ("grant_type", "client_credentials"),
            ("client_id", self.creds.client_id.as_str()),
            ("client_secret", self.creds.client_secret.as_str()),
            ("scope", AAD_SCOPE),
        ];
        let resp = client
            .post(&url)
            .form(&form)
            .send()
            .await
            .map_err(|e| anyhow::anyhow!("AAD token request transport error: {e}"))?;

        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            anyhow::bail!("AAD token request failed: {} {}", status, body);
        }

        let parsed: serde_json::Value = serde_json::from_str(&body)
            .map_err(|e| anyhow::anyhow!("AAD token response not JSON: {e} (body={body})"))?;

        let token = parsed
            .get("access_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("AAD response missing access_token"))?
            .to_string();
        let expires_in = parsed
            .get("expires_in")
            .and_then(|v| v.as_u64())
            .unwrap_or(3600);

        let cached = CachedToken {
            token: token.clone(),
            expires_at: Instant::now() + Duration::from_secs(expires_in),
        };
        if let Ok(mut guard) = self.cache.lock() {
            *guard = Some(cached);
        }
        Ok(token)
    }

    /// Fetch a token, using the cache when possible.
    pub async fn token(&self, client: &reqwest::Client) -> Result<String, anyhow::Error> {
        if let Some(t) = self.cached() {
            return Ok(t);
        }
        self.refresh(client).await
    }
}

/// Endpoint coordinates for one Sentinel DCR ingestion target.
#[derive(Debug, Clone)]
pub struct SentinelDcrEndpoint {
    pub dce_host: String,
    pub dcr_immutable_id: String,
    pub stream_name: String,
}

impl SentinelDcrEndpoint {
    /// Build the full ingestion URL for the DCR stream.
    pub fn ingest_url(&self) -> String {
        format!(
            "https://{host}/dataCollectionRules/{dcr}/streams/{stream}?api-version=2023-01-01",
            host = self.dce_host,
            dcr = self.dcr_immutable_id,
            stream = self.stream_name,
        )
    }
}

/// Formatter — emits a single-row JSON array shaped for a Sentinel custom
/// log table. The destination table schema is defined by the customer's
/// DCR; we keep the field names aligned with the existing CEF formatter
/// vocabulary so a customer can flip backends without re-tooling.
pub struct SentinelDcrFormatter;

impl SIEMFormatter for SentinelDcrFormatter {
    fn format(&self, trigger: &NotificationTrigger) -> Result<SIEMPayload, anyhow::Error> {
        let row = json!({
            "TimeGenerated": Utc::now().to_rfc3339(),
            "TenantId": trigger.tenant_id(),
            "AgentId": trigger.agent_id(),
            "SessionId": trigger.session_id(),
            "Severity": trigger.severity(),
            "EventType": trigger.category(),
            "SignatureId": trigger.signature_id(),
            "Name": trigger.name(),
            "Payload": serde_json::to_string(trigger)?,
        });

        Ok(SIEMPayload {
            body: serde_json::to_vec(&json!([row]))?,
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
    use crate::siem::PolicyDenyEvent;

    #[test]
    fn ingest_url_is_well_formed() {
        let ep = SentinelDcrEndpoint {
            dce_host: "agentum-1234.eastus-1.ingest.monitor.azure.com".into(),
            dcr_immutable_id: "dcr-abcd1234".into(),
            stream_name: "Custom-AgentumEvents_CL".into(),
        };
        let url = ep.ingest_url();
        assert!(url.starts_with("https://agentum-1234"));
        assert!(url.contains("/dataCollectionRules/dcr-abcd1234/streams/Custom-AgentumEvents_CL"));
        assert!(url.contains("api-version=2023-01-01"));
    }

    #[test]
    fn formatter_emits_single_row_array() {
        let f = SentinelDcrFormatter;
        let trigger = NotificationTrigger::PolicyDeny(PolicyDenyEvent {
            tenant_id: "tenant-acme".into(),
            agent_id: "agent-42".into(),
            session_id: "sess-1".into(),
            action: "http.post".into(),
            resource: "api.openai.com".into(),
            cedar_policy_id: None,
            request_host: "api.openai.com".into(),
            timestamp: Utc::now(),
            request_summary: "POST /v1/completions".into(),
        });
        let payload = f.format(&trigger).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&payload.body).unwrap();
        let arr = parsed.as_array().expect("top-level array");
        assert_eq!(arr.len(), 1);
        let row = &arr[0];
        assert_eq!(row["TenantId"], "tenant-acme");
        assert_eq!(row["AgentId"], "agent-42");
        assert_eq!(row["EventType"], "policy_deny");
        assert_eq!(row["SignatureId"], "AG-DENY-001");
        assert!(row["Payload"].is_string());
    }

    #[test]
    fn auth_cache_returns_none_when_empty() {
        let auth = SentinelDcrAuth::new(SentinelAadCredentials {
            aad_tenant_id: "tenant".into(),
            client_id: "cid".into(),
            client_secret: "secret".into(),
        });
        assert!(auth.cached().is_none());
    }

    #[test]
    fn auth_invalidate_clears_cache() {
        let auth = SentinelDcrAuth::new(SentinelAadCredentials {
            aad_tenant_id: "tenant".into(),
            client_id: "cid".into(),
            client_secret: "secret".into(),
        });
        // Manually seed the cache to simulate a prior refresh.
        if let Ok(mut g) = auth.cache.lock() {
            *g = Some(CachedToken {
                token: "abc".into(),
                expires_at: Instant::now() + Duration::from_secs(3600),
            });
        }
        assert_eq!(auth.cached().as_deref(), Some("abc"));
        auth.invalidate();
        assert!(auth.cached().is_none());
    }
}

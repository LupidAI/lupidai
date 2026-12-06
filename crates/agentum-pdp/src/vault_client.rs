//! PDPC-A — PDP/R22 → central S2S client for vault placeholder resolution.
//!
//! An SDK web agent routed through the R22 reverse proxy ships an
//! `agentum://SECRET/<lease_id>` placeholder in its `Authorization` /
//! `X-Api-Key` header rather than the plaintext secret — the agent process
//! never holds the real value (the load-bearing Vault-assessment D1 inversion).
//! R22 swaps the placeholder for the underlying secret **out-of-process**,
//! immediately before forwarding upstream, by calling central's existing
//! `POST /api/v1/vault/resolve` as a service principal.
//!
//! This is a near-clone of [`crate::hitl_client`]: a stateless RPC to central
//! signed with the **existing** `X-Agentum-Operator` HMAC scheme
//! (`agentum_core::operator_hmac::build_operator_header`) — the same credential
//! the PDP already signs for bundle-pull (`sync.rs`) and HITL creates. No new
//! credential format, no `agentum-vault` link, no `PgPool` / `VaultService` /
//! `LeaseTracker` on the PDP (L01–L03-safe).
//!
//! A process-local [`DashMap`] cache (5-min TTL, keyed by lease_id) absorbs the
//! steady-state load so a stream of requests reusing the same lease does not
//! hammer central. The cache is server-side only — resolved plaintext is never
//! exfiltrated to the agent (no `X-Agentum-*` echo).
//!
//! Fail-CLOSED: any transport error or non-2xx is surfaced as an `Err`, which
//! the proxy maps to a 401 deny. The placeholder (or a partial secret) must
//! never be forwarded upstream without a positive resolve.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dashmap::DashMap;

use agentum_core::operator_hmac::build_operator_header_with_freshness;

/// Per-resolve transport timeout. Deliberately short (~2s): a vault resolve is
/// a small signed RPC on the request's hot path, and the upstream-LLM client's
/// 120s timeout must NOT be reused here.
pub const RESOLVE_REQUEST_TIMEOUT: Duration = Duration::from_secs(2);

/// Cache time-to-live for a resolved secret. Mirrors the (now-deleted) SDK
/// resolver cache window, but lives server-side on the PDP.
const CACHE_TTL: Duration = Duration::from_secs(300);

/// Operator credentials + central URL needed to resolve a placeholder.
/// Cloned from the PDP `Config` at proxy construction and carried (via the
/// client) on `ProxyState`.
#[derive(Clone)]
pub struct VaultClientConfig {
    /// Central base URL (e.g. `http://localhost:7071`). No trailing slash is
    /// assumed — the client trims it.
    pub central_url: String,
    pub operator_email: String,
    pub operator_role: String,
    pub operator_tenant: String,
    /// Raw 32-byte HMAC key (already hex-decoded from `operator_secret`).
    pub operator_secret_bytes: Vec<u8>,
}

/// Request body for `POST /api/v1/vault/resolve`. Mirrors
/// `agentum_api::routes::vault::ResolveRequest` — central accepts either the
/// full `agentum://SECRET/<lease_id>` placeholder or a bare lease UUID.
#[derive(serde::Serialize)]
struct ResolveBody<'a> {
    placeholder: &'a str,
    /// VAULT-V2: the bound agent this R22 instance serves. Central enforces
    /// that the resolved lease belongs to this agent before returning the
    /// plaintext, so a compromised/buggy R22 cannot resolve another agent's
    /// lease. Always non-empty (R22 is bound to exactly one agent).
    agent_id: &'a str,
}

/// Response body for `POST /api/v1/vault/resolve` — `{ "value": <plaintext> }`.
#[derive(serde::Deserialize)]
struct ResolveResponseBody {
    value: String,
}

/// Failure modes when resolving a vault placeholder. Every variant is
/// fail-CLOSED at the call site (the proxy returns 401 and does NOT forward).
#[derive(Debug, thiserror::Error)]
pub enum PdpVaultError {
    #[error("transport error resolving vault placeholder: {0}")]
    Transport(String),
    #[error("central rejected vault resolve with status {status}: {body}")]
    Status { status: u16, body: String },
    #[error("malformed vault resolve response: {0}")]
    Parse(String),
}

/// S2S client that resolves `agentum://SECRET/<lease_id>` placeholders against
/// central, with a 5-min process-local TTL cache keyed by lease_id.
pub struct PdpVaultClient {
    client: reqwest::Client,
    config: VaultClientConfig,
    /// lease_id → (resolved plaintext, inserted_at). Process-local; never
    /// exfiltrated to the agent.
    cache: DashMap<String, (String, Instant)>,
}

impl PdpVaultClient {
    /// Build a client over a caller-supplied reqwest client (dedicated ~2s
    /// timeout) and the operator/central config.
    #[must_use]
    pub fn new(client: reqwest::Client, config: VaultClientConfig) -> Arc<Self> {
        Arc::new(Self {
            client,
            config,
            cache: DashMap::new(),
        })
    }

    /// Resolve `placeholder` (a full `agentum://SECRET/<lease_id>` string or a
    /// bare lease UUID) to its plaintext secret.
    ///
    /// On success the value is cached for [`CACHE_TTL`] keyed by lease_id; a
    /// subsequent resolve of the same lease within the window is served from
    /// cache without a second HTTP hop. Any transport error or non-2xx returns
    /// `Err` — the proxy fail-CLOSES (401, placeholder not forwarded).
    pub async fn resolve(
        &self,
        placeholder: &str,
        agent_id: &str,
    ) -> Result<String, PdpVaultError> {
        let key = lease_key(placeholder);

        // ── Cache lookup. Take + drop the DashMap guard fully before any
        // `.await` (no lock-across-await). ────────────────────────────────
        {
            let now = Instant::now();
            if let Some(entry) = self.cache.get(&key) {
                let (value, inserted) = entry.value();
                if now.duration_since(*inserted) < CACHE_TTL {
                    return Ok(value.clone());
                }
            }
        } // guard dropped here

        let url = format!(
            "{}/api/v1/vault/resolve",
            self.config.central_url.trim_end_matches('/')
        );
        // VAULT-V5: bind a fresh nonce + unix-second timestamp into the operator
        // HMAC so a captured header cannot be replayed to drain a secret. Cache
        // hits above never reach here, so a new nonce is minted only on a real
        // HTTP resolve (low churn). Central enforces freshness + single-use.
        let nonce = uuid::Uuid::new_v4().to_string();
        let ts_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let operator_header = build_operator_header_with_freshness(
            &self.config.operator_email,
            &self.config.operator_role,
            &self.config.operator_tenant,
            &self.config.operator_secret_bytes,
            &nonce,
            ts_secs,
        );
        let body = ResolveBody {
            placeholder,
            agent_id,
        };

        let resp = self
            .client
            .post(&url)
            .header("X-Agentum-Operator", operator_header)
            .json(&body)
            .send()
            .await
            .map_err(|e| PdpVaultError::Transport(e.to_string()))?;

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(PdpVaultError::Status {
                status: status.as_u16(),
                body,
            });
        }

        let parsed: ResolveResponseBody = resp
            .json()
            .await
            .map_err(|e| PdpVaultError::Parse(e.to_string()))?;

        // Cache the resolved value. Insert is a brief write guard, no await
        // held across it.
        self.cache
            .insert(key, (parsed.value.clone(), Instant::now()));

        Ok(parsed.value)
    }
}

/// Extract the cache key (lease_id) from a placeholder. Accepts the full
/// `agentum://SECRET/<lease_id>` form or a bare lease; falls back to the whole
/// trimmed string when no recognised prefix is present (so distinct
/// placeholders never collide on an empty key).
fn lease_key(placeholder: &str) -> String {
    let trimmed = placeholder.trim();
    trimmed
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(trimmed)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config(central_url: &str) -> VaultClientConfig {
        VaultClientConfig {
            central_url: central_url.to_string(),
            operator_email: "pdp@example.com".to_string(),
            operator_role: "operator".to_string(),
            operator_tenant: "tenant-1".to_string(),
            operator_secret_bytes: vec![0xABu8; 32],
        }
    }

    #[test]
    fn lease_key_extracts_id_from_full_placeholder() {
        assert_eq!(
            lease_key("agentum://SECRET/lease-123"),
            "lease-123".to_string()
        );
        assert_eq!(lease_key("lease-123"), "lease-123".to_string());
        assert_eq!(lease_key("  lease-123  "), "lease-123".to_string());
    }

    #[tokio::test]
    async fn resolve_returns_value_and_caches() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/api/v1/vault/resolve"))
            .and(wiremock::matchers::header_exists("x-agentum-operator"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_string(r#"{"value":"sk-real-secret"}"#),
            )
            // Exactly one HTTP hit — the second resolve must be cache-served.
            .expect(1)
            .mount(&server)
            .await;

        let client = PdpVaultClient::new(reqwest::Client::new(), test_config(&server.uri()));

        let first = client
            .resolve("agentum://SECRET/lease-abc", "agent-test")
            .await
            .expect("first resolve succeeds");
        assert_eq!(first, "sk-real-secret");

        let second = client
            .resolve("agentum://SECRET/lease-abc", "agent-test")
            .await
            .expect("second resolve is cache-served");
        assert_eq!(second, "sk-real-secret");
        // wiremock `.expect(1)` is asserted on server drop — a second HTTP hit
        // would fail the test.
    }

    #[tokio::test]
    async fn resolve_errors_on_403() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .respond_with(wiremock::ResponseTemplate::new(403).set_body_string("forbidden"))
            .mount(&server)
            .await;

        let client = PdpVaultClient::new(reqwest::Client::new(), test_config(&server.uri()));
        let res = client
            .resolve("agentum://SECRET/lease-xyz", "agent-test")
            .await;
        match res {
            Err(PdpVaultError::Status { status, .. }) => assert_eq!(status, 403),
            other => panic!("expected Status(403) error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn resolve_errors_on_transport_failure() {
        // Point at a closed port — connection refused → Transport.
        let client = PdpVaultClient::new(
            reqwest::Client::builder()
                .timeout(Duration::from_millis(500))
                .build()
                .expect("client builds"),
            test_config("http://127.0.0.1:1"),
        );
        let res = client
            .resolve("agentum://SECRET/lease-xyz", "agent-test")
            .await;
        assert!(
            matches!(res, Err(PdpVaultError::Transport(_))),
            "closed port must yield Transport error, got {res:?}"
        );
    }

    #[tokio::test]
    async fn resolve_errors_on_malformed_body() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_string("not json"))
            .mount(&server)
            .await;

        let client = PdpVaultClient::new(reqwest::Client::new(), test_config(&server.uri()));
        let res = client
            .resolve("agentum://SECRET/lease-xyz", "agent-test")
            .await;
        assert!(
            matches!(res, Err(PdpVaultError::Parse(_))),
            "malformed body must yield Parse error, got {res:?}"
        );
    }
}

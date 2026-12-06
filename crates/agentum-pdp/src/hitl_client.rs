//! HITL-4 — PDP → central S2S client for runtime tool-call approval requests.
//!
//! When the R22 reverse proxy's pre-flight Cedar gate returns
//! `hitl_pending == true` (a `require_hitl`-tagged deny) in Enforce mode, it
//! creates a human-approval request on central via
//! `POST /api/v1/hitl/service/requests` (HITL-2) and then synchronously holds
//! the request until the grant arrives over SSE (HITL-3) or the timeout fires.
//!
//! Auth reuses the **existing** `X-Agentum-Operator` HMAC scheme
//! (`sync::build_operator_header`) — the same credential the PDP already signs
//! for bundle-pull. No new credential format.
//!
//! Fail-CLOSED: any transport error or non-2xx response is surfaced as an
//! `Err`, which the proxy maps to a 403 deny. The request must never be
//! forwarded upstream without a positive create + grant.

use std::time::Duration;

use crate::sync::build_operator_header;

/// Operator credentials + central URL needed to create an approval request.
/// Cloned from the PDP `Config` at proxy construction and carried on
/// `ProxyState`.
#[derive(Clone)]
pub struct HitlClientConfig {
    /// Central base URL (e.g. `http://localhost:7071`). No trailing slash is
    /// assumed — the client trims it.
    pub central_url: String,
    pub operator_email: String,
    pub operator_role: String,
    pub operator_tenant: String,
    /// Raw 32-byte HMAC key (already hex-decoded from `operator_secret`).
    pub operator_secret_bytes: Vec<u8>,
}

/// Body for `POST /api/v1/hitl/service/requests`. Mirrors
/// `agentum_api::routes::hitl::CreateServiceApprovalBody`.
#[derive(serde::Serialize)]
struct CreateServiceApprovalBody<'a> {
    agent_id: &'a str,
    tenant_id: &'a str,
    action: &'a str,
    resource: &'a str,
    context: &'a serde_json::Value,
    tool: &'a str,
    args_hash: &'a str,
    timeout_seconds: u64,
    required_approvals: u32,
    advice_strings: &'a [String],
}

/// S2S client that creates runtime HITL approval requests on central.
#[derive(Clone)]
pub struct PdpHitlClient {
    client: reqwest::Client,
    config: HitlClientConfig,
}

/// Failure modes when creating a service approval request. Every variant is
/// fail-CLOSED at the call site (the proxy denies).
#[derive(Debug, thiserror::Error)]
pub enum HitlClientError {
    #[error("transport error creating HITL request: {0}")]
    Transport(String),
    #[error("central rejected HITL create with status {status}: {body}")]
    Status { status: u16, body: String },
}

impl PdpHitlClient {
    /// Build a client over a caller-supplied reqwest client (reused across
    /// requests) and the operator/central config.
    #[must_use]
    pub fn new(client: reqwest::Client, config: HitlClientConfig) -> Self {
        Self { client, config }
    }

    /// Create a runtime tool-call approval request on central.
    ///
    /// `timeout_seconds` and `required_approvals` are forwarded so central can
    /// thread the TTL-from-advice (HITL-3); `advice_strings` carries the raw
    /// Cedar `@advice` directives from the deny so central can parse
    /// `require_hitl:timeout=NNN` authoritatively.
    ///
    /// Returns `Ok(())` on a 2xx (201 new request / 200 idempotent existing).
    /// Any other status, or a transport error, returns `Err` — the proxy
    /// fail-CLOSES.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_service_request(
        &self,
        agent_id: &str,
        action: &str,
        resource: &str,
        context: &serde_json::Value,
        tool: &str,
        args_hash: &str,
        timeout_seconds: u64,
        required_approvals: u32,
        advice_strings: &[String],
    ) -> Result<(), HitlClientError> {
        let url = format!(
            "{}/api/v1/hitl/service/requests",
            self.config.central_url.trim_end_matches('/')
        );
        let operator_header = build_operator_header(
            &self.config.operator_email,
            &self.config.operator_role,
            &self.config.operator_tenant,
            &self.config.operator_secret_bytes,
        );
        let body = CreateServiceApprovalBody {
            agent_id,
            tenant_id: &self.config.operator_tenant,
            action,
            resource,
            context,
            tool,
            args_hash,
            timeout_seconds,
            required_approvals,
            advice_strings,
        };

        let resp = self
            .client
            .post(&url)
            .header("X-Agentum-Operator", operator_header)
            .json(&body)
            .send()
            .await
            .map_err(|e| HitlClientError::Transport(e.to_string()))?;

        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        let body = resp.text().await.unwrap_or_default();
        Err(HitlClientError::Status {
            status: status.as_u16(),
            body,
        })
    }
}

/// Default per-create transport timeout. The synchronous hold itself is
/// bounded separately by the advice timeout; this only caps the create POST.
pub const CREATE_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config(central_url: &str) -> HitlClientConfig {
        HitlClientConfig {
            central_url: central_url.to_string(),
            operator_email: "pdp@example.com".to_string(),
            operator_role: "operator".to_string(),
            operator_tenant: "tenant-1".to_string(),
            operator_secret_bytes: vec![0xABu8; 32],
        }
    }

    #[tokio::test]
    async fn create_request_success_on_201() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/api/v1/hitl/service/requests"))
            .and(wiremock::matchers::header_exists("x-agentum-operator"))
            .respond_with(
                wiremock::ResponseTemplate::new(201)
                    .set_body_string(r#"{"request_id":"r1","status":"pending"}"#),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = PdpHitlClient::new(reqwest::Client::new(), test_config(&server.uri()));
        let ctx = serde_json::json!({});
        let res = client
            .create_service_request(
                "agent-1",
                "tool:bash",
                "*",
                &ctx,
                "bash",
                "deadbeef",
                60,
                1,
                &["require_hitl:timeout=60".to_string()],
            )
            .await;
        assert!(res.is_ok(), "201 must be Ok, got {res:?}");
    }

    #[tokio::test]
    async fn create_request_success_on_200_idempotent() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_string(r#"{"request_id":"r1","idempotent":true}"#),
            )
            .mount(&server)
            .await;

        let client = PdpHitlClient::new(reqwest::Client::new(), test_config(&server.uri()));
        let ctx = serde_json::json!({});
        let res = client
            .create_service_request(
                "agent-1",
                "tool:bash",
                "*",
                &ctx,
                "bash",
                "deadbeef",
                60,
                1,
                &[],
            )
            .await;
        assert!(res.is_ok(), "200 idempotent must be Ok, got {res:?}");
    }

    #[tokio::test]
    async fn create_request_errors_on_403() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .respond_with(wiremock::ResponseTemplate::new(403).set_body_string("forbidden"))
            .mount(&server)
            .await;

        let client = PdpHitlClient::new(reqwest::Client::new(), test_config(&server.uri()));
        let ctx = serde_json::json!({});
        let res = client
            .create_service_request(
                "agent-1",
                "tool:bash",
                "*",
                &ctx,
                "bash",
                "deadbeef",
                60,
                1,
                &[],
            )
            .await;
        match res {
            Err(HitlClientError::Status { status, .. }) => assert_eq!(status, 403),
            other => panic!("expected Status(403) error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn create_request_errors_on_transport_failure() {
        // Point at an unroutable/closed port — connection refused → Transport.
        let client = PdpHitlClient::new(
            reqwest::Client::builder()
                .timeout(Duration::from_millis(500))
                .build()
                .expect("client builds"),
            test_config("http://127.0.0.1:1"),
        );
        let ctx = serde_json::json!({});
        let res = client
            .create_service_request(
                "agent-1",
                "tool:bash",
                "*",
                &ctx,
                "bash",
                "deadbeef",
                60,
                1,
                &[],
            )
            .await;
        assert!(
            matches!(res, Err(HitlClientError::Transport(_))),
            "closed port must yield Transport error, got {res:?}"
        );
    }
}

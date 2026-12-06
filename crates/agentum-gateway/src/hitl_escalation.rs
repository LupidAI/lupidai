//! HITL-5 — cloud-gateway → central S2S client for advisory HITL escalation.
//!
//! The cloud MITM gateway is **advisory-only by design**: `GatewayState` carries
//! no `PgPool` and no `HumanApprovalGate`, and must stay MITM-stateless, so it
//! does NOT block, hold, or run a resume loop. When a Cedar deny carries a
//! `require_hitl` `@advice` directive, the gateway nonetheless creates a
//! human-approval request on central via `POST /api/v1/hitl/service/requests`
//! (HITL-2) so operators see the pending request in the console, then returns
//! the same fail-CLOSED 403 it already returns — attaching
//! `X-Agentum-Hitl-Request-Id` so SDK-wired agents can poll for the grant.
//!
//! Auth reuses the **existing** `X-Agentum-Operator` HMAC scheme — the same
//! credential the central API already verifies (`verify_operator_header`). The
//! gateway already loads `operator_secret_hex` from config, so no new
//! credential format is introduced. As of AUTH-A the header builder is the
//! single `agentum_core::operator_hmac::build_operator_header` shared with the
//! PDP puller, so the gateway and PDP signers can no longer drift apart from
//! the central verifier.
//!
//! Fail-CLOSED at the call site: any transport error or non-2xx response still
//! yields a 403 deny (never a forward upstream), but with a distinct
//! `X-Agentum-Deny-Reason: require_hitl_create_failed` header and a WARN log so
//! the failure is operator-visible, not silently dropped.

use std::time::Duration;

use agentum_core::operator_hmac::build_operator_header;

/// Default per-create transport timeout for the S2S POST. The gateway never
/// holds the request, so this only caps how long the create call itself may
/// take before we fall through to the fail-CLOSED deny header.
pub const CREATE_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Operator credentials + central URL needed to create an approval request.
/// Built once at startup from `AgentumConfig` + env and carried (behind an
/// `Arc`) on the `EnforcerPipeline`.
#[derive(Clone)]
pub struct GatewayHitlConfig {
    /// Central base URL (e.g. `http://localhost:7071`). No trailing slash is
    /// assumed — the client trims it.
    pub central_url: String,
    pub operator_email: String,
    pub operator_role: String,
    pub operator_tenant: String,
    /// Raw 32-byte HMAC key (already hex-decoded from `operator_secret_hex`).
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
    timeout_seconds: Option<u64>,
    required_approvals: Option<u32>,
    advice_strings: &'a [String],
}

/// Minimal shape we read back from a 2xx create response. Central returns
/// `{"request_id": "...", ...}` on both 201 (new) and 200 (idempotent).
#[derive(serde::Deserialize)]
struct CreateServiceApprovalResponse {
    #[serde(default)]
    request_id: String,
}

/// S2S client that creates advisory HITL approval requests on central.
#[derive(Clone)]
pub struct GatewayHitlClient {
    client: reqwest::Client,
    config: GatewayHitlConfig,
}

/// Failure modes when creating a service approval request. Every variant maps
/// to a fail-CLOSED 403 with `X-Agentum-Deny-Reason: require_hitl_create_failed`.
#[derive(Debug, thiserror::Error)]
pub enum GatewayHitlError {
    #[error("transport error creating HITL request: {0}")]
    Transport(String),
    #[error("central rejected HITL create with status {status}: {body}")]
    Status { status: u16, body: String },
    #[error("central returned 2xx with no request_id")]
    MissingRequestId,
}

impl GatewayHitlClient {
    /// Build a client over a caller-supplied reqwest client (reused across
    /// requests) and the operator/central config.
    #[must_use]
    pub fn new(client: reqwest::Client, config: GatewayHitlConfig) -> Self {
        Self { client, config }
    }

    /// Build a client with an internally-constructed reqwest client carrying
    /// the create-request timeout. Returns `None` (HITL escalation disabled)
    /// when the central URL is empty.
    #[must_use]
    pub fn from_config(config: GatewayHitlConfig) -> Option<Self> {
        if config.central_url.trim().is_empty() {
            return None;
        }
        let client = reqwest::Client::builder()
            .timeout(CREATE_REQUEST_TIMEOUT)
            .build()
            .unwrap_or_default();
        Some(Self::new(client, config))
    }

    /// Create an advisory HITL approval request on central.
    ///
    /// Returns `Ok(request_id)` on a 2xx (201 new / 200 idempotent). Any other
    /// status, a transport error, or a 2xx with no `request_id` returns `Err`
    /// — the caller fail-CLOSES with a distinct deny-reason header.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_service_request(
        &self,
        agent_id: &str,
        action: &str,
        resource: &str,
        context: &serde_json::Value,
        tool: &str,
        args_hash: &str,
        timeout_seconds: Option<u64>,
        required_approvals: Option<u32>,
        advice_strings: &[String],
    ) -> Result<String, GatewayHitlError> {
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
            .map_err(|e| GatewayHitlError::Transport(e.to_string()))?;

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(GatewayHitlError::Status {
                status: status.as_u16(),
                body,
            });
        }

        let parsed: CreateServiceApprovalResponse = resp
            .json()
            .await
            .map_err(|e| GatewayHitlError::Transport(format!("response decode: {e}")))?;
        if parsed.request_id.is_empty() {
            return Err(GatewayHitlError::MissingRequestId);
        }
        Ok(parsed.request_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config(central_url: &str) -> GatewayHitlConfig {
        GatewayHitlConfig {
            central_url: central_url.to_string(),
            operator_email: "gateway@example.com".to_string(),
            operator_role: "operator".to_string(),
            operator_tenant: "tenant-1".to_string(),
            operator_secret_bytes: vec![0xABu8; 32],
        }
    }

    #[test]
    fn operator_header_is_stable_and_signed() {
        let secret = vec![0x11u8; 32];
        let h1 = build_operator_header("a@b.com", "operator", "t1", &secret);
        let h2 = build_operator_header("a@b.com", "operator", "t1", &secret);
        // Same 5-min window → identical header.
        assert_eq!(h1, h2);
        // Format: payload.hmac_hex
        let (payload, sig) = h1.rsplit_once('.').expect("has signature separator");
        assert!(payload.starts_with("a@b.com|operator|t1|"));
        assert_eq!(sig.len(), 64, "HMAC-SHA256 hex is 64 chars");
    }

    #[test]
    fn from_config_disabled_when_central_url_empty() {
        let mut cfg = test_config("");
        assert!(GatewayHitlClient::from_config(cfg.clone()).is_none());
        cfg.central_url = "   ".to_string();
        assert!(GatewayHitlClient::from_config(cfg).is_none());
    }

    #[test]
    fn from_config_enabled_when_central_url_present() {
        let cfg = test_config("http://localhost:7071");
        assert!(GatewayHitlClient::from_config(cfg).is_some());
    }

    #[tokio::test]
    async fn create_request_returns_request_id_on_201() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/api/v1/hitl/service/requests"))
            .and(wiremock::matchers::header_exists("x-agentum-operator"))
            .respond_with(
                wiremock::ResponseTemplate::new(201)
                    .set_body_string(r#"{"request_id":"req-123","status":"pending"}"#),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = GatewayHitlClient::new(reqwest::Client::new(), test_config(&server.uri()));
        let ctx = serde_json::json!({"path": "/v1/chat"});
        let res = client
            .create_service_request(
                "agent-1",
                "http.post",
                "api.openai.com",
                &ctx,
                "http.post",
                "deadbeef",
                Some(600),
                Some(2),
                &["require_hitl:approvals=2,timeout=600".to_string()],
            )
            .await;
        assert_eq!(res.expect("201 must be Ok"), "req-123");
    }

    #[tokio::test]
    async fn create_request_returns_request_id_on_200_idempotent() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_string(r#"{"request_id":"req-existing","idempotent":true}"#),
            )
            .mount(&server)
            .await;

        let client = GatewayHitlClient::new(reqwest::Client::new(), test_config(&server.uri()));
        let ctx = serde_json::json!({});
        let res = client
            .create_service_request(
                "agent-1",
                "http.post",
                "host",
                &ctx,
                "http.post",
                "h",
                None,
                None,
                &[],
            )
            .await;
        assert_eq!(res.expect("200 idempotent must be Ok"), "req-existing");
    }

    #[tokio::test]
    async fn create_request_errors_on_403() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .respond_with(wiremock::ResponseTemplate::new(403).set_body_string("forbidden"))
            .mount(&server)
            .await;

        let client = GatewayHitlClient::new(reqwest::Client::new(), test_config(&server.uri()));
        let ctx = serde_json::json!({});
        let res = client
            .create_service_request(
                "agent-1",
                "http.post",
                "host",
                &ctx,
                "http.post",
                "h",
                None,
                None,
                &[],
            )
            .await;
        match res {
            Err(GatewayHitlError::Status { status, .. }) => assert_eq!(status, 403),
            other => panic!("expected Status(403) error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn create_request_errors_on_transport_failure() {
        // Closed port → connection refused → Transport.
        let client = GatewayHitlClient::new(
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
                "http.post",
                "host",
                &ctx,
                "http.post",
                "h",
                None,
                None,
                &[],
            )
            .await;
        assert!(
            matches!(res, Err(GatewayHitlError::Transport(_))),
            "closed port must yield Transport error, got {res:?}"
        );
    }

    #[tokio::test]
    async fn create_request_errors_on_2xx_without_request_id() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .respond_with(
                wiremock::ResponseTemplate::new(201).set_body_string(r#"{"status":"ok"}"#),
            )
            .mount(&server)
            .await;

        let client = GatewayHitlClient::new(reqwest::Client::new(), test_config(&server.uri()));
        let ctx = serde_json::json!({});
        let res = client
            .create_service_request(
                "agent-1",
                "http.post",
                "host",
                &ctx,
                "http.post",
                "h",
                None,
                None,
                &[],
            )
            .await;
        assert!(
            matches!(res, Err(GatewayHitlError::MissingRequestId)),
            "2xx without request_id must error, got {res:?}"
        );
    }
}

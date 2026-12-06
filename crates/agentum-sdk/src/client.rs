use std::sync::RwLock;

use agentum_core::AgentumError;
use serde::{de::DeserializeOwned, Deserialize, Serialize};

/// Low-level HTTP client wrapping the Agentum REST API.
pub struct AgentumClient {
    base_url: String,
    http: reqwest::Client,
    /// API key sent as `X-API-Key` header for management API auth.
    api_key: Option<String>,
    /// Tenant UUID injected as `X-Tenant-ID` on every request.
    /// This is a hint — effective tenant is determined server-side.
    tenant_id: Option<String>,
    /// Bearer JWT for authenticated calls.
    /// Uses interior mutability so `SessionGuard` (held in `Arc`) can rotate it.
    token: RwLock<Option<String>>,
}

// ── Response types ────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterResponse {
    pub agent_id: String,
    pub name: String,
    pub status: String,
    pub public_key_pem: String,
    pub session_jwt: String,
}

/// End-user identity bound to a session.
///
/// `Trusted` — the SDK caller asserts `{id, email}`; Agentum trusts the
/// webapp's auth layer (the API-key tenant boundary prevents cross-tenant
/// impersonation).
///
/// `Verified` — the SDK forwards an end-user JWT which Agentum verifies
/// against the tenant's configured IdP (signature, `exp`, `aud`, `iss`).
#[derive(Debug, Clone)]
pub enum UserBinding {
    Trusted {
        id: String,
        email: String,
        attributes: Option<std::collections::BTreeMap<String, String>>,
    },
    Verified {
        token: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionResponse {
    pub session_id: String,
    pub agent_id: String,
    pub jwt: String,
    pub started_at: String,
    /// Tenant UUID for this session. Optional for backward compatibility.
    pub tenant_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicySimulateResponse {
    pub outcome: String,
    pub rule_id: Option<String>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Agent {
    pub agent_id: String,
    pub name: String,
    #[serde(default)]
    pub owner_email: String,
    #[serde(default)]
    pub purpose: String,
    #[serde(default)]
    pub framework: String,
    #[serde(default)]
    pub declared_tools: Vec<String>,
    #[serde(default)]
    pub data_classes: Vec<String>,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub updated_at: String,
    /// Tenant UUID this agent belongs to. Optional for backward compatibility.
    pub tenant_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    #[serde(default)]
    pub event_id: String,
    pub event_type: String,
    #[serde(default)]
    pub ts: String,
    pub agent_id: Option<String>,
    pub session_id: Option<String>,
    pub outcome: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub alert_id: String,
    #[serde(default)]
    pub ts: String,
    pub agent_id: Option<String>,
    #[serde(default)]
    pub alert_type: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub acked: bool,
    pub acked_by: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialLease {
    pub lease_id: String,
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub service_name: String,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub expires_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowAgent {
    pub shadow_id: String,
    pub source_ip: Option<String>,
    pub endpoint: Option<String>,
    #[serde(default)]
    pub first_seen: String,
    #[serde(default)]
    pub last_seen: String,
    #[serde(default)]
    pub request_count: u64,
    #[serde(default)]
    pub promoted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpServer {
    pub server_id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub auth_type: String,
    #[serde(default)]
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HitlRequest {
    pub request_id: String,
    pub agent_id: String,
    pub session_id: Option<String>,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub resource: String,
    pub reason: Option<String>,
    #[serde(default)]
    pub status: String,
    pub decided_by: Option<String>,
    pub decision_reason: Option<String>,
    #[serde(default)]
    pub created_at: String,
    pub decided_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelegationResponse {
    #[serde(default)]
    pub delegation_token: String,
    #[serde(default)]
    pub expires_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelegationVerifyResponse {
    pub valid: bool,
    pub delegator_id: Option<String>,
    pub delegate_id: Option<String>,
    #[serde(default)]
    pub scope: Vec<String>,
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub version: Option<String>,
    pub uptime_seconds: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceReport {
    pub agent_id: String,
    pub compliant: bool,
    #[serde(default)]
    pub issues: Vec<String>,
    #[serde(default)]
    pub checked_at: String,
}

// ── Client impl ───────────────────────────────────────────────────────────────

impl AgentumClient {
    /// Create a client pointing at the Agentum API.
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            http: reqwest::Client::new(),
            api_key: None,
            tenant_id: None,
            token: RwLock::new(None),
        }
    }

    /// Return the base URL this client is configured against.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Set the API key for management API auth (builder — consuming).
    pub fn with_api_key(mut self, key: impl Into<String>) -> Self {
        self.api_key = Some(key.into());
        self
    }

    /// Scope all requests to a specific tenant (builder — consuming).
    ///
    /// Injects `X-Tenant-ID: <tenant_id>` on every request.
    /// This is a hint — effective tenant is determined server-side by the API key config.
    pub fn with_tenant_id(mut self, tenant_id: impl Into<String>) -> Self {
        self.tenant_id = Some(tenant_id.into());
        self
    }

    /// Set Bearer JWT for authenticated requests (builder — consuming).
    pub fn with_token(self, token: impl Into<String>) -> Self {
        self.set_token(token);
        self
    }

    /// Set Bearer JWT via shared reference — usable when held inside `Arc`.
    pub fn set_token(&self, token: impl Into<String>) {
        *self.token.write().unwrap() = Some(token.into());
    }

    /// Clear the Bearer JWT.
    pub fn clear_token(&self) {
        *self.token.write().unwrap() = None;
    }

    /// Return the currently stored Bearer JWT, if any.
    pub fn get_token(&self) -> Option<String> {
        self.token.read().unwrap().clone()
    }

    fn auth_header(&self) -> Option<String> {
        self.token
            .read()
            .unwrap()
            .as_ref()
            .map(|t| format!("Bearer {t}"))
    }

    /// Attach `X-API-Key`, `X-Tenant-ID`, and/or `Authorization` headers to a request builder.
    fn apply_auth_headers(&self, mut req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if let Some(key) = &self.api_key {
            req = req.header("X-API-Key", key.as_str());
        }
        if let Some(tid) = &self.tenant_id {
            req = req.header("X-Tenant-ID", tid.as_str());
        }
        if let Some(auth) = self.auth_header() {
            req = req.header("Authorization", auth);
        }
        req
    }

    fn url(&self, path: &str) -> String {
        format!("{}/api/v1/{}", self.base_url, path)
    }

    /// Send a pre-built request and deserialize a JSON response body.
    async fn send_request<T: DeserializeOwned>(
        &self,
        req: reqwest::RequestBuilder,
    ) -> Result<T, AgentumError> {
        let resp = self
            .apply_auth_headers(req)
            .send()
            .await
            .map_err(|e| AgentumError::Http(e.to_string()))?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let text = resp.text().await.unwrap_or_default();
            return Err(AgentumError::Http(format!("{status}: {text}")));
        }

        resp.json::<T>()
            .await
            .map_err(|e| AgentumError::Http(e.to_string()))
    }

    /// Send a pre-built request, expecting a success status and discarding the body.
    async fn send_void(&self, req: reqwest::RequestBuilder) -> Result<(), AgentumError> {
        let resp = self
            .apply_auth_headers(req)
            .send()
            .await
            .map_err(|e| AgentumError::Http(e.to_string()))?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let text = resp.text().await.unwrap_or_default();
            return Err(AgentumError::Http(format!("{status}: {text}")));
        }

        Ok(())
    }

    /// GET `path` and deserialize the JSON response.
    async fn _get<T: DeserializeOwned>(&self, path: &str) -> Result<T, AgentumError> {
        self.send_request(self.http.get(self.url(path))).await
    }

    /// GET `path`, deserialize to `serde_json::Value`, then unwrap a list.
    /// Handles both bare-array and `{ "<key>": [...] }` server responses.
    async fn _get_list<T: DeserializeOwned>(
        &self,
        path: &str,
        key: &str,
    ) -> Result<Vec<T>, AgentumError> {
        let value: serde_json::Value = self._get(path).await?;
        let arr = if value.is_array() {
            value
        } else {
            value
                .get(key)
                .cloned()
                .unwrap_or(serde_json::Value::Array(vec![]))
        };
        serde_json::from_value(arr).map_err(|e| AgentumError::Http(e.to_string()))
    }

    /// POST JSON body to `path` and deserialize the response.
    async fn _post<T: DeserializeOwned>(
        &self,
        path: &str,
        body: serde_json::Value,
    ) -> Result<T, AgentumError> {
        self.send_request(self.http.post(self.url(path)).json(&body))
            .await
    }

    /// POST to `path` (no body) and discard the response body.
    async fn _post_void(&self, path: &str) -> Result<(), AgentumError> {
        self.send_void(self.http.post(self.url(path))).await
    }

    /// PUT JSON body to `path` and deserialize the response.
    async fn _put<T: DeserializeOwned>(
        &self,
        path: &str,
        body: serde_json::Value,
    ) -> Result<T, AgentumError> {
        self.send_request(self.http.put(self.url(path)).json(&body))
            .await
    }

    /// DELETE `path` and discard the response body.
    async fn _delete(&self, path: &str) -> Result<(), AgentumError> {
        self.send_void(self.http.delete(self.url(path))).await
    }

    // ── Health ────────────────────────────────────────────────────────────────

    /// Check if the Agentum API is reachable and healthy.
    pub async fn health(&self) -> Result<HealthResponse, AgentumError> {
        self.send_request(self.http.get(format!("{}/health", self.base_url)))
            .await
    }

    // ── Agents ────────────────────────────────────────────────────────────────

    /// Register a new agent. Returns the agent details + initial session JWT.
    pub async fn register_agent(
        &self,
        name: &str,
        owner_email: &str,
        purpose: &str,
    ) -> Result<RegisterResponse, AgentumError> {
        let body = serde_json::json!({
            "name": name,
            "owner_email": owner_email,
            "purpose": purpose,
            "framework": "agentum-sdk",
            "declared_tools": [],
            "data_classes": [],
        });
        self._post("agents", body).await
    }

    /// Fetch a single agent by ID.
    pub async fn get_agent(&self, agent_id: &str) -> Result<Agent, AgentumError> {
        self._get(&format!("agents/{agent_id}")).await
    }

    /// ENG-3: onboarding-readiness preflight. Returns the raw verdict JSON
    /// (`{ ready, would_deny, degraded, resolved_dimensions, decision, action,
    /// resource, warnings }`) so the CLI can render it without coupling the SDK
    /// to the API's internal response struct. Additive.
    pub async fn get_onboarding_readiness(
        &self,
        agent_id: &str,
    ) -> Result<serde_json::Value, AgentumError> {
        self._get(&format!("agents/{agent_id}/onboarding-readiness"))
            .await
    }

    /// List all registered agents.
    pub async fn list_agents(&self) -> Result<Vec<Agent>, AgentumError> {
        self._get_list("agents", "agents").await
    }

    /// Update mutable fields on an existing agent record.
    pub async fn update_agent(
        &self,
        agent_id: &str,
        fields: serde_json::Value,
    ) -> Result<Agent, AgentumError> {
        self._put(&format!("agents/{agent_id}"), fields).await
    }

    /// Trigger the kill-switch: revoke all credentials and quarantine the agent.
    pub async fn kill_agent(&self, agent_id: &str) -> Result<Agent, AgentumError> {
        self._post(&format!("agents/{agent_id}/kill"), serde_json::Value::Null)
            .await
    }

    // ── Sessions ──────────────────────────────────────────────────────────────

    /// Start a new session for the given agent.
    pub async fn start_session(&self, agent_id: &str) -> Result<SessionResponse, AgentumError> {
        self.start_session_with_user(agent_id, None).await
    }

    /// Start a session bound to an end-user identity.
    ///
    /// See [`UserBinding`] for the two supported modes (trusted vs verified).
    /// A `None` binding is equivalent to [`start_session`].
    pub async fn start_session_with_user(
        &self,
        agent_id: &str,
        user: Option<&UserBinding>,
    ) -> Result<SessionResponse, AgentumError> {
        let mut body = serde_json::json!({ "agent_id": agent_id });
        if let Some(u) = user {
            match u {
                UserBinding::Trusted {
                    id,
                    email,
                    attributes,
                } => {
                    let mut inner = serde_json::json!({ "id": id, "email": email });
                    if let Some(attrs) = attributes {
                        inner["attributes"] = serde_json::json!(attrs);
                    }
                    body["user"] = inner;
                }
                UserBinding::Verified { token } => {
                    body["user_token"] = serde_json::json!(token);
                }
            }
        }
        self._post("sessions", body).await
    }

    /// End a session.
    pub async fn end_session(&self, session_id: &str) -> Result<(), AgentumError> {
        self._post_void(&format!("sessions/{session_id}/end")).await
    }

    /// Fetch details for a single session.
    pub async fn get_session(&self, session_id: &str) -> Result<SessionResponse, AgentumError> {
        self._get(&format!("sessions/{session_id}")).await
    }

    /// List all sessions.
    pub async fn list_sessions(&self) -> Result<Vec<SessionResponse>, AgentumError> {
        self._get_list("sessions", "sessions").await
    }

    // ── Policy ────────────────────────────────────────────────────────────────

    /// Check if a tool is allowed for the current agent + session.
    pub async fn simulate_policy(
        &self,
        agent_id: &str,
        action: &str,
        resource: &str,
    ) -> Result<PolicySimulateResponse, AgentumError> {
        let body = serde_json::json!({
            "agent_id": agent_id,
            "action": action,
            "resource": resource,
        });
        self._post("policies/simulate", body).await
    }

    /// Convenience wrapper that returns `true` when the simulated policy allows the action.
    pub async fn is_allowed(
        &self,
        agent_id: &str,
        action: &str,
        resource: &str,
    ) -> Result<bool, AgentumError> {
        Ok(self
            .simulate_policy(agent_id, action, resource)
            .await?
            .outcome
            == "Allow")
    }

    // ── Audit ─────────────────────────────────────────────────────────────────

    /// Fetch recent audit events.
    pub async fn list_audit(&self) -> Result<Vec<AuditEvent>, AgentumError> {
        self._get_list("audit", "events").await
    }

    /// Ingest a single audit event. Best-effort — errors are silently ignored.
    pub async fn ingest_audit_event(
        &self,
        agent_id: &str,
        session_id: &str,
        event_type: &str,
        details: Option<&str>,
    ) {
        let body = serde_json::json!({
            "agent_id": agent_id,
            "session_id": session_id,
            "event_type": event_type,
            "details": details.unwrap_or(""),
            "outcome": "ok",
        });
        let _ = self._post::<serde_json::Value>("audit/ingest", body).await;
    }

    // ── Alerts ────────────────────────────────────────────────────────────────

    /// List security alerts.
    pub async fn list_alerts(&self) -> Result<Vec<Alert>, AgentumError> {
        self._get_list("alerts", "alerts").await
    }

    /// Acknowledge an alert.
    pub async fn ack_alert(
        &self,
        alert_id: &str,
        acked_by: Option<&str>,
    ) -> Result<Alert, AgentumError> {
        let mut body = serde_json::json!({});
        if let Some(by) = acked_by {
            body["acked_by"] = serde_json::Value::String(by.to_string());
        }
        self._post(&format!("alerts/{alert_id}/ack"), body).await
    }

    // ── Vault / Credentials ───────────────────────────────────────────────────

    /// Issue a short-lived vault credential for an agent and service.
    pub async fn issue_credential(
        &self,
        agent_id: &str,
        service_name: &str,
    ) -> Result<CredentialLease, AgentumError> {
        let body = serde_json::json!({
            "agent_id": agent_id,
            "service_name": service_name,
        });
        self._post("vault/issue", body).await
    }

    /// Revoke a vault credential lease before its TTL expires.
    pub async fn revoke_credential(&self, lease_id: &str) -> Result<(), AgentumError> {
        self._delete(&format!("vault/leases/{lease_id}")).await
    }

    /// List vault leases, optionally filtered by agent.
    pub async fn list_vault_leases(&self) -> Result<Vec<CredentialLease>, AgentumError> {
        self._get_list("vault/leases", "leases").await
    }

    // ── Shadow Agents ─────────────────────────────────────────────────────────

    /// List detected shadow (unregistered) agents.
    pub async fn list_shadow_agents(&self) -> Result<Vec<ShadowAgent>, AgentumError> {
        self._get_list("shadow", "shadow_agents").await
    }

    /// Promote a shadow agent to a fully registered agent.
    pub async fn promote_shadow_agent(
        &self,
        shadow_id: &str,
    ) -> Result<RegisterResponse, AgentumError> {
        self._post(
            &format!("shadow/{shadow_id}/promote"),
            serde_json::Value::Null,
        )
        .await
    }

    // ── MCP Servers ───────────────────────────────────────────────────────────

    /// List registered MCP servers.
    pub async fn list_mcp_servers(&self) -> Result<Vec<McpServer>, AgentumError> {
        self._get_list("mcp/servers", "servers").await
    }

    /// Fetch a single MCP server by ID.
    pub async fn get_mcp_server(&self, server_id: &str) -> Result<McpServer, AgentumError> {
        self._get(&format!("mcp/servers/{server_id}")).await
    }

    // ── HITL (Human-in-the-Loop) ──────────────────────────────────────────────

    /// List pending HITL approval requests.
    pub async fn list_hitl_requests(&self) -> Result<Vec<HitlRequest>, AgentumError> {
        self._get_list("hitl/requests", "requests").await
    }

    /// Fetch a single HITL request by ID.
    pub async fn get_hitl_request(&self, request_id: &str) -> Result<HitlRequest, AgentumError> {
        self._get(&format!("hitl/requests/{request_id}")).await
    }

    /// Submit a human decision on a HITL request.
    pub async fn decide_hitl_request(
        &self,
        request_id: &str,
        decision: &str,
        reason: Option<&str>,
    ) -> Result<HitlRequest, AgentumError> {
        let mut body = serde_json::json!({ "decision": decision });
        if let Some(r) = reason {
            body["reason"] = serde_json::Value::String(r.to_string());
        }
        self._post(&format!("hitl/requests/{request_id}/decide"), body)
            .await
    }

    // ── Delegation ────────────────────────────────────────────────────────────

    /// Issue a delegation token allowing `delegate_id` to act on behalf of `agent_id`.
    pub async fn issue_delegation(
        &self,
        agent_id: &str,
        delegate_id: &str,
        scope: &[&str],
    ) -> Result<DelegationResponse, AgentumError> {
        let body = serde_json::json!({
            "delegate_id": delegate_id,
            "scope": scope,
        });
        self._post(&format!("agents/{agent_id}/delegate"), body)
            .await
    }

    /// Verify a delegation JWT for the given agent.
    pub async fn verify_delegation(
        &self,
        agent_id: &str,
        token: &str,
    ) -> Result<DelegationVerifyResponse, AgentumError> {
        self.send_request(
            self.http
                .get(self.url(&format!("agents/{agent_id}/delegate/verify")))
                .query(&[("token", token)]),
        )
        .await
    }

    // ── Compliance ────────────────────────────────────────────────────────────

    /// Fetch the compliance report for all agents.
    pub async fn list_compliance_report(&self) -> Result<Vec<ComplianceReport>, AgentumError> {
        self._get_list("compliance/report", "report").await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;

    async fn spawn_test_server(
        status_code: u16,
        reason: &str,
        body: &str,
    ) -> (String, oneshot::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let response_body = body.to_string();
        let response_reason = reason.to_string();
        let (tx, rx) = oneshot::channel();

        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let request = read_http_request(&mut socket).await;
            let _ = tx.send(request);

            let response = format!(
                "HTTP/1.1 {status_code} {response_reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                response_body.len(),
                response_body
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        });

        (format!("http://{addr}"), rx)
    }

    async fn read_http_request(socket: &mut tokio::net::TcpStream) -> String {
        let mut buffer = Vec::new();
        let mut temp = [0_u8; 1024];
        let mut header_end = None;
        let mut content_length = 0_usize;

        loop {
            let read = socket.read(&mut temp).await.unwrap();
            if read == 0 {
                break;
            }
            buffer.extend_from_slice(&temp[..read]);

            if header_end.is_none() {
                if let Some(pos) = find_header_end(&buffer) {
                    header_end = Some(pos);
                    content_length = parse_content_length(&buffer[..pos]);
                }
            }

            if let Some(pos) = header_end {
                let total_needed = pos + content_length;
                if buffer.len() >= total_needed {
                    break;
                }
            }
        }

        String::from_utf8_lossy(&buffer).into_owned()
    }

    fn find_header_end(buffer: &[u8]) -> Option<usize> {
        buffer
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|pos| pos + 4)
    }

    fn parse_content_length(headers: &[u8]) -> usize {
        let headers = String::from_utf8_lossy(headers);
        headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                if name.eq_ignore_ascii_case("content-length") {
                    value.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0)
    }

    // ── Original tests (preserved) ────────────────────────────────────────────

    #[tokio::test]
    async fn simulate_policy_returns_decoded_response_on_success() {
        let body = r#"{"outcome":"Allow","rule_id":"rule-1","reason":null}"#;
        let (base_url, request_rx) = spawn_test_server(200, "OK", body).await;
        let client = AgentumClient::new(base_url).with_token("jwt.token");

        let response = client
            .simulate_policy("agent-1", "http.get", "https://example.com")
            .await
            .unwrap();

        assert_eq!(response.outcome, "Allow");
        assert_eq!(response.rule_id.as_deref(), Some("rule-1"));

        let request = request_rx.await.unwrap();
        let request_lower = request.to_ascii_lowercase();
        assert!(request.starts_with("POST /api/v1/policies/simulate HTTP/1.1"));
        assert!(request_lower.contains("authorization: bearer jwt.token"));
        assert!(request.contains(r#""agent_id":"agent-1""#));
    }

    #[tokio::test]
    async fn simulate_policy_returns_http_error_on_non_success() {
        let (base_url, _request_rx) = spawn_test_server(403, "Forbidden", "policy denied").await;
        let client = AgentumClient::new(base_url);

        let err = client
            .simulate_policy("agent-1", "http.delete", "https://example.com")
            .await
            .unwrap_err();

        assert!(matches!(
            err,
            AgentumError::Http(message) if message == "403: policy denied"
        ));
    }

    #[tokio::test]
    async fn is_allowed_maps_allow_and_deny_outcomes() {
        let (allow_url, _allow_request_rx) = spawn_test_server(
            200,
            "OK",
            r#"{"outcome":"Allow","rule_id":null,"reason":null}"#,
        )
        .await;
        let allow_client = AgentumClient::new(allow_url);
        assert!(allow_client
            .is_allowed("agent-1", "http.get", "https://example.com")
            .await
            .unwrap());

        let (deny_url, _deny_request_rx) = spawn_test_server(
            200,
            "OK",
            r#"{"outcome":"Deny","rule_id":null,"reason":"blocked"}"#,
        )
        .await;
        let deny_client = AgentumClient::new(deny_url);
        assert!(!deny_client
            .is_allowed("agent-1", "http.post", "https://example.com")
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn end_session_accepts_empty_success_response() {
        let (base_url, request_rx) = spawn_test_server(204, "No Content", "").await;
        let client = AgentumClient::new(base_url);

        client.end_session("sess-123").await.unwrap();

        let request = request_rx.await.unwrap();
        assert!(request.starts_with("POST /api/v1/sessions/sess-123/end HTTP/1.1"));
    }

    #[tokio::test]
    async fn end_session_returns_http_error_on_non_success() {
        let (base_url, _request_rx) =
            spawn_test_server(500, "Internal Server Error", "cleanup failed").await;
        let client = AgentumClient::new(base_url);

        let err = client.end_session("sess-123").await.unwrap_err();

        assert!(matches!(
            err,
            AgentumError::Http(message) if message == "500: cleanup failed"
        ));
    }

    #[tokio::test]
    async fn with_api_key_sends_x_api_key_header() {
        let body = r#"{"outcome":"Allow","rule_id":null,"reason":null}"#;
        let (base_url, request_rx) = spawn_test_server(200, "OK", body).await;
        let client = AgentumClient::new(base_url).with_api_key("sk-test-key");

        client
            .simulate_policy("agent-1", "http.get", "https://example.com")
            .await
            .unwrap();

        let request = request_rx.await.unwrap();
        let request_lower = request.to_ascii_lowercase();
        assert!(request_lower.contains("x-api-key: sk-test-key"));
    }

    #[tokio::test]
    async fn api_key_and_token_both_sent_when_configured() {
        let body = r#"{"outcome":"Allow","rule_id":null,"reason":null}"#;
        let (base_url, request_rx) = spawn_test_server(200, "OK", body).await;
        let client = AgentumClient::new(base_url)
            .with_api_key("sk-mgmt-key")
            .with_token("bearer.jwt");

        client
            .simulate_policy("agent-1", "http.get", "https://example.com")
            .await
            .unwrap();

        let request = request_rx.await.unwrap();
        let request_lower = request.to_ascii_lowercase();
        assert!(request_lower.contains("x-api-key: sk-mgmt-key"));
        assert!(request_lower.contains("authorization: bearer bearer.jwt"));
    }

    #[tokio::test]
    async fn set_token_via_shared_ref_is_reflected_on_next_request() {
        let body = r#"{"outcome":"Allow","rule_id":null,"reason":null}"#;
        let (base_url, request_rx) = spawn_test_server(200, "OK", body).await;
        let client = std::sync::Arc::new(AgentumClient::new(base_url));

        client.set_token("arc-set-jwt");

        client
            .simulate_policy("agent-1", "http.get", "https://example.com")
            .await
            .unwrap();

        let request = request_rx.await.unwrap();
        let request_lower = request.to_ascii_lowercase();
        assert!(request_lower.contains("authorization: bearer arc-set-jwt"));
    }

    #[tokio::test]
    async fn session_guard_new_does_not_mutate_shared_client_token() {
        let sess_body = r#"{"session_id":"sess-guard","agent_id":"ag-a","jwt":"session.jwt.value","started_at":"2024-01-01T00:00:00Z"}"#;
        let (base_url, _rx) = spawn_test_server(200, "OK", sess_body).await;

        let client = std::sync::Arc::new(AgentumClient::new(base_url).with_token("management.jwt"));
        assert_eq!(client.get_token().as_deref(), Some("management.jwt"));

        let guard = crate::session_guard::SessionGuard::new(client.clone(), "ag-a")
            .await
            .unwrap();

        assert_eq!(guard.jwt, "session.jwt.value");
        assert_eq!(
            client.get_token().as_deref(),
            Some("management.jwt"),
            "SessionGuard::new must not overwrite the caller's token"
        );
    }

    // ── New endpoint tests ────────────────────────────────────────────────────

    #[tokio::test]
    async fn health_returns_decoded_response() {
        let body = r#"{"status":"ok","version":"1.2.3","uptime_seconds":42}"#;
        // health() calls /health (not /api/v1/health), so spawn a server and accept
        // any GET request on that port
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<String>();
        let response_body = body.to_string();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let req = read_http_request(&mut socket).await;
            let _ = tx.send(req);
            let resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                response_body.len(), response_body
            );
            socket.write_all(resp.as_bytes()).await.unwrap();
        });
        let base_url = format!("http://{addr}");
        let client = AgentumClient::new(base_url);
        let h = client.health().await.unwrap();
        assert_eq!(h.status, "ok");
        assert_eq!(h.version.as_deref(), Some("1.2.3"));
        let request = rx.await.unwrap();
        assert!(request.starts_with("GET /health HTTP/1.1"));
    }

    #[tokio::test]
    async fn get_agent_returns_decoded_response() {
        let body = r#"{"agent_id":"a-1","name":"test-bot","status":"active"}"#;
        let (base_url, request_rx) = spawn_test_server(200, "OK", body).await;
        let client = AgentumClient::new(base_url);
        let agent = client.get_agent("a-1").await.unwrap();
        assert_eq!(agent.agent_id, "a-1");
        assert_eq!(agent.name, "test-bot");
        let request = request_rx.await.unwrap();
        assert!(request.starts_with("GET /api/v1/agents/a-1 HTTP/1.1"));
    }

    #[tokio::test]
    async fn list_agents_handles_bare_array_response() {
        let body = r#"[{"agent_id":"a-1","name":"bot1"},{"agent_id":"a-2","name":"bot2"}]"#;
        let (base_url, request_rx) = spawn_test_server(200, "OK", body).await;
        let client = AgentumClient::new(base_url);
        let agents = client.list_agents().await.unwrap();
        assert_eq!(agents.len(), 2);
        assert_eq!(agents[0].agent_id, "a-1");
        let request = request_rx.await.unwrap();
        assert!(request.starts_with("GET /api/v1/agents HTTP/1.1"));
    }

    #[tokio::test]
    async fn list_agents_handles_wrapped_response() {
        let body = r#"{"agents":[{"agent_id":"a-3","name":"bot3"}]}"#;
        let (base_url, _rx) = spawn_test_server(200, "OK", body).await;
        let client = AgentumClient::new(base_url);
        let agents = client.list_agents().await.unwrap();
        assert_eq!(agents.len(), 1);
        assert_eq!(agents[0].agent_id, "a-3");
    }

    #[tokio::test]
    async fn kill_agent_calls_correct_url() {
        let body = r#"{"agent_id":"a-1","name":"bot","status":"killed"}"#;
        let (base_url, request_rx) = spawn_test_server(200, "OK", body).await;
        let client = AgentumClient::new(base_url);
        let agent = client.kill_agent("a-1").await.unwrap();
        assert_eq!(agent.status, "killed");
        let request = request_rx.await.unwrap();
        assert!(request.starts_with("POST /api/v1/agents/a-1/kill HTTP/1.1"));
    }

    #[tokio::test]
    async fn get_session_returns_decoded_response() {
        let body = r#"{"session_id":"s-1","agent_id":"a-1","jwt":"tok","started_at":"2024-01-01T00:00:00Z"}"#;
        let (base_url, request_rx) = spawn_test_server(200, "OK", body).await;
        let client = AgentumClient::new(base_url);
        let sess = client.get_session("s-1").await.unwrap();
        assert_eq!(sess.session_id, "s-1");
        let request = request_rx.await.unwrap();
        assert!(request.starts_with("GET /api/v1/sessions/s-1 HTTP/1.1"));
    }

    #[tokio::test]
    async fn list_sessions_handles_wrapped_response() {
        let body =
            r#"{"sessions":[{"session_id":"s-1","agent_id":"a-1","jwt":"tok","started_at":""}]}"#;
        let (base_url, _rx) = spawn_test_server(200, "OK", body).await;
        let client = AgentumClient::new(base_url);
        let sessions = client.list_sessions().await.unwrap();
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].session_id, "s-1");
    }

    #[tokio::test]
    async fn list_audit_handles_bare_array() {
        let body = r#"[{"event_type":"tool_call","agent_id":"a-1","session_id":"s-1"}]"#;
        let (base_url, request_rx) = spawn_test_server(200, "OK", body).await;
        let client = AgentumClient::new(base_url);
        let events = client.list_audit().await.unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, "tool_call");
        let request = request_rx.await.unwrap();
        assert!(request.starts_with("GET /api/v1/audit HTTP/1.1"));
    }

    #[tokio::test]
    async fn list_alerts_handles_wrapped_response() {
        let body = r#"{"alerts":[{"alert_id":"al-1","acked":false}]}"#;
        let (base_url, _rx) = spawn_test_server(200, "OK", body).await;
        let client = AgentumClient::new(base_url);
        let alerts = client.list_alerts().await.unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].alert_id, "al-1");
    }

    #[tokio::test]
    async fn ack_alert_calls_correct_url() {
        let body = r#"{"alert_id":"al-1","acked":true}"#;
        let (base_url, request_rx) = spawn_test_server(200, "OK", body).await;
        let client = AgentumClient::new(base_url);
        let alert = client.ack_alert("al-1", Some("admin")).await.unwrap();
        assert!(alert.acked);
        let request = request_rx.await.unwrap();
        assert!(request.starts_with("POST /api/v1/alerts/al-1/ack HTTP/1.1"));
        assert!(request.contains(r#""acked_by":"admin""#));
    }

    #[tokio::test]
    async fn issue_credential_calls_vault_issue() {
        let body = r#"{"lease_id":"l-1","agent_id":"a-1","service_name":"stripe","value":"s3cr3t","expires_at":"2024-01-01T01:00:00Z"}"#;
        let (base_url, request_rx) = spawn_test_server(200, "OK", body).await;
        let client = AgentumClient::new(base_url);
        let lease = client.issue_credential("a-1", "stripe").await.unwrap();
        assert_eq!(lease.lease_id, "l-1");
        let request = request_rx.await.unwrap();
        assert!(request.starts_with("POST /api/v1/vault/issue HTTP/1.1"));
    }

    #[tokio::test]
    async fn revoke_credential_calls_delete() {
        let (base_url, request_rx) = spawn_test_server(204, "No Content", "").await;
        let client = AgentumClient::new(base_url);
        client.revoke_credential("l-1").await.unwrap();
        let request = request_rx.await.unwrap();
        assert!(request.starts_with("DELETE /api/v1/vault/leases/l-1 HTTP/1.1"));
    }

    #[tokio::test]
    async fn list_shadow_agents_handles_wrapped_response() {
        let body = r#"{"shadow_agents":[{"shadow_id":"sh-1","promoted":false}]}"#;
        let (base_url, _rx) = spawn_test_server(200, "OK", body).await;
        let client = AgentumClient::new(base_url);
        let shadows = client.list_shadow_agents().await.unwrap();
        assert_eq!(shadows.len(), 1);
        assert_eq!(shadows[0].shadow_id, "sh-1");
    }

    #[tokio::test]
    async fn list_mcp_servers_handles_wrapped_response() {
        let body = r#"{"servers":[{"server_id":"mcp-1","name":"stripe-mcp"}]}"#;
        let (base_url, request_rx) = spawn_test_server(200, "OK", body).await;
        let client = AgentumClient::new(base_url);
        let servers = client.list_mcp_servers().await.unwrap();
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].server_id, "mcp-1");
        let request = request_rx.await.unwrap();
        assert!(request.starts_with("GET /api/v1/mcp/servers HTTP/1.1"));
    }

    #[tokio::test]
    async fn get_mcp_server_calls_correct_url() {
        let body = r#"{"server_id":"mcp-1","name":"stripe-mcp"}"#;
        let (base_url, request_rx) = spawn_test_server(200, "OK", body).await;
        let client = AgentumClient::new(base_url);
        let server = client.get_mcp_server("mcp-1").await.unwrap();
        assert_eq!(server.server_id, "mcp-1");
        let request = request_rx.await.unwrap();
        assert!(request.starts_with("GET /api/v1/mcp/servers/mcp-1 HTTP/1.1"));
    }

    #[tokio::test]
    async fn list_hitl_requests_handles_wrapped_response() {
        let body = r#"{"requests":[{"request_id":"h-1","agent_id":"a-1","status":"pending","action":"approve","resource":"x"}]}"#;
        let (base_url, request_rx) = spawn_test_server(200, "OK", body).await;
        let client = AgentumClient::new(base_url);
        let requests = client.list_hitl_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].request_id, "h-1");
        let request = request_rx.await.unwrap();
        assert!(request.starts_with("GET /api/v1/hitl/requests HTTP/1.1"));
    }

    #[tokio::test]
    async fn decide_hitl_request_sends_correct_body() {
        let body = r#"{"request_id":"h-1","agent_id":"a-1","status":"approved","action":"approve","resource":"x"}"#;
        let (base_url, request_rx) = spawn_test_server(200, "OK", body).await;
        let client = AgentumClient::new(base_url);
        let hitl = client
            .decide_hitl_request("h-1", "approve", Some("looks good"))
            .await
            .unwrap();
        assert_eq!(hitl.status, "approved");
        let request = request_rx.await.unwrap();
        assert!(request.starts_with("POST /api/v1/hitl/requests/h-1/decide HTTP/1.1"));
        assert!(request.contains(r#""decision":"approve""#));
        assert!(request.contains(r#""reason":"looks good""#));
    }

    #[tokio::test]
    async fn issue_delegation_calls_correct_url() {
        let body = r#"{"delegation_token":"signed.jwt","expires_at":"2024-01-01T01:00:00Z"}"#;
        let (base_url, request_rx) = spawn_test_server(200, "OK", body).await;
        let client = AgentumClient::new(base_url);
        let del = client
            .issue_delegation("a-1", "a-2", &["tool:search"])
            .await
            .unwrap();
        assert_eq!(del.delegation_token, "signed.jwt");
        let request = request_rx.await.unwrap();
        assert!(request.starts_with("POST /api/v1/agents/a-1/delegate HTTP/1.1"));
    }

    // ── Session-user binding ──────────────────────────────────────────────────

    #[tokio::test]
    async fn start_session_with_user_trusted_forwards_user_object() {
        let sess =
            r#"{"session_id":"s-u","agent_id":"a1","jwt":"j","started_at":"2024-01-01T00:00:00Z"}"#;
        let (base_url, rx) = spawn_test_server(200, "OK", sess).await;
        let client = AgentumClient::new(base_url);
        let mut attrs = std::collections::BTreeMap::new();
        attrs.insert("role".to_string(), "admin".to_string());
        client
            .start_session_with_user(
                "a1",
                Some(&UserBinding::Trusted {
                    id: "u1".into(),
                    email: "u@corp.example".into(),
                    attributes: Some(attrs),
                }),
            )
            .await
            .unwrap();
        let req = rx.await.unwrap();
        assert!(
            req.contains("\"user\":"),
            "request must carry `user` key: {req}"
        );
        assert!(req.contains("\"id\":\"u1\""), "{req}");
        assert!(req.contains("\"email\":\"u@corp.example\""), "{req}");
        assert!(!req.contains("\"user_token\""), "{req}");
    }

    #[tokio::test]
    async fn start_session_with_user_verified_forwards_user_token() {
        let sess =
            r#"{"session_id":"s-v","agent_id":"a1","jwt":"j","started_at":"2024-01-01T00:00:00Z"}"#;
        let (base_url, rx) = spawn_test_server(200, "OK", sess).await;
        let client = AgentumClient::new(base_url);
        client
            .start_session_with_user(
                "a1",
                Some(&UserBinding::Verified {
                    token: "eyJ.verified.jwt".into(),
                }),
            )
            .await
            .unwrap();
        let req = rx.await.unwrap();
        assert!(req.contains("\"user_token\":\"eyJ.verified.jwt\""), "{req}");
        assert!(!req.contains("\"user\":{"), "{req}");
    }

    #[tokio::test]
    async fn start_session_no_user_omits_both_keys() {
        let sess =
            r#"{"session_id":"s","agent_id":"a1","jwt":"j","started_at":"2024-01-01T00:00:00Z"}"#;
        let (base_url, rx) = spawn_test_server(200, "OK", sess).await;
        let client = AgentumClient::new(base_url);
        client.start_session("a1").await.unwrap();
        let req = rx.await.unwrap();
        assert!(!req.contains("\"user\":"), "{req}");
        assert!(!req.contains("\"user_token\""), "{req}");
    }

    #[tokio::test]
    async fn list_compliance_report_handles_bare_array() {
        let body = r#"[{"agent_id":"a-1","compliant":true,"issues":[],"checked_at":""}]"#;
        let (base_url, request_rx) = spawn_test_server(200, "OK", body).await;
        let client = AgentumClient::new(base_url);
        let report = client.list_compliance_report().await.unwrap();
        assert_eq!(report.len(), 1);
        assert!(report[0].compliant);
        let request = request_rx.await.unwrap();
        assert!(request.starts_with("GET /api/v1/compliance/report HTTP/1.1"));
    }
}

use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use uuid::Uuid;

use agentum_core::AgentumError;

use crate::lease_tracker::LeaseTracker;
use crate::provider::{CredentialProvider, EphemeralCredential};

/// HashiCorp Vault dynamic secrets provider.
///
/// Calls the KV-v2 or dynamic secrets engine at:
///   `{addr}/v1/{mount}/data/{agent_id}/{service_name}`
///
/// The Vault token is injected as a client credential (X-Vault-Token).
/// TTL is respected from the lease_duration returned by Vault; if absent,
/// falls back to the configured `ttl_seconds`.
pub struct HashiCorpVaultProvider {
    addr: String,
    token: String,
    mount: String,
    http_client: reqwest::Client,
    tracker: Arc<LeaseTracker>,
    ttl_seconds: i64,
}

impl HashiCorpVaultProvider {
    pub fn new(
        addr: impl Into<String>,
        token: impl Into<String>,
        mount: impl Into<String>,
        tracker: Arc<LeaseTracker>,
        ttl_seconds: i64,
    ) -> Self {
        let http_client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .expect("reqwest client build");

        Self {
            addr: addr.into(),
            token: token.into(),
            mount: mount.into(),
            http_client,
            tracker,
            ttl_seconds,
        }
    }

    fn secret_path(&self, agent_id: &str, service_name: &str) -> String {
        format!(
            "{}/v1/{}/data/{}/{}",
            self.addr, self.mount, agent_id, service_name
        )
    }

    fn revoke_path(&self, _vault_lease_id: &str) -> String {
        format!("{}/v1/sys/leases/revoke", self.addr)
    }
}

#[async_trait]
impl CredentialProvider for HashiCorpVaultProvider {
    async fn fetch(
        &self,
        agent_id: &str,
        service_name: &str,
        tenant_id: &str,
    ) -> Result<EphemeralCredential, AgentumError> {
        let url = self.secret_path(agent_id, service_name);

        let resp = self
            .http_client
            .get(&url)
            .header("X-Vault-Token", &self.token)
            .send()
            .await
            .map_err(|e| AgentumError::Gateway(format!("vault fetch: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(AgentumError::Gateway(format!(
                "vault returned {status}: {body}"
            )));
        }

        let json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| AgentumError::Gateway(format!("vault json: {e}")))?;

        // KV-v2 response: data.data.{key}
        let data = json
            .get("data")
            .and_then(|d| d.get("data"))
            .ok_or_else(|| AgentumError::Gateway("vault: missing data.data".into()))?;

        // Look for common key names; prefer "value", then "password", then "token"
        let secret_value = ["value", "password", "token", "api_key"]
            .iter()
            .find_map(|k| data.get(k).and_then(|v| v.as_str()))
            .ok_or_else(|| AgentumError::Gateway("vault: no recognisable secret field".into()))?
            .to_string();

        let cred_type = data
            .get("cred_type")
            .and_then(|v| v.as_str())
            .unwrap_or("api_key")
            .to_string();

        let header_name = data
            .get("header_name")
            .and_then(|v| v.as_str())
            .unwrap_or("X-Api-Key")
            .to_string();

        // Use vault's lease_duration if provided
        let ttl = json
            .get("lease_duration")
            .and_then(|v| v.as_i64())
            .filter(|&t| t > 0)
            .unwrap_or(self.ttl_seconds);

        let lease_id = Uuid::new_v4().to_string();
        let expires_at = Utc::now() + chrono::Duration::seconds(ttl);

        let cred = EphemeralCredential {
            lease_id: lease_id.clone(),
            value: secret_value,
            expires_at,
            credential_type: cred_type,
            header_name,
            backend: self.backend_name().to_string(),
        };

        self.tracker
            .register(&cred, agent_id, service_name, tenant_id)
            .await?;
        Ok(cred)
    }

    async fn revoke(&self, lease_id: &str) -> Result<(), AgentumError> {
        // First revoke locally
        self.tracker.revoke(lease_id).await?;

        // Attempt Vault lease revocation (best-effort; don't fail if Vault is unavailable)
        let url = self.revoke_path(lease_id);
        let body = serde_json::json!({ "lease_id": lease_id });
        let _ = self
            .http_client
            .put(&url)
            .header("X-Vault-Token", &self.token)
            .json(&body)
            .send()
            .await;

        Ok(())
    }

    /// Fetch a secret addressed by `reference` — a full Vault path including
    /// the engine mount, e.g. `secret/data/myapp/api-key` for KV-v2 or
    /// `kv/myapp/api-key` for KV-v1. Used by the MCP gateway.
    ///
    /// Returns the raw secret string. For KV-v2 responses the value is
    /// extracted from `data.data.{value|password|token|api_key}`; for KV-v1
    /// from `data.{...}`. The caller's stored `auth_type` decides how to
    /// inject it (header scheme is NOT pulled from the secret payload).
    async fn fetch_by_reference(&self, reference: &str) -> Result<String, AgentumError> {
        if reference.trim().is_empty() {
            return Err(AgentumError::Config(
                "vault credential_ref must not be empty".into(),
            ));
        }
        // Caller passes the full path including the engine mount. We
        // intentionally do NOT prepend `self.mount` here so operators can
        // address secrets stored under any engine they have a token for.
        let url = format!("{}/v1/{}", self.addr, reference.trim_start_matches('/'));

        let resp = self
            .http_client
            .get(&url)
            .header("X-Vault-Token", &self.token)
            .send()
            .await
            .map_err(|e| AgentumError::Gateway(format!("vault fetch_by_reference: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(AgentumError::Gateway(format!(
                "vault returned {status}: {body}"
            )));
        }

        let json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| AgentumError::Gateway(format!("vault json: {e}")))?;

        // KV-v2 returns `{ data: { data: { ... } } }`; KV-v1 returns `{ data: { ... } }`.
        // Probe the v2 layout first so v2 paths don't accidentally hit a top-level field.
        let kv_data = json
            .get("data")
            .and_then(|d| d.get("data").or(Some(d)))
            .ok_or_else(|| AgentumError::Gateway("vault: missing data field".into()))?;

        let secret_value = ["value", "password", "token", "api_key"]
            .iter()
            .find_map(|k| kv_data.get(k).and_then(|v| v.as_str()))
            .ok_or_else(|| AgentumError::Gateway("vault: no recognisable secret field".into()))?
            .to_string();

        Ok(secret_value)
    }

    /// Re-derive a leased secret from Vault by re-reading the same KV-v2 path
    /// `fetch` issued it from — WITHOUT minting a new lease. Lets a lease
    /// survive a process restart or resolve on a peer replica whose in-memory
    /// cache never saw it. The caller has already confirmed in SQL that the
    /// lease is active, unexpired, and tenant-owned (VAULT-SEC-2).
    async fn resolve_secret_value(
        &self,
        agent_id: &str,
        service_name: &str,
        _tenant_id: &str,
    ) -> Result<String, AgentumError> {
        // Mirror `secret_path`'s engine-relative form (mount + `data/` for
        // KV-v2). `fetch_by_reference` extracts the same secret fields as
        // `fetch`, so the resolved value matches what was originally leased.
        let reference = format!("{}/data/{}/{}", self.mount, agent_id, service_name);
        self.fetch_by_reference(&reference).await
    }

    fn backend_name(&self) -> &str {
        "hashicorp"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn pool() -> sqlx::AnyPool {
        sqlx::any::install_default_drivers();
        let url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&url)
            .await
            .unwrap()
    }

    /// KV-v2 path → Vault returns `data.data.value`.
    #[tokio::test]
    async fn fetch_by_reference_kv2_value_field() {
        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/secret/data/myapp/api-key"))
            .and(header("X-Vault-Token", "tkn"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": { "data": { "value": "kv2-secret-value" } }
            })))
            .expect(1)
            .mount(&mock)
            .await;

        let p = HashiCorpVaultProvider::new(
            mock.uri(),
            "tkn",
            "secret",
            Arc::new(LeaseTracker::new(pool().await)),
            300,
        );
        let v = p
            .fetch_by_reference("secret/data/myapp/api-key")
            .await
            .unwrap();
        assert_eq!(v, "kv2-secret-value");
    }

    /// VAULT-SEC-2: a cold-cache resolve re-reads the same KV-v2 path `fetch`
    /// minted the lease from — `agent/service` → `{mount}/data/{agent}/{service}`
    /// — without minting a new lease. Proves a cloud-backend lease is durable
    /// across a peer replica / restart whose in-memory tracker never saw it.
    #[tokio::test]
    async fn resolve_secret_value_rederives_from_kv2_path() {
        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/secret/data/agent-cold/cold-svc"))
            .and(header("X-Vault-Token", "tkn"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": { "data": { "value": "sk-rederived" } }
            })))
            .expect(1)
            .mount(&mock)
            .await;

        let p = HashiCorpVaultProvider::new(
            mock.uri(),
            "tkn",
            "secret",
            Arc::new(LeaseTracker::new(pool().await)),
            300,
        );
        let v = p
            .resolve_secret_value("agent-cold", "cold-svc", "tenant-cold")
            .await
            .unwrap();
        assert_eq!(v, "sk-rederived");
    }

    /// Empty reference fails fast — protects against the empty-credential_ref
    /// row leaking through to the Vault API as an authoritative GET.
    #[tokio::test]
    async fn fetch_by_reference_rejects_empty() {
        let mock = MockServer::start().await;
        let p = HashiCorpVaultProvider::new(
            mock.uri(),
            "tkn",
            "secret",
            Arc::new(LeaseTracker::new(pool().await)),
            300,
        );
        let err = p.fetch_by_reference("").await.unwrap_err();
        assert!(err.to_string().contains("must not be empty"), "got: {err}");
    }

    /// Vault 5xx surfaces as a Gateway error so the MCP store can map it
    /// to the grace-window fallback.
    #[tokio::test]
    async fn fetch_by_reference_propagates_5xx() {
        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/secret/data/down"))
            .respond_with(ResponseTemplate::new(503).set_body_string("vault unavailable"))
            .mount(&mock)
            .await;
        let p = HashiCorpVaultProvider::new(
            mock.uri(),
            "tkn",
            "secret",
            Arc::new(LeaseTracker::new(pool().await)),
            300,
        );
        let err = p.fetch_by_reference("secret/data/down").await.unwrap_err();
        assert!(
            err.to_string().contains("503") || err.to_string().contains("vault"),
            "got: {err}"
        );
    }
}

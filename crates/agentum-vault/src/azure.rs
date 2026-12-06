use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use tokio::sync::RwLock;
use uuid::Uuid;

use agentum_core::AgentumError;

use crate::lease_tracker::LeaseTracker;
use crate::provider::{CredentialProvider, EphemeralCredential};

/// Cached AAD Bearer token with its expiry time.
struct CachedToken {
    access_token: String,
    expires_at: chrono::DateTime<Utc>,
}

/// Azure Key Vault provider — full implementation using the Azure Key Vault REST
/// API (api-version 7.4) authenticated via the AAD OAuth2 client-credentials flow.
///
/// No Azure SDK is required — only `reqwest`. The AAD bearer token is cached in
/// memory for its lifetime; a `RwLock` allows concurrent reads while a single
/// writer refreshes the token when it nears expiry.
///
/// Secret naming convention: `agentum-{agent_id}-{service_name}`
///
/// The stored secret value follows the same structured-JSON convention used by the
/// other backends: `value`/`password`/`token`/`api_key` for the secret, and
/// optional `cred_type` / `header_name` fields. A plain string is treated as an
/// `api_key` delivered via `X-Api-Key`.
pub struct AzureKeyVaultProvider {
    vault_url: String,
    tenant_id: String,
    client_id: String,
    client_secret: String,
    http_client: reqwest::Client,
    tracker: Arc<LeaseTracker>,
    ttl_seconds: i64,
    /// In-memory AAD token cache. `None` means "no token fetched yet".
    token_cache: RwLock<Option<CachedToken>>,
}

impl AzureKeyVaultProvider {
    /// Create a new provider.
    ///
    /// - `vault_url` — full URL of the Key Vault, e.g. `https://myvault.vault.azure.net`
    ///   (trailing slash is stripped automatically).
    /// - `tenant_id` / `client_id` / `client_secret` — AAD app registration credentials.
    /// - `ttl_seconds` — how long issued leases live locally (Azure secrets themselves
    ///   have their own expiry; this is the Agentum lease TTL only).
    pub fn new(
        vault_url: impl Into<String>,
        tenant_id: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        tracker: Arc<LeaseTracker>,
        ttl_seconds: i64,
    ) -> Self {
        let http_client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .expect("reqwest client build");

        let vault_url = vault_url.into().trim_end_matches('/').to_string();

        Self {
            vault_url,
            tenant_id: tenant_id.into(),
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            http_client,
            tracker,
            ttl_seconds,
            token_cache: RwLock::new(None),
        }
    }

    /// Return a valid AAD access token, fetching a new one if the cached token
    /// has expired or is absent. A 60-second buffer avoids using a token that
    /// expires in-flight.
    async fn access_token(&self) -> Result<String, AgentumError> {
        // Fast path: cached token is still valid.
        {
            let guard = self.token_cache.read().await;
            if let Some(ref cached) = *guard {
                if Utc::now() + chrono::Duration::seconds(60) < cached.expires_at {
                    return Ok(cached.access_token.clone());
                }
            }
        }

        // Slow path: fetch a fresh token from AAD.
        let token_url = format!(
            "https://login.microsoftonline.com/{}/oauth2/v2.0/token",
            self.tenant_id
        );

        let params = [
            ("grant_type", "client_credentials"),
            ("client_id", self.client_id.as_str()),
            ("client_secret", self.client_secret.as_str()),
            ("scope", "https://vault.azure.net/.default"),
        ];

        let resp = self
            .http_client
            .post(&token_url)
            .form(&params)
            .send()
            .await
            .map_err(|e| AgentumError::Gateway(format!("azure aad token fetch: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(AgentumError::Gateway(format!(
                "azure aad token {status}: {text}"
            )));
        }

        let json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| AgentumError::Gateway(format!("azure aad token json: {e}")))?;

        let access_token = json
            .get("access_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| AgentumError::Gateway("azure aad: missing access_token".into()))?
            .to_string();

        // `expires_in` is the token lifetime in seconds (usually 3600).
        let expires_in = json
            .get("expires_in")
            .and_then(|v| v.as_i64())
            .unwrap_or(3600);
        let expires_at = Utc::now() + chrono::Duration::seconds(expires_in);

        // Update the cache under the write lock.
        let mut guard = self.token_cache.write().await;
        *guard = Some(CachedToken {
            access_token: access_token.clone(),
            expires_at,
        });

        Ok(access_token)
    }

    /// Sanitise an agent_id / service_name so the derived secret name is a valid
    /// Azure Key Vault secret name (letters, digits, hyphens only).
    fn sanitise_segment(s: &str) -> String {
        s.chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect()
    }
}

/// Parse the raw secret value into `(value, cred_type, header_name)`.
///
/// Mirrors the same logic used by the AWS backend: try JSON first, fall back to
/// treating the whole string as a plain api_key.
fn parse_secret(raw: &str) -> (String, String, String) {
    if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(raw) {
        let value = ["value", "password", "token", "api_key"]
            .iter()
            .find_map(|k| parsed.get(k).and_then(|v| v.as_str()))
            .unwrap_or(raw)
            .to_string();
        let cred_type = parsed
            .get("cred_type")
            .and_then(|v| v.as_str())
            .unwrap_or("api_key")
            .to_string();
        let header_name = parsed
            .get("header_name")
            .and_then(|v| v.as_str())
            .unwrap_or("X-Api-Key")
            .to_string();
        (value, cred_type, header_name)
    } else {
        (
            raw.to_string(),
            "api_key".to_string(),
            "X-Api-Key".to_string(),
        )
    }
}

#[async_trait]
impl CredentialProvider for AzureKeyVaultProvider {
    async fn fetch(
        &self,
        agent_id: &str,
        service_name: &str,
        tenant_id: &str,
    ) -> Result<EphemeralCredential, AgentumError> {
        // Build the secret name: agentum-{agent_id}-{service_name}
        let secret_name = format!(
            "agentum-{}-{}",
            Self::sanitise_segment(agent_id),
            Self::sanitise_segment(service_name)
        );

        let token = self.access_token().await?;

        // GET https://{vault}.vault.azure.net/secrets/{name}?api-version=7.4
        let url = format!("{}/secrets/{}?api-version=7.4", self.vault_url, secret_name);

        let resp = self
            .http_client
            .get(&url)
            .header("Authorization", format!("Bearer {token}"))
            .send()
            .await
            .map_err(|e| AgentumError::Gateway(format!("azure keyvault fetch: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(AgentumError::Gateway(format!(
                "azure keyvault {status}: {text}"
            )));
        }

        let json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| AgentumError::Gateway(format!("azure keyvault json: {e}")))?;

        let secret_value = json.get("value").and_then(|v| v.as_str()).ok_or_else(|| {
            AgentumError::Gateway("azure keyvault: missing 'value' in response".into())
        })?;

        let (value, cred_type, header_name) = parse_secret(secret_value);

        let lease_id = Uuid::new_v4().to_string();
        let expires_at = Utc::now() + chrono::Duration::seconds(self.ttl_seconds);

        let cred = EphemeralCredential {
            lease_id,
            value,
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
        // Azure Key Vault does not expose a per-lease revocation endpoint for static
        // secrets. Mark the lease revoked in the local tracker only.
        self.tracker.revoke(lease_id).await
    }

    /// Fetch a secret addressed by `reference`. Accepts either:
    ///   * A full Key Vault secret URL — `https://myvault.vault.azure.net/secrets/foo`
    ///     (api-version is appended if missing), or
    ///   * A bare secret name — `foo` — which is resolved against the
    ///     configured `vault_url`.
    /// Used by the MCP gateway.
    async fn fetch_by_reference(&self, reference: &str) -> Result<String, AgentumError> {
        if reference.trim().is_empty() {
            return Err(AgentumError::Config(
                "azure_kv credential_ref must not be empty".into(),
            ));
        }

        let token = self.access_token().await?;

        // If the reference is a bare name (not a URL), resolve against this
        // provider's configured vault URL. Operators may also pass the full
        // secret URL when they want to address a different vault than the
        // one this provider was configured with.
        let url = if reference.starts_with("https://") || reference.starts_with("http://") {
            if reference.contains("api-version=") {
                reference.to_string()
            } else if reference.contains('?') {
                format!("{reference}&api-version=7.4")
            } else {
                format!("{reference}?api-version=7.4")
            }
        } else {
            format!(
                "{}/secrets/{}?api-version=7.4",
                self.vault_url,
                reference.trim_start_matches('/')
            )
        };

        let resp = self
            .http_client
            .get(&url)
            .header("Authorization", format!("Bearer {token}"))
            .send()
            .await
            .map_err(|e| {
                AgentumError::Gateway(format!("azure keyvault fetch_by_reference: {e}"))
            })?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(AgentumError::Gateway(format!(
                "azure keyvault {status}: {text}"
            )));
        }

        let json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| AgentumError::Gateway(format!("azure keyvault json: {e}")))?;

        let secret_value = json
            .get("value")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                AgentumError::Gateway("azure keyvault: missing 'value' in response".into())
            })?
            .to_string();

        Ok(secret_value)
    }

    /// Re-derive a leased secret from Key Vault by re-reading the same
    /// `agentum-{agent}-{service}` secret `fetch` issued it from — WITHOUT
    /// minting a new lease. Lets a lease survive a process restart or resolve
    /// on a peer replica whose in-memory cache never saw it. The caller has
    /// already confirmed in SQL that the lease is active, unexpired, and
    /// tenant-owned (VAULT-SEC-2).
    async fn resolve_secret_value(
        &self,
        agent_id: &str,
        service_name: &str,
        _tenant_id: &str,
    ) -> Result<String, AgentumError> {
        let secret_name = format!(
            "agentum-{}-{}",
            Self::sanitise_segment(agent_id),
            Self::sanitise_segment(service_name)
        );
        // `fetch_by_reference` returns the raw secret value; apply the same
        // structured-JSON probing `fetch` does so the resolved value matches
        // the originally-leased value.
        let raw = self.fetch_by_reference(&secret_name).await?;
        Ok(parse_secret(&raw).0)
    }

    fn backend_name(&self) -> &str {
        "azure"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitise_segment_replaces_non_alphanumeric() {
        assert_eq!(
            AzureKeyVaultProvider::sanitise_segment("agent_01/test.svc"),
            "agent-01-test-svc"
        );
    }

    #[test]
    fn sanitise_segment_leaves_valid_chars() {
        assert_eq!(
            AzureKeyVaultProvider::sanitise_segment("myAgent99"),
            "myAgent99"
        );
    }

    #[test]
    fn parse_secret_plain_string() {
        let (value, cred_type, header_name) = parse_secret("plain-secret");
        assert_eq!(value, "plain-secret");
        assert_eq!(cred_type, "api_key");
        assert_eq!(header_name, "X-Api-Key");
    }

    #[test]
    fn parse_secret_structured_json() {
        let raw =
            r#"{"value":"bearer-tok","cred_type":"bearer_token","header_name":"Authorization"}"#;
        let (value, cred_type, header_name) = parse_secret(raw);
        assert_eq!(value, "bearer-tok");
        assert_eq!(cred_type, "bearer_token");
        assert_eq!(header_name, "Authorization");
    }

    #[test]
    fn parse_secret_json_password_field() {
        let raw = r#"{"password":"s3cr3t"}"#;
        let (value, cred_type, _) = parse_secret(raw);
        assert_eq!(value, "s3cr3t");
        assert_eq!(cred_type, "api_key");
    }

    /// Empty `reference` is rejected before any
    /// network call. Symmetric to the hashicorp/aws guards.
    #[tokio::test]
    async fn fetch_by_reference_rejects_empty() {
        async fn mk_pool() -> sqlx::AnyPool {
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
        let p = AzureKeyVaultProvider::new(
            "https://vault.vault.azure.net",
            "tenant",
            "client",
            "secret",
            Arc::new(LeaseTracker::new(mk_pool().await)),
            300,
        );
        let err = p.fetch_by_reference("").await.unwrap_err();
        assert!(err.to_string().contains("must not be empty"), "got: {err}");
    }
}

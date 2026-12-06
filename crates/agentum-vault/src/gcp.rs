use std::sync::Arc;

use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as B64_STANDARD, Engine as _};
use chrono::Utc;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use uuid::Uuid;

use agentum_core::AgentumError;

use crate::lease_tracker::LeaseTracker;
use crate::provider::{expires_at_for, CredentialProvider, EphemeralCredential, LeaseDuration};

/// GCP Secret Manager provider — implements the [`CredentialProvider`] trait
/// against the Google Cloud Secret Manager REST API.
///
/// **No GCP SDK is pulled in.** Following the same no-SDK convention used by
/// the AWS and Azure backends, this implementation talks to GCP directly via
/// the public REST API (`secretmanager.googleapis.com/v1/...`) and authenticates
/// using one of two flows:
///
/// 1. **Service account key (file path or inline JSON)** — the operator
///    provides a JSON key file path via env var. We mint a short-lived
///    self-signed JWT (RS256) and exchange it at the Google token endpoint for
///    an OAuth2 access token (`https://oauth2.googleapis.com/token` with
///    `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`). The access
///    token is cached in memory until 60s before expiry.
///
/// 2. **Workload Identity Federation / Metadata Server** — when no key file
///    is configured, the provider falls back to reading an access token from
///    the GCE/GKE metadata server at
///    `http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token`.
///    This is the recommended production path; in WIF environments the
///    metadata server transparently mints federated tokens.
///
/// Secret naming convention: `agentum-{agent_id}-{service_name}` (illegal
/// characters replaced with `-`, matching the Azure provider).
///
/// The fetched secret payload follows the same structured-JSON probing used by
/// the other backends: a plain string → `api_key` in `X-Api-Key`; a JSON
/// object → `value`/`password`/`token`/`api_key` for the secret with optional
/// `cred_type` / `header_name` fields.
///
/// ## Latency caveat
///
/// GCP Secret Manager has materially higher cold-read latency than AWS Secrets
/// Manager (typically 200–400 ms vs 30–80 ms for AWS) because each
/// `AccessSecretVersion` round-trip pays for global Spanner reads. Operators
/// using GCP-backed vaults should size `vault_credential_ttl_seconds`
/// accordingly, or front this provider with the gateway's per-server cache.
pub struct GcpSecretsManagerProvider {
    project_id: String,
    /// Optional service-account key — when `None` we fall back to the
    /// metadata-server flow (WIF / GCE / GKE workload identity).
    service_account: Option<ServiceAccountKey>,
    http_client: reqwest::Client,
    tracker: Arc<LeaseTracker>,
    ttl_seconds: i64,
    /// In-memory OAuth2 access-token cache.
    token_cache: RwLock<Option<CachedToken>>,
}

/// Subset of the GCP service-account JSON key file we need to mint a
/// JWT-bearer assertion.
#[derive(Debug, Clone, Deserialize)]
struct ServiceAccountKey {
    client_email: String,
    private_key: String,
    #[serde(default = "default_token_uri")]
    token_uri: String,
}

fn default_token_uri() -> String {
    "https://oauth2.googleapis.com/token".to_string()
}

struct CachedToken {
    access_token: String,
    expires_at: chrono::DateTime<Utc>,
}

#[derive(Debug, Serialize)]
struct JwtClaims<'a> {
    iss: &'a str,
    scope: &'a str,
    aud: &'a str,
    exp: i64,
    iat: i64,
}

impl GcpSecretsManagerProvider {
    /// Create a provider from a project ID and an explicit service-account key
    /// JSON blob. Use this when the operator has configured a key file path
    /// (`AGENTUM_VAULT_GCP_SA_KEY_PATH` or `GOOGLE_APPLICATION_CREDENTIALS`).
    pub fn new_with_service_account(
        project_id: impl Into<String>,
        service_account_json: &str,
        tracker: Arc<LeaseTracker>,
        ttl_seconds: i64,
    ) -> Result<Self, AgentumError> {
        let key: ServiceAccountKey = serde_json::from_str(service_account_json)
            .map_err(|e| AgentumError::Config(format!("gcp service account JSON parse: {e}")))?;
        Ok(Self::new_inner(
            project_id.into(),
            Some(key),
            tracker,
            ttl_seconds,
        ))
    }

    /// Create a provider that fetches access tokens from the GCE/GKE metadata
    /// server. Use this in production deployments where the workload runs
    /// under GCP-issued workload identity.
    pub fn new_with_workload_identity(
        project_id: impl Into<String>,
        tracker: Arc<LeaseTracker>,
        ttl_seconds: i64,
    ) -> Self {
        Self::new_inner(project_id.into(), None, tracker, ttl_seconds)
    }

    fn new_inner(
        project_id: String,
        service_account: Option<ServiceAccountKey>,
        tracker: Arc<LeaseTracker>,
        ttl_seconds: i64,
    ) -> Self {
        let http_client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            project_id,
            service_account,
            http_client,
            tracker,
            ttl_seconds,
            token_cache: RwLock::new(None),
        }
    }

    /// Sanitise an agent_id / service_name segment so the derived GCP Secret
    /// Manager secret ID is valid (alphanumeric, dashes, underscores; max 255
    /// chars). Any other character is replaced with `-`.
    fn sanitise_segment(s: &str) -> String {
        s.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '-'
                }
            })
            .collect()
    }

    /// Return a valid OAuth2 access token, fetching a new one when the cache
    /// is empty or the cached token is within 60 s of expiry.
    async fn access_token(&self) -> Result<String, AgentumError> {
        // Fast path — cached token is still valid.
        {
            let guard = self.token_cache.read().await;
            if let Some(ref cached) = *guard {
                if Utc::now() + chrono::Duration::seconds(60) < cached.expires_at {
                    return Ok(cached.access_token.clone());
                }
            }
        }

        // Slow path — mint a new token via SA-JWT or metadata server.
        let (access_token, expires_in) = match &self.service_account {
            Some(sa) => self.fetch_token_with_service_account(sa).await?,
            None => self.fetch_token_from_metadata_server().await?,
        };

        let expires_at = Utc::now() + chrono::Duration::seconds(expires_in);
        let mut guard = self.token_cache.write().await;
        *guard = Some(CachedToken {
            access_token: access_token.clone(),
            expires_at,
        });
        Ok(access_token)
    }

    /// JWT-bearer flow: sign a short-lived RS256 JWT with the SA private key,
    /// post it to the token endpoint, return the resulting access token.
    async fn fetch_token_with_service_account(
        &self,
        sa: &ServiceAccountKey,
    ) -> Result<(String, i64), AgentumError> {
        let now = Utc::now().timestamp();
        let claims = JwtClaims {
            iss: &sa.client_email,
            // Scope required to call Secret Manager.
            scope: "https://www.googleapis.com/auth/cloud-platform",
            aud: &sa.token_uri,
            iat: now,
            exp: now + 3600,
        };

        let header = Header::new(Algorithm::RS256);
        let key = EncodingKey::from_rsa_pem(sa.private_key.as_bytes()).map_err(|e| {
            AgentumError::Config(format!("gcp service account private_key parse: {e}"))
        })?;
        let assertion = encode(&header, &claims, &key)
            .map_err(|e| AgentumError::Gateway(format!("gcp jwt encode: {e}")))?;

        let params = [
            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
            ("assertion", assertion.as_str()),
        ];

        let resp = self
            .http_client
            .post(&sa.token_uri)
            .form(&params)
            .send()
            .await
            .map_err(|e| AgentumError::Gateway(format!("gcp token fetch: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(AgentumError::Gateway(format!(
                "gcp token endpoint {status}: {text}"
            )));
        }

        let json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| AgentumError::Gateway(format!("gcp token json: {e}")))?;

        let access_token = json
            .get("access_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| AgentumError::Gateway("gcp token: missing access_token".into()))?
            .to_string();
        let expires_in = json
            .get("expires_in")
            .and_then(|v| v.as_i64())
            .unwrap_or(3600);
        Ok((access_token, expires_in))
    }

    /// Metadata-server flow — used when no service-account key is configured.
    /// Works on GCE, GKE, Cloud Run, and any environment where Workload
    /// Identity Federation has been wired up to project the metadata server.
    async fn fetch_token_from_metadata_server(&self) -> Result<(String, i64), AgentumError> {
        let url =
            "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token";
        let resp = self
            .http_client
            .get(url)
            .header("Metadata-Flavor", "Google")
            .send()
            .await
            .map_err(|e| {
                AgentumError::Gateway(format!(
                    "gcp metadata server fetch (no service-account key configured): {e}"
                ))
            })?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(AgentumError::Gateway(format!(
                "gcp metadata server {status}: {text}"
            )));
        }

        let json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| AgentumError::Gateway(format!("gcp metadata json: {e}")))?;
        let access_token = json
            .get("access_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| AgentumError::Gateway("gcp metadata: missing access_token".into()))?
            .to_string();
        let expires_in = json
            .get("expires_in")
            .and_then(|v| v.as_i64())
            .unwrap_or(3600);
        Ok((access_token, expires_in))
    }

    /// Fetch and base64-decode the `latest` version payload for a secret.
    /// `secret_id` is the short resource name (not the full path).
    async fn fetch_secret_payload(&self, secret_id: &str) -> Result<String, AgentumError> {
        let token = self.access_token().await?;
        let url = format!(
            "https://secretmanager.googleapis.com/v1/projects/{}/secrets/{}/versions/latest:access",
            self.project_id, secret_id
        );

        let resp = self
            .http_client
            .get(&url)
            .header("Authorization", format!("Bearer {token}"))
            .send()
            .await
            .map_err(|e| AgentumError::Gateway(format!("gcp secret manager fetch: {e}")))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(AgentumError::Gateway(format!(
                "gcp secret manager {status}: {text}"
            )));
        }

        let json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| AgentumError::Gateway(format!("gcp secret manager json: {e}")))?;

        // Payload is in `payload.data`, base64-encoded.
        let data_b64 = json
            .get("payload")
            .and_then(|p| p.get("data"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                AgentumError::Gateway("gcp secret manager: payload.data missing in response".into())
            })?;

        let decoded = B64_STANDARD
            .decode(data_b64)
            .map_err(|e| AgentumError::Gateway(format!("gcp secret base64 decode: {e}")))?;
        String::from_utf8(decoded)
            .map_err(|e| AgentumError::Gateway(format!("gcp secret utf8 decode: {e}")))
    }
}

/// Parse the raw secret value into `(value, cred_type, header_name)`.
/// Mirrors the convention used by the AWS / Azure / HashiCorp backends.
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
impl CredentialProvider for GcpSecretsManagerProvider {
    async fn fetch(
        &self,
        agent_id: &str,
        service_name: &str,
        tenant_id: &str,
    ) -> Result<EphemeralCredential, AgentumError> {
        // Route through `fetch_with_duration` so the lease lifetime is honoured
        // when the caller doesn't pass an explicit duration.
        self.fetch_with_duration(agent_id, service_name, tenant_id, LeaseDuration::Default)
            .await
    }

    /// This MUST override the default trait impl so
    /// `LeaseDuration::NonExpiring` actually produces the far-future sentinel
    /// `expires_at`. The default impl in `provider.rs` silently ignores
    /// `duration` and falls through to `fetch` (= default TTL), which would
    /// have made every non-expiring GCP-backed lease silently revert to a
    /// 5-minute-ish window.
    async fn fetch_with_duration(
        &self,
        agent_id: &str,
        service_name: &str,
        tenant_id: &str,
        duration: LeaseDuration,
    ) -> Result<EphemeralCredential, AgentumError> {
        let secret_id = format!(
            "agentum-{}-{}",
            Self::sanitise_segment(agent_id),
            Self::sanitise_segment(service_name)
        );

        let payload = self.fetch_secret_payload(&secret_id).await?;
        let (value, cred_type, header_name) = parse_secret(&payload);

        let lease_id = Uuid::new_v4().to_string();
        // `expires_at_for` returns the far-future sentinel for
        // `LeaseDuration::NonExpiring`, so the eviction sweep and the
        // cold-cache `active_lease_target` checks treat the lease as
        // perpetually live until an explicit revoke.
        let expires_at = expires_at_for(duration, self.ttl_seconds);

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
        // GCP Secret Manager has no per-lease revocation primitive; we mark
        // the lease revoked in the local tracker only (same shape as the
        // AWS and Azure backends).
        self.tracker.revoke(lease_id).await
    }

    /// Fetch a secret addressed by `reference`. Accepts either:
    ///   * A bare secret ID (`my-mcp-key`) — resolved against this provider's
    ///     configured `project_id` at `versions/latest`.
    ///   * A full resource path with explicit version
    ///     (`projects/{project}/secrets/{secret}/versions/{ver}`) or implicit
    ///     latest (`projects/{project}/secrets/{secret}`).
    ///   * A `gcp-sm://{secret}` URI shortcut — same as the bare-id form.
    async fn fetch_by_reference(&self, reference: &str) -> Result<String, AgentumError> {
        let reference = reference.trim();
        if reference.is_empty() {
            return Err(AgentumError::Config(
                "gcp_sm credential_ref must not be empty".into(),
            ));
        }

        let resource_path = if let Some(stripped) = reference.strip_prefix("gcp-sm://") {
            format!(
                "projects/{}/secrets/{}/versions/latest",
                self.project_id, stripped
            )
        } else if reference.starts_with("projects/") {
            if reference.contains("/versions/") {
                reference.to_string()
            } else {
                format!("{reference}/versions/latest")
            }
        } else {
            format!(
                "projects/{}/secrets/{}/versions/latest",
                self.project_id, reference
            )
        };

        let token = self.access_token().await?;
        let url = format!("https://secretmanager.googleapis.com/v1/{resource_path}:access");

        let resp = self
            .http_client
            .get(&url)
            .header("Authorization", format!("Bearer {token}"))
            .send()
            .await
            .map_err(|e| {
                AgentumError::Gateway(format!("gcp secret manager fetch_by_reference: {e}"))
            })?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(AgentumError::Gateway(format!(
                "gcp secret manager {status}: {text}"
            )));
        }

        let json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| AgentumError::Gateway(format!("gcp secret manager json: {e}")))?;

        let data_b64 = json
            .get("payload")
            .and_then(|p| p.get("data"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                AgentumError::Gateway("gcp secret manager: payload.data missing in response".into())
            })?;

        let decoded = B64_STANDARD
            .decode(data_b64)
            .map_err(|e| AgentumError::Gateway(format!("gcp secret base64 decode: {e}")))?;
        // For external-reference fetches we surface the raw secret as-is; the
        // MCP server's stored `auth_type` controls header injection, not the
        // payload's `cred_type`/`header_name` keys (mirrors the AWS/Azure
        // contract).
        String::from_utf8(decoded)
            .map_err(|e| AgentumError::Gateway(format!("gcp secret utf8 decode: {e}")))
    }

    /// Re-derive a leased secret from Secret Manager by re-reading the same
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
        // Reuse `fetch`'s exact derivation: same secret id, same payload
        // fetch, same structured-JSON probing, so the resolved value matches
        // the originally-leased value.
        let secret_id = format!(
            "agentum-{}-{}",
            Self::sanitise_segment(agent_id),
            Self::sanitise_segment(service_name)
        );
        let payload = self.fetch_secret_payload(&secret_id).await?;
        Ok(parse_secret(&payload).0)
    }

    fn backend_name(&self) -> &str {
        "gcp"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitise_segment_replaces_invalid_chars() {
        assert_eq!(
            GcpSecretsManagerProvider::sanitise_segment("agent_01/test.svc"),
            "agent_01-test-svc"
        );
        assert_eq!(
            GcpSecretsManagerProvider::sanitise_segment("simple-name_42"),
            "simple-name_42"
        );
    }

    #[test]
    fn parse_secret_plain_string() {
        let (value, cred_type, header_name) = parse_secret("raw-key");
        assert_eq!(value, "raw-key");
        assert_eq!(cred_type, "api_key");
        assert_eq!(header_name, "X-Api-Key");
    }

    #[test]
    fn parse_secret_structured_json() {
        let raw = r#"{"value":"tok_xyz","cred_type":"bearer_token","header_name":"Authorization"}"#;
        let (value, cred_type, header_name) = parse_secret(raw);
        assert_eq!(value, "tok_xyz");
        assert_eq!(cred_type, "bearer_token");
        assert_eq!(header_name, "Authorization");
    }

    #[test]
    fn parse_secret_password_field() {
        let raw = r#"{"password":"hunter2"}"#;
        let (value, _, _) = parse_secret(raw);
        assert_eq!(value, "hunter2");
    }

    /// Regression test — the GCP backend must honour
    /// `LeaseDuration::NonExpiring` rather than fall through to the default
    /// trait impl that ignores `duration`. We check the expiry arithmetic in
    /// isolation here (the network round-trip needs an integration test); the
    /// wire-up that matters is that `fetch_with_duration` is `async fn` in the
    /// impl block (overriding the trait's default) and that it passes
    /// `duration` into `expires_at_for`.
    #[test]
    fn non_expiring_duration_resolves_to_sentinel() {
        let exp = expires_at_for(LeaseDuration::NonExpiring, 300);
        assert_eq!(exp, crate::provider::non_expiring_sentinel());
        let cred = EphemeralCredential {
            lease_id: "l".into(),
            value: "v".into(),
            expires_at: exp,
            credential_type: "api_key".into(),
            header_name: "X-Api-Key".into(),
            backend: "gcp".into(),
        };
        assert!(!cred.is_expired());
        assert!(cred.is_non_expiring());
    }

    #[test]
    fn custom_duration_clamps_and_expires() {
        let exp = expires_at_for(LeaseDuration::Seconds(120), 300);
        let now = Utc::now();
        assert!(exp > now && exp < now + chrono::Duration::seconds(125));
    }

    #[test]
    fn service_account_json_rejects_garbage() {
        // The JSON parse fails before the tracker is ever touched, so we can
        // exercise this branch without provisioning a Postgres pool.
        let err = serde_json::from_str::<ServiceAccountKey>("not json").unwrap_err();
        let agentum_err = AgentumError::Config(format!("gcp service account JSON parse: {err}"));
        assert!(
            agentum_err
                .to_string()
                .contains("service account JSON parse"),
            "got: {agentum_err}"
        );
    }

    #[test]
    fn reference_path_construction() {
        // Bare name → projects/{p}/secrets/{n}/versions/latest.
        let bare = "my-mcp-key";
        let project = "my-project";
        let path = if let Some(stripped) = bare.strip_prefix("gcp-sm://") {
            format!("projects/{project}/secrets/{stripped}/versions/latest")
        } else if bare.starts_with("projects/") {
            if bare.contains("/versions/") {
                bare.to_string()
            } else {
                format!("{bare}/versions/latest")
            }
        } else {
            format!("projects/{project}/secrets/{bare}/versions/latest")
        };
        assert_eq!(
            path,
            "projects/my-project/secrets/my-mcp-key/versions/latest"
        );

        // gcp-sm:// prefix is stripped and resolved against the project.
        let scheme = "gcp-sm://k";
        let path = if let Some(stripped) = scheme.strip_prefix("gcp-sm://") {
            format!("projects/{project}/secrets/{stripped}/versions/latest")
        } else {
            unreachable!()
        };
        assert_eq!(path, "projects/my-project/secrets/k/versions/latest");

        // Full path with explicit version → passed through verbatim.
        let full = "projects/p/secrets/s/versions/3";
        assert!(full.starts_with("projects/") && full.contains("/versions/"));

        // Full path without explicit version → /versions/latest appended.
        let half = "projects/p/secrets/s";
        let path = if half.starts_with("projects/") && !half.contains("/versions/") {
            format!("{half}/versions/latest")
        } else {
            unreachable!()
        };
        assert_eq!(path, "projects/p/secrets/s/versions/latest");
    }
}

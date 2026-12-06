use crate::error::AgentumError;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiKeyConfig {
    /// Argon2/bcrypt-compatible password hash for the API key.
    pub key_hash: String,
    /// Operator identity attributed to requests authenticated by this API key.
    pub email: String,
    /// One of: admin | operator | viewer
    pub role: String,
    /// Optional tenant scope for this key. When set, all requests authenticated
    /// by this key are scoped to this tenant. Omit for system-tenant access.
    #[serde(default)]
    pub tenant_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentumConfig {
    pub database_url: String,
    /// PostgreSQL connection URL for control-plane metadata.
    /// When set, overrides `database_url` for all control-plane pools.
    /// Example: `postgres://agentum:secret@localhost/agentum`
    #[serde(default)]
    pub postgres_url: Option<String>,
    /// ScyllaDB seed node addresses (host:port).
    /// Used for high-throughput agent data (credential_leases, sessions hot path).
    /// Example: `["127.0.0.1:9042"]`
    #[serde(default)]
    pub scylla_nodes: Vec<String>,
    /// ScyllaDB keyspace (default: "agentum")
    #[serde(default = "default_scylla_keyspace")]
    pub scylla_keyspace: String,
    /// Redis connection URL for L2 caching layer.
    /// Example: `redis://127.0.0.1:6379`
    #[serde(default)]
    pub redis_url: Option<String>,
    /// Redis password (optional)
    #[serde(default)]
    pub redis_password: Option<String>,
    pub clickhouse_url: Option<String>,
    pub clickhouse_database: String,
    pub gateway_port: u16,
    pub mcp_gateway_port: u16,
    pub api_port: u16,
    pub gateway_mode: String,
    pub certs_dir: PathBuf,
    pub encryption_key_hex: String,
    pub log_level: String,
    pub capability_secret_hex: String,
    pub hitl_timeout_seconds: u64,
    pub access_review_days: i64,
    pub alert_webhook_url: Option<String>,
    #[serde(default)]
    pub otlp_endpoint: Option<String>,
    /// Shared HMAC-SHA256 secret (64 hex chars = 256 bits) used to sign the
    /// `X-Agentum-Operator` header injected by the Next.js proxy. The Rust backend
    /// verifies this header and extracts operator email + role. Required — the server
    /// will refuse to start if this is missing or invalid.
    pub operator_secret_hex: String,
    /// Optional programmatic management API access for SDKs/services.
    /// Each API key maps onto the same RBAC identity model as the dashboard.
    #[serde(default)]
    pub api_keys: Vec<ApiKeyConfig>,
    /// Deployment-wide default for whether SuperAdmins / Admins may mint API
    /// keys with `agent_scope` set.  On-prem deployments default to `true`
    /// (operators trust their own admins); SaaS deployments should set this
    /// to `false` and let individual tenants opt in via the `tenant_settings`
    /// table.  Per-tenant rows always win when present.
    #[serde(default = "default_scoped_admin_keys_enabled")]
    pub scoped_admin_keys_enabled: bool,
    /// When `false` (the default), the `X-Agentum-Operator` HMAC verifier
    /// fails closed for any non-SuperAdmin identity that claims the system
    /// tenant (`SYSTEM_TENANT_ID_STR`) — the BFF can mint such headers for
    /// mis-provisioned consoles (GR-14), so a multi-tenant SaaS deployment
    /// must leave this `false`.
    ///
    /// Single-tenant / dev deployments operate under the system tenant by
    /// design (the bundled docker-compose demo, on-laptop installs, and the
    /// in-crate test fixtures all run single-tenant); they set this `true`
    /// (env `AGENTUM__ALLOW_SYSTEM_TENANT_OPERATORS=1`) to permit ordinary
    /// operator roles in the system tenant. Multi-tenant SaaS must leave this
    /// `false`.
    #[serde(default = "default_allow_system_tenant_operators")]
    pub allow_system_tenant_operators: bool,
    /// Deployment-wide enforcement mode for tier quotas and feature gates.
    /// `advisory` (default, pre-release) logs + audits + warning headers but
    /// allows the operation through — early adopters never see hostile 403s.
    /// `strict` returns 429 (numeric quotas) / 403 (boolean features) when
    /// limits are breached. Flipped per-deployment when monetization ships.
    /// See `crates/agentum-core/src/tier_limits.rs` for the matrix.
    #[serde(default)]
    pub quota_enforcement_mode: crate::tier_limits::QuotaEnforcementMode,
    /// License mode. `licensed` (default) enforces all tier caps.
    /// `pilot_unlimited` disables quota and retention enforcement for
    /// self-hosted pilots without a Stripe subscription.
    /// Env: `AGENTUM__LICENSE_MODE=pilot_unlimited`
    /// See `.claude/plan/issues/N04-license-bypass-pilot.md`.
    #[serde(default)]
    pub license_mode: crate::tier_limits::LicenseMode,
    /// Enable the public `POST /signup` endpoint that lets a new SaaS customer
    /// provision a tenant + first admin operator + first admin API key in one
    /// unauthenticated call.  Default `false` for on-prem — flip to `true` on
    /// SaaS deployments.  Rate-limited to 5 requests per source IP per hour
    /// regardless of this flag.
    #[serde(default = "default_self_service_signup")]
    pub self_service_signup: bool,
    /// Public URL of the Agentum dashboard, returned verbatim in
    /// `POST /signup` responses so that newly-onboarded tenants know where to
    /// log in.  Not used anywhere else — omit to return `null` in the
    /// signup response and let the caller derive the URL.
    #[serde(default)]
    pub dashboard_url: Option<String>,
    /// TTL for the in-process JWKS cache (see
    /// `agentum_identity::user_auth::JwksCache`), in seconds.  A shorter TTL
    /// reduces the window during which a compromised-and-rotated IdP signing
    /// key would still be accepted; a longer TTL reduces IdP load.  Default:
    /// 3600s (1h).  Operators can force-evict a tenant's cached JWKS
    /// out-of-band via `POST /admin/tenant-idp/:tenant_id/refresh-jwks`.
    #[serde(default = "default_jwks_cache_ttl_seconds")]
    pub jwks_cache_ttl_seconds: u64,
    /// Vault backend: "static" | "hashicorp" | "aws" | "azure"
    #[serde(default = "default_vault_backend")]
    pub vault_backend: String,
    /// HashiCorp Vault address (used when vault_backend = "hashicorp")
    #[serde(default)]
    pub vault_hashicorp_addr: Option<String>,
    /// HashiCorp Vault token
    #[serde(default)]
    pub vault_hashicorp_token: Option<String>,
    /// HashiCorp Vault KV mount (default: "secret")
    #[serde(default = "default_vault_mount")]
    pub vault_hashicorp_mount: String,
    /// TTL in seconds for ephemeral credentials (default: 300 = 5 minutes)
    #[serde(default = "default_vault_ttl")]
    pub vault_credential_ttl_seconds: i64,
    /// AWS region for Secrets Manager (used when vault_backend = "aws")
    #[serde(default)]
    pub vault_aws_region: Option<String>,
    /// AWS access key ID (IAM user or assumed role)
    #[serde(default)]
    pub vault_aws_access_key_id: Option<String>,
    /// AWS secret access key
    #[serde(default)]
    pub vault_aws_secret_access_key: Option<String>,
    /// AWS session token (only needed for STS / instance-metadata credentials)
    #[serde(default)]
    pub vault_aws_session_token: Option<String>,
    /// Azure Key Vault URL (used when vault_backend = "azure")
    #[serde(default)]
    pub vault_azure_url: Option<String>,
    /// Azure AD tenant ID (used when vault_backend = "azure")
    #[serde(default)]
    pub vault_azure_tenant_id: Option<String>,
    /// Azure AD application (client) ID
    #[serde(default)]
    pub vault_azure_client_id: Option<String>,
    /// Azure AD client secret
    #[serde(default)]
    pub vault_azure_client_secret: Option<String>,
    /// GCP project ID hosting the Secret Manager secrets (used when
    /// vault_backend = "gcp"). Mirrors the `kms_gcp_project` naming.
    #[serde(default)]
    pub vault_gcp_project: Option<String>,
    /// Filesystem path to a GCP service-account JSON key (used when
    /// vault_backend = "gcp"). When set, its contents are read and passed to
    /// `GcpSecretsManagerProvider::new_with_service_account`.
    #[serde(default)]
    pub vault_gcp_sa_key_path: Option<String>,
    /// Inline GCP service-account JSON key (used when vault_backend = "gcp").
    /// Takes precedence over `vault_gcp_sa_key_path`. When neither is set, the
    /// provider falls back to GCE/GKE workload identity. Mirrors the
    /// `kms_gcp_service_account_json` naming.
    #[serde(default)]
    pub vault_gcp_sa_key_json: Option<String>,
    /// Hostnames to pre-warm TLS acceptors and upstream connections for at
    /// gateway startup (e.g. ["api.openai.com", "api.anthropic.com"]).
    /// Each host gets a local-CA cert + TlsAcceptor built eagerly so the
    /// first real CONNECT to these hosts skips the 2–8 ms cert-build step.
    #[serde(default)]
    pub pre_warm_hosts: Vec<String>,
    /// Optional upstream HTTP proxy URL for corporate network environments.
    ///
    /// When set, Agentum tunnels all outbound HTTPS through this proxy using
    /// HTTP CONNECT, placing Agentum's enforcement upstream of the corporate
    /// DLP solution.  Supports http:// and https:// schemes.
    ///
    /// Example: `http://proxy.corp.example.com:8080`
    ///
    /// Also honoured from the `AGENTUM__UPSTREAM_PROXY` or standard `HTTPS_PROXY` /
    /// `https_proxy` environment variables (in that priority order).
    #[serde(default)]
    pub upstream_proxy: Option<String>,
    /// Port for the transparent proxy listener used by the eBPF cgroup/connect4
    /// bypass-prevention hook.  The BPF program redirects all outbound port-443
    /// connections from the AI agent's cgroup to this port.
    ///
    /// Default: 7073.  Must not conflict with `gateway_port` or `api_port`.
    #[serde(default = "default_transparent_proxy_port")]
    pub transparent_proxy_port: u16,
    /// UID of the AI agent process — used by iptables REDIRECT rules to scope
    /// enforcement to only the agent user (other users on the machine are
    /// unaffected).  Also used by eBPF cgroup hooks to identify the agent cgroup.
    ///
    /// When set, iptables rules are installed as a Tier 2 fallback when eBPF
    /// is unavailable.  When unset, only explicit proxy or eBPF enforcement applies.
    ///
    /// Example: `AGENTUM__AGENT_UID=1001`
    #[serde(default)]
    pub agent_uid: Option<u32>,
    /// Filesystem directory where the tiered retention
    /// engine writes cold-tier audit exports (zstd-compressed JSONL files,
    /// one per (tenant, year-month, export-batch)).  Per-tenant overrides
    /// live in `tenant_settings.retention_cold_storage_dir` (migration 056);
    /// `None` here + no tenant override falls back to `<policies_dir>/../retention`.
    #[serde(default)]
    pub retention_cold_storage_dir: Option<PathBuf>,
    /// Force the retention engine to run once on startup
    /// instead of waiting for the daily 02:00 UTC scheduler tick.  Useful
    /// for integration tests and manual validation; leave `false` in
    /// production so boot isn't blocked by a full tier transition.
    #[serde(default)]
    pub retention_run_on_startup: bool,
    /// Root encryption key provider.
    /// `local` (default) reads the 32-byte key from `encryption_key_hex`.
    /// `aws` unwraps it via `kms:Decrypt` using `kms_aws_*` fields +
    /// `kms_encrypted_data_key_b64`. `azure` / `gcp` are reserved names; see
    /// `agentum_identity::kms` for status.  When set to a non-local backend,
    /// `encryption_key_hex` is not required.
    #[serde(default = "default_kms_provider")]
    pub kms_provider: String,
    /// AWS KMS region (e.g. `us-east-1`). Required when `kms_provider = "aws"`.
    #[serde(default)]
    pub kms_aws_region: Option<String>,
    /// AWS IAM access key used to call `kms:Decrypt`.
    #[serde(default)]
    pub kms_aws_access_key_id: Option<String>,
    /// AWS IAM secret access key paired with `kms_aws_access_key_id`.
    #[serde(default)]
    pub kms_aws_secret_access_key: Option<String>,
    /// Optional session token when credentials originate from STS / instance
    /// metadata (EC2/ECS/EKS). Leave unset for long-lived IAM user keys.
    #[serde(default)]
    pub kms_aws_session_token: Option<String>,
    /// Base64 ciphertext (output of `aws kms encrypt`) that wraps the
    /// 32-byte root key. At startup Agentum calls `kms:Decrypt` on this
    /// blob and feeds the plaintext into `CredentialEncryptor::from_bytes`.
    #[serde(default)]
    pub kms_encrypted_data_key_b64: Option<String>,
    /// Azure Key Vault URL, e.g. `https://my-vault.vault.azure.net/`.
    /// Required when `kms_provider = "azure"`.
    #[serde(default)]
    pub kms_azure_vault_url: Option<String>,
    /// Azure Key Vault key name, e.g. `agentum-root`. Required for `azure`.
    #[serde(default)]
    pub kms_azure_key_name: Option<String>,
    /// AAD app-registration client (application) ID used to fetch a Key Vault
    /// bearer token. Required for `azure`.
    #[serde(default)]
    pub kms_azure_client_id: Option<String>,
    /// AAD client secret paired with `kms_azure_client_id`. Required for `azure`.
    #[serde(default)]
    pub kms_azure_client_secret: Option<String>,
    /// AAD directory (tenant) ID for the client-credentials token endpoint.
    /// Required for `azure`. (Distinct from the Agentum `tenant_id`.)
    #[serde(default)]
    pub kms_azure_aad_tenant_id: Option<String>,
    /// Base64 RSA-OAEP-256-wrapped 32-byte root key. At startup Agentum POSTs
    /// this to Key Vault `unwrapkey`. Required for `azure`.
    #[serde(default)]
    pub kms_azure_wrapped_key_b64: Option<String>,
    /// Legacy monolithic GCP CryptoKey resource name. Retained for backward
    /// compatibility; the live GCP backend consumes the decomposed
    /// `kms_gcp_project` / `_location` / `_key_ring` / `_crypto_key` fields.
    #[serde(default)]
    pub kms_gcp_key_name: Option<String>,
    /// GCP project ID hosting the Cloud KMS key ring. Required for `gcp`.
    #[serde(default)]
    pub kms_gcp_project: Option<String>,
    /// GCP KMS location, e.g. `global` or `us-east1`. Required for `gcp`.
    #[serde(default)]
    pub kms_gcp_location: Option<String>,
    /// GCP Cloud KMS key ring name. Required for `gcp`.
    #[serde(default)]
    pub kms_gcp_key_ring: Option<String>,
    /// GCP Cloud KMS crypto key name. Required for `gcp`.
    #[serde(default)]
    pub kms_gcp_crypto_key: Option<String>,
    /// Optional GCP service-account JSON key. When unset, the GCP backend
    /// falls back to the GCE/GKE metadata server (Workload Identity).
    #[serde(default)]
    pub kms_gcp_service_account_json: Option<String>,
    /// Base64 Cloud-KMS-wrapped 32-byte root key. At startup Agentum POSTs this
    /// to `cryptoKeys:decrypt`. Required for `gcp`.
    #[serde(default)]
    pub kms_gcp_wrapped_key_b64: Option<String>,
    /// Run the background rekey migration on startup.  When
    /// `true`, a one-shot task walks every encrypted-column table in PG,
    /// detects v1 ciphertexts and re-encrypts them in place with
    /// column-bound AAD.  Safe to leave on permanently: after the first pass
    /// every row is `v2:`-prefixed and subsequent startups are a no-op.
    #[serde(default = "default_rekey_on_startup")]
    pub rekey_on_startup: bool,
    /// Max-age (seconds) advertised on `Cache-Control` + the
    /// companion `X-Agentum-Cache-Max-Age` header for `/policies/simulate`
    /// responses.  SDKs use this value to decide how long a cached decision
    /// is safe to serve.  Default 15 s matches the in-framework
    /// `DecisionCache` default so the three layers agree on freshness.
    /// Set to 0 to disable SDK-side caching entirely.
    #[serde(default = "default_simulate_cache_max_age_seconds")]
    pub simulate_cache_max_age_seconds: u64,
    /// LLM pricing models for cost attribution. Each entry
    /// maps a model ID (e.g. "claude-opus-4") to input/output rates per million
    /// tokens. Gateway enriches `LlmCall` events with `cost_usd` using this book.
    /// Hot-reloadable via `POST /api/v1/admin/pricing/reload` (Admin role).
    #[serde(default)]
    pub pricing_models: Vec<PricingModelConfig>,
    /// Endpoint MITM prompt-body capture posture. Three values:
    /// `none` (suppress emission entirely), `redacted` (default — DLP
    /// redacts every detected PII span before storing), and `raw`
    /// (enterprise-tier opt-in to unredacted retention; the
    /// value is plumbed through but the redacted body still ships).
    /// See [`crate::tier_limits::PromptCaptureMode`].
    ///
    /// On endpoints, the body filter consults the effective value
    /// (after [`crate::tier_limits::effective_capture_mode`] applies
    /// the tier downgrade) on every prompt scan. Operators wanting
    /// the hash-only posture set this to `none`.
    #[serde(default)]
    pub capture_prompt_body: crate::tier_limits::PromptCaptureMode,
    /// OIDC issuer allowlist (agentum.yaml `oidc_allowed_issuers`). The
    /// `AGENTUM_OIDC_ALLOWED_ISSUERS` env var (comma-separated), read by
    /// `agentum_authn::OidcVerifierConfig::from_env`, takes precedence over
    /// this list. Both unset → `https://token.actions.githubusercontent.com`
    /// (harmless without explicit push-principal rows). Set the env var
    /// explicitly to `""` to disable the feature.
    #[serde(default)]
    pub oidc_allowed_issuers: Vec<String>,
}

/// Per-model LLM pricing configuration.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PricingModelConfig {
    pub id: String,
    pub input_per_million: f64,
    pub output_per_million: f64,
}

fn default_transparent_proxy_port() -> u16 {
    7073
}

fn default_scylla_keyspace() -> String {
    "agentum".into()
}
fn default_vault_backend() -> String {
    "static".into()
}
fn default_vault_mount() -> String {
    "secret".into()
}
fn default_vault_ttl() -> i64 {
    300
}
fn default_scoped_admin_keys_enabled() -> bool {
    true
}
fn default_allow_system_tenant_operators() -> bool {
    // Default OFF = the GR-14 system-tenant fence is active. Multi-tenant SaaS
    // relies on this default; single-tenant/dev deployments opt out via
    // AGENTUM__ALLOW_SYSTEM_TENANT_OPERATORS=1.
    false
}
fn default_self_service_signup() -> bool {
    false
}
fn default_jwks_cache_ttl_seconds() -> u64 {
    3600
}
fn default_kms_provider() -> String {
    "local".into()
}
fn default_rekey_on_startup() -> bool {
    true
}
fn default_simulate_cache_max_age_seconds() -> u64 {
    15
}

impl Default for AgentumConfig {
    fn default() -> Self {
        Self {
            database_url: "postgres://agentum:agentum_secret@localhost:5432/agentum".into(),
            postgres_url: None,
            scylla_nodes: Vec::new(),
            scylla_keyspace: "agentum".into(),
            redis_url: None,
            redis_password: None,
            clickhouse_url: None,
            clickhouse_database: "agentum".into(),
            gateway_port: 7070,
            mcp_gateway_port: 7072,
            api_port: 7071,
            gateway_mode: "observe".into(),
            certs_dir: PathBuf::from("./certs"),
            encryption_key_hex: String::new(),
            log_level: "info".into(),
            capability_secret_hex: String::new(),
            hitl_timeout_seconds: 300,
            access_review_days: 90,
            alert_webhook_url: None,
            otlp_endpoint: None,
            // Empty default so validate() fails fast if neither yaml nor the
            // AGENTUM__OPERATOR_SECRET_HEX env var provides a real value. An
            // all-zeros placeholder would pass hex+length checks and ship a
            // predictable HMAC key to any misconfigured deployment.
            operator_secret_hex: String::new(),
            api_keys: Vec::new(),
            scoped_admin_keys_enabled: true,
            allow_system_tenant_operators: false,
            quota_enforcement_mode: crate::tier_limits::QuotaEnforcementMode::default(),
            license_mode: crate::tier_limits::LicenseMode::default(),
            self_service_signup: false,
            dashboard_url: None,
            jwks_cache_ttl_seconds: 3600,
            vault_backend: "static".into(),
            vault_hashicorp_addr: None,
            vault_hashicorp_token: None,
            vault_hashicorp_mount: "secret".into(),
            vault_credential_ttl_seconds: 300,
            vault_aws_region: None,
            vault_aws_access_key_id: None,
            vault_aws_secret_access_key: None,
            vault_aws_session_token: None,
            vault_azure_url: None,
            vault_azure_tenant_id: None,
            vault_azure_client_id: None,
            vault_azure_client_secret: None,
            vault_gcp_project: None,
            vault_gcp_sa_key_path: None,
            vault_gcp_sa_key_json: None,
            pre_warm_hosts: Vec::new(),
            upstream_proxy: None,
            transparent_proxy_port: 7073,
            agent_uid: None,
            retention_cold_storage_dir: None,
            retention_run_on_startup: false,
            kms_provider: "local".into(),
            kms_aws_region: None,
            kms_aws_access_key_id: None,
            kms_aws_secret_access_key: None,
            kms_aws_session_token: None,
            kms_encrypted_data_key_b64: None,
            kms_azure_vault_url: None,
            kms_azure_key_name: None,
            kms_azure_client_id: None,
            kms_azure_client_secret: None,
            kms_azure_aad_tenant_id: None,
            kms_azure_wrapped_key_b64: None,
            kms_gcp_key_name: None,
            kms_gcp_project: None,
            kms_gcp_location: None,
            kms_gcp_key_ring: None,
            kms_gcp_crypto_key: None,
            kms_gcp_service_account_json: None,
            kms_gcp_wrapped_key_b64: None,
            rekey_on_startup: true,
            simulate_cache_max_age_seconds: 15,
            pricing_models: Vec::new(),
            capture_prompt_body: crate::tier_limits::PromptCaptureMode::default(),
            oidc_allowed_issuers: Vec::new(),
        }
    }
}

impl AgentumConfig {
    pub fn load() -> Result<Self, AgentumError> {
        let cfg = config::Config::builder()
            .add_source(config::File::with_name("agentum").required(false))
            .add_source(
                config::Environment::with_prefix("AGENTUM")
                    .separator("__")
                    .try_parsing(true)
                    .list_separator(",")
                    .with_list_parse_key("scylla_nodes"),
            )
            .build()
            .map_err(|e| AgentumError::Config(e.to_string()))?;

        cfg.try_deserialize::<AgentumConfig>()
            .map_err(|e| AgentumError::Config(format!("config parse error: {e}")))
    }

    /// Load config and immediately validate it. The single function to call at every startup
    /// entrypoint — ensures no binary can start with a silent bad config.
    pub fn load_and_validate() -> Result<Self, AgentumError> {
        let cfg = Self::load()?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), AgentumError> {
        match self.kms_provider.as_str() {
            "local" => {
                if self.encryption_key_hex.is_empty() {
                    return Err(AgentumError::Config(
                        "encryption_key_hex is required when kms_provider = \"local\"".into(),
                    ));
                }
                if self.encryption_key_hex.len() != 64 {
                    return Err(AgentumError::Config(format!(
                        "encryption_key_hex must be 64 hex chars (got {})",
                        self.encryption_key_hex.len()
                    )));
                }
            }
            "aws" => {
                if self
                    .kms_aws_region
                    .as_deref()
                    .unwrap_or_default()
                    .is_empty()
                {
                    return Err(AgentumError::Config(
                        "kms_aws_region is required when kms_provider = \"aws\"".into(),
                    ));
                }
                if self
                    .kms_encrypted_data_key_b64
                    .as_deref()
                    .unwrap_or_default()
                    .is_empty()
                {
                    return Err(AgentumError::Config(
                        "kms_encrypted_data_key_b64 is required when kms_provider = \"aws\"".into(),
                    ));
                }
                if self
                    .kms_aws_access_key_id
                    .as_deref()
                    .unwrap_or_default()
                    .is_empty()
                    || self
                        .kms_aws_secret_access_key
                        .as_deref()
                        .unwrap_or_default()
                        .is_empty()
                {
                    return Err(AgentumError::Config(
                        "kms_aws_access_key_id and kms_aws_secret_access_key are required when kms_provider = \"aws\"".into(),
                    ));
                }
            }
            "azure" | "gcp" => {
                // Stubs — full support is not yet implemented. Accept the
                // setting so operators can plumb credentials ahead of time,
                // but resolve_root_key() will error clearly at startup.
            }
            other => {
                return Err(AgentumError::Config(format!(
                    "kms_provider must be one of local|aws|azure|gcp (got {other:?})"
                )));
            }
        }
        if self.capability_secret_hex.is_empty() {
            return Err(AgentumError::Config(
                "capability_secret_hex is required".into(),
            ));
        }
        // HMAC-SHA256 security is maximised at 256-bit key = 64 hex chars
        if self.capability_secret_hex.len() < 64 {
            return Err(AgentumError::Config(format!(
                "capability_secret_hex must be at least 64 hex chars (256 bits) for HS256, got {}",
                self.capability_secret_hex.len()
            )));
        }
        if let Some(ref url) = self.alert_webhook_url {
            if !url.starts_with("http://") && !url.starts_with("https://") {
                return Err(AgentumError::Config(format!(
                    "alert_webhook_url must start with http:// or https://, got: {url}"
                )));
            }
        }
        if !matches!(self.gateway_mode.as_str(), "observe" | "enforce") {
            return Err(AgentumError::Config(format!(
                "gateway_mode must be 'observe' or 'enforce', got: '{}'",
                self.gateway_mode
            )));
        }

        // database_url must be non-empty and reference a known scheme
        if self.database_url.is_empty() {
            return Err(AgentumError::Config("database_url is required".into()));
        }
        if self.database_url.starts_with("sqlite:") {
            return Err(AgentumError::Config(
                "SQLite is not supported in production; use a PostgreSQL URL".into(),
            ));
        }
        if !self.database_url.starts_with("postgres://")
            && !self.database_url.starts_with("postgresql://")
        {
            return Err(AgentumError::Config(format!(
                "database_url must start with postgres:// or postgresql://, got: '{}'",
                self.database_url
            )));
        }

        // postgres_url, if set, must start with postgres:// or postgresql://
        if let Some(ref pg_url) = self.postgres_url {
            if !pg_url.starts_with("postgres://") && !pg_url.starts_with("postgresql://") {
                return Err(AgentumError::Config(format!(
                    "postgres_url must start with postgres:// or postgresql://, got: '{pg_url}'"
                )));
            }
        }

        // redis_url, if set, must start with redis:// or rediss://
        if let Some(ref r_url) = self.redis_url {
            if !r_url.starts_with("redis://") && !r_url.starts_with("rediss://") {
                return Err(AgentumError::Config(format!(
                    "redis_url must start with redis:// or rediss://, got: '{r_url}'"
                )));
            }
        }

        // operator_secret_hex is required — exactly 64 hex chars (256-bit HMAC key)
        if self.operator_secret_hex.is_empty() {
            return Err(AgentumError::Config(
                "operator_secret_hex is required (64 hex chars, 256-bit HMAC key)".into(),
            ));
        }
        if self.operator_secret_hex.len() != 64 {
            return Err(AgentumError::Config(format!(
                "operator_secret_hex must be exactly 64 hex chars (256 bits), got {}",
                self.operator_secret_hex.len()
            )));
        }
        hex::decode(&self.operator_secret_hex).map_err(|e| {
            AgentumError::Config(format!("operator_secret_hex is not valid hex: {e}"))
        })?;
        for (idx, api_key) in self.api_keys.iter().enumerate() {
            if api_key.key_hash.trim().is_empty() {
                return Err(AgentumError::Config(format!(
                    "api_keys[{idx}].key_hash must not be empty"
                )));
            }
            if api_key.email.trim().is_empty() {
                return Err(AgentumError::Config(format!(
                    "api_keys[{idx}].email must not be empty"
                )));
            }
            if !matches!(api_key.role.as_str(), "admin" | "operator" | "viewer") {
                return Err(AgentumError::Config(format!(
                    "api_keys[{idx}].role must be one of: admin, operator, viewer. got: '{}'",
                    api_key.role
                )));
            }
        }

        // vault_backend must be a known value
        if !matches!(
            self.vault_backend.as_str(),
            "static" | "hashicorp" | "aws" | "azure" | "gcp"
        ) {
            return Err(AgentumError::Config(format!(
                "vault_backend must be one of: static, hashicorp, aws, azure, gcp. got: '{}'",
                self.vault_backend
            )));
        }

        // hashicorp backend requires addr to be set
        if self.vault_backend == "hashicorp" {
            if self
                .vault_hashicorp_addr
                .as_deref()
                .map(str::is_empty)
                .unwrap_or(true)
            {
                return Err(AgentumError::Config(
                    "vault_hashicorp_addr is required when vault_backend = hashicorp".into(),
                ));
            }
            if self
                .vault_hashicorp_token
                .as_deref()
                .map(str::is_empty)
                .unwrap_or(true)
            {
                return Err(AgentumError::Config(
                    "vault_hashicorp_token is required when vault_backend = hashicorp".into(),
                ));
            }
        }

        // vault TTL must be positive
        if self.vault_credential_ttl_seconds <= 0 {
            return Err(AgentumError::Config(format!(
                "vault_credential_ttl_seconds must be > 0, got {}",
                self.vault_credential_ttl_seconds
            )));
        }

        // hitl_timeout_seconds must be positive
        if self.hitl_timeout_seconds == 0 {
            return Err(AgentumError::Config(
                "hitl_timeout_seconds must be > 0".into(),
            ));
        }

        // clickhouse_url is required — ClickHouse is the exclusive audit backend.
        // No PostgreSQL fallback: audit data must always go to ClickHouse.
        if self.clickhouse_url.is_none() {
            return Err(AgentumError::Config(
                "clickhouse_url is required — ClickHouse is the audit backend. \
                 Set AGENTUM__CLICKHOUSE_URL=http://user:pass@host:8123"
                    .into(),
            ));
        }

        // scylla_nodes is optional — ScyllaDB is a write-only hot-path session/lease
        // store with no readers outside `crates/agentum-scylla` (Postgres remains
        // authoritative). A single-tenant / on-prem deployment may omit it entirely;
        // when `scylla_nodes` is empty, Scylla is simply disabled at boot.

        Ok(())
    }
}

// ── H5: config lint ──────────────────────────────────────────────────────────
//
// `lint_secrets_in_yaml` is a startup hygiene check that's read-only with
// respect to the running config. It walks the YAML file looking for
// secret-shaped keys whose value is non-empty, non-placeholder, and not an
// env-var reference — i.e. operators who hard-coded a real secret into the
// YAML and risk committing it. Surfaces as warnings (never errors); the
// authoritative validation remains `AgentumConfig::validate`.

/// Severity of a config doctor finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigWarningSeverity {
    /// Informational — config is functional but the pattern is risky.
    Warn,
}

/// Categorical kind of finding emitted by `lint_secrets_in_yaml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigWarningKind {
    /// A secret-shaped key (hex, secret, token, password, key_hash) has a
    /// real-looking inline value rather than an env-var reference or empty
    /// placeholder. Risks committing the secret into version control.
    InlineSecret,
}

/// One finding produced by `lint_secrets_in_yaml`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ConfigWarning {
    /// Dotted key path within the YAML (e.g. `encryption_key_hex`,
    /// `api_keys[0].key_hash`).
    pub key: String,
    pub kind: ConfigWarningKind,
    pub severity: ConfigWarningSeverity,
    /// Operator-facing remediation message.
    pub message: String,
}

/// Walk a YAML config file and emit warnings for inline secrets.
///
/// "Inline secret" means a key whose name matches one of the secret
/// patterns (`*_hex`, `*_secret*`, `*password*`, `*token*`, `key_hash`)
/// AND whose value is a non-empty string that is NOT:
///   - a recognised placeholder (`REPLACE_*`, `CHANGE_ME*`, `your-*`, etc.)
///   - an env-var template (`${VAR}` or `${VAR:default}`)
///
/// Returns `Ok(vec![])` when the file is absent — operators may run
/// entirely from env vars, which is the recommended posture. Reading a
/// present-but-unparseable YAML yields an `Err` so the doctor surfaces
/// a clear "YAML is broken" message rather than silently passing.
pub fn lint_secrets_in_yaml(
    yaml_path: &std::path::Path,
) -> Result<Vec<ConfigWarning>, AgentumError> {
    let contents = match std::fs::read_to_string(yaml_path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(AgentumError::Config(format!(
                "could not read {}: {e}",
                yaml_path.display()
            )));
        }
    };

    let value: serde_yaml::Value = serde_yaml::from_str(&contents).map_err(|e| {
        AgentumError::Config(format!("{}: YAML parse error: {e}", yaml_path.display()))
    })?;

    let mut warnings = Vec::new();
    walk_for_secrets(&value, String::new(), &mut warnings);
    Ok(warnings)
}

/// Recursive helper for `lint_secrets_in_yaml`. Walks every map entry,
/// inspecting string-valued fields whose key matches a secret pattern.
fn walk_for_secrets(value: &serde_yaml::Value, path: String, out: &mut Vec<ConfigWarning>) {
    match value {
        serde_yaml::Value::Mapping(map) => {
            for (k, v) in map {
                let key_str = match k {
                    serde_yaml::Value::String(s) => s.clone(),
                    other => match serde_yaml::to_string(other) {
                        Ok(s) => s.trim().to_string(),
                        Err(_) => continue,
                    },
                };
                let child_path = if path.is_empty() {
                    key_str.clone()
                } else {
                    format!("{path}.{key_str}")
                };
                if key_matches_secret_pattern(&key_str) {
                    if let serde_yaml::Value::String(value_str) = v {
                        if value_looks_inline_real(value_str) {
                            out.push(ConfigWarning {
                                key: child_path.clone(),
                                kind: ConfigWarningKind::InlineSecret,
                                severity: ConfigWarningSeverity::Warn,
                                message: format!(
                                    "`{key_str}` is set inline in YAML. Move it to env \
                                     (AGENTUM__{}) so the YAML file is safe to commit.",
                                    key_str.to_uppercase()
                                ),
                            });
                        }
                    }
                }
                walk_for_secrets(v, child_path, out);
            }
        }
        serde_yaml::Value::Sequence(seq) => {
            for (idx, item) in seq.iter().enumerate() {
                let child_path = format!("{path}[{idx}]");
                walk_for_secrets(item, child_path, out);
            }
        }
        _ => {}
    }
}

/// True when `key` looks like a secret-bearing field name. Matches the
/// canonical suffixes used across the codebase (`_hex`, `_secret`,
/// `_password`, `_token`, `key_hash`).
fn key_matches_secret_pattern(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.ends_with("_hex")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("token")
        || lower == "key_hash"
        || lower.ends_with("_key_hash")
}

/// True when `value` looks like a real inline secret rather than an
/// empty/placeholder/env-template that operators are expected to fill via
/// env at runtime.
fn value_looks_inline_real(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return false;
    }
    // env-var template — `config` crate substitutes these at load.
    if trimmed.starts_with("${") && trimmed.ends_with('}') {
        return false;
    }
    // Common placeholder texts shipped in the example file. We use
    // `contains` not `starts_with` because compound values like the
    // argon2id template
    //   `$argon2id$v=19$m=19456,t=2,p=1$REPLACE_WITH_BASE64_SALT$REPLACE_WITH_BASE64_HASH`
    // embed the placeholder mid-string. Any occurrence is enough to
    // treat the value as a fill-this-in template, not a real secret.
    let upper = trimmed.to_ascii_uppercase();
    let placeholders = [
        "REPLACE_WITH_",
        "REPLACE_ME",
        "CHANGE_ME",
        "CHANGEME",
        "YOUR_",
        "YOUR-",
        "PLACEHOLDER",
    ];
    if placeholders.iter().any(|p| upper.contains(p)) {
        return false;
    }
    // Standalone tokens (`TODO`, `XXX`) — match only as the trimmed
    // value, not as a substring, so a legitimate hash containing those
    // letters by coincidence isn't false-negatived.
    if upper == "TODO" || upper == "XXX" {
        return false;
    }
    true
}

#[cfg(test)]
mod lint_tests {
    use super::*;
    use std::io::Write;

    fn write_tmp_yaml(name: &str, body: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("agentum-lint-{name}"));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agentum.yaml");
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(body.as_bytes()).unwrap();
        path
    }

    #[test]
    fn key_pattern_matches_canonical_secret_suffixes() {
        assert!(key_matches_secret_pattern("encryption_key_hex"));
        assert!(key_matches_secret_pattern("capability_secret_hex"));
        assert!(key_matches_secret_pattern("operator_secret_hex"));
        assert!(key_matches_secret_pattern("api_token"));
        assert!(key_matches_secret_pattern("redis_password"));
        assert!(key_matches_secret_pattern("key_hash"));
        // Not a secret pattern.
        assert!(!key_matches_secret_pattern("scylla_nodes"));
        assert!(!key_matches_secret_pattern("gateway_port"));
        assert!(!key_matches_secret_pattern("log_level"));
    }

    #[test]
    fn value_looks_inline_real_skips_placeholders_and_env_templates() {
        // Empty / placeholder / env-template — NOT inline.
        assert!(!value_looks_inline_real(""));
        assert!(!value_looks_inline_real("REPLACE_WITH_64_HEX_CHARS"));
        assert!(!value_looks_inline_real("REPLACE_ME"));
        assert!(!value_looks_inline_real("change_me_please"));
        assert!(!value_looks_inline_real("your-secret-here"));
        assert!(!value_looks_inline_real("${AGENTUM__ENCRYPTION_KEY_HEX}"));
        // Real-looking values — flagged.
        assert!(value_looks_inline_real(
            "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
        ));
        assert!(value_looks_inline_real("$argon2id$v=19$m=19456..."));
    }

    #[test]
    fn lint_missing_file_returns_empty() {
        let path = std::env::temp_dir().join("agentum-lint-missing.yaml");
        let _ = std::fs::remove_file(&path);
        let r = lint_secrets_in_yaml(&path).unwrap();
        assert!(r.is_empty());
    }

    #[test]
    fn lint_flags_inline_hex_secret() {
        let path = write_tmp_yaml(
            "real-hex",
            "encryption_key_hex: \"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef\"\n\
             gateway_port: 7070\n",
        );
        let r = lint_secrets_in_yaml(&path).unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].key, "encryption_key_hex");
        assert!(matches!(r[0].kind, ConfigWarningKind::InlineSecret));
        assert!(r[0].message.contains("AGENTUM__ENCRYPTION_KEY_HEX"));
    }

    #[test]
    fn lint_ignores_placeholder_and_env_template() {
        let path = write_tmp_yaml(
            "placeholders",
            "encryption_key_hex: \"REPLACE_WITH_64_HEX_CHARS\"\n\
             capability_secret_hex: \"${AGENTUM__CAPABILITY_SECRET_HEX}\"\n\
             operator_secret_hex: \"\"\n",
        );
        let r = lint_secrets_in_yaml(&path).unwrap();
        assert!(r.is_empty(), "expected no warnings, got {r:?}");
    }

    #[test]
    fn lint_walks_into_lists_and_nested_maps() {
        let path = write_tmp_yaml(
            "nested",
            "api_keys:\n  \
                 - key_hash: \"$argon2id$v=19$m=19456,t=2,p=1$REPLACE_WITH_BASE64_SALT$REPLACE_WITH_BASE64_HASH\"\n    \
                   role: admin\n  \
                 - key_hash: \"$argon2id$v=19$m=19456,t=2,p=1$realsalt$realhash\"\n    \
                   role: operator\n",
        );
        let r = lint_secrets_in_yaml(&path).unwrap();
        // First entry uses placeholders → not flagged; second is real → flagged.
        assert_eq!(r.len(), 1, "got {r:?}");
        assert_eq!(r[0].key, "api_keys[1].key_hash");
    }

    #[test]
    fn lint_surfaces_yaml_parse_errors_as_config_error() {
        let path = write_tmp_yaml(
            "broken",
            "this is not: valid: yaml: at: all\n  - because the leaves are mappings\n",
        );
        let err = lint_secrets_in_yaml(&path).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("YAML parse error"), "got {msg}");
    }

    /// A minimal `AgentumConfig` that passes `validate()`. Used by the
    /// vault-backend allowlist tests below.
    fn valid_config() -> AgentumConfig {
        let hex64 = "0".repeat(64);
        AgentumConfig {
            kms_provider: "local".into(),
            encryption_key_hex: hex64.clone(),
            capability_secret_hex: hex64.clone(),
            operator_secret_hex: hex64,
            gateway_mode: "enforce".into(),
            database_url: "postgres://localhost/agentum".into(),
            vault_credential_ttl_seconds: 3600,
            hitl_timeout_seconds: 300,
            clickhouse_url: Some("http://localhost:8123".into()),
            scylla_nodes: vec!["127.0.0.1:9042".into()],
            ..AgentumConfig::default()
        }
    }

    #[test]
    fn validate_accepts_gcp_vault_backend() {
        // PASS2-VAULT-01: "gcp" is a recognised vault_backend now that the
        // GcpSecretsManagerProvider is wired into the backend selector.
        let mut cfg = valid_config();
        cfg.vault_backend = "gcp".into();
        assert!(cfg.validate().is_ok(), "gcp vault_backend must validate");
    }

    #[test]
    fn validate_rejects_unknown_vault_backend() {
        let mut cfg = valid_config();
        cfg.vault_backend = "not-a-backend".into();
        let err = cfg.validate().unwrap_err();
        assert!(
            err.to_string().contains("vault_backend must be one of"),
            "got {err}"
        );
    }

    #[test]
    fn validate_accepts_empty_scylla_nodes() {
        // Scylla is write-only (no reader outside `crates/agentum-scylla`;
        // Postgres remains authoritative), so a single-tenant / on-prem
        // deployment may omit it entirely — empty `scylla_nodes` must validate.
        let mut cfg = valid_config();
        cfg.scylla_nodes = Vec::new();
        assert!(
            cfg.validate().is_ok(),
            "empty scylla_nodes must validate now that Scylla is optional"
        );
    }
}

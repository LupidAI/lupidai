use std::sync::Arc;
use std::time::Duration;

use agentum_core::AgentumError;
use agentum_identity::CredentialEncryptor;

/// 60-second TTL for the access check cache.
/// Balances freshness (access grants/revocations propagate within 1 minute)
/// against database round-trip cost on the hot MCP tool-call path.
const ACCESS_CACHE_TTL: Duration = Duration::from_secs(60);

/// Refresh an OAuth token this many seconds before its stored expiry.
/// Gives the gateway a small buffer so clock skew or in-flight requests
/// never carry a token that expires mid-call.
pub const OAUTH_REFRESH_SKEW_SECONDS: i64 = 60;

/// After an access token expires, continue serving the cached value for this
/// long while refresh attempts are failing. After the grace window, the
/// gateway returns 503 and emits a `mcp_token_refresh_failed` audit event.
pub const OAUTH_GRACE_SECONDS: i64 = 300;

/// Default access-token lifetime when the token endpoint does not return
/// `expires_in`. RFC 6749 allows it to be omitted; most IdPs default to one
/// hour, so we mirror that.
pub const OAUTH_DEFAULT_EXPIRES_IN_SECONDS: i64 = 3600;

/// Sentinel `auth_type` for the OAuth 2.0 client-credentials grant path.
pub const OAUTH_AUTH_TYPE: &str = "oauth2_cc";

/// Identifies which MCP secret column a ciphertext belongs to.
/// Embedded in the AAD passed to `CredentialEncryptor::encrypt_with_aad` so a
/// DB-level column-swap of ciphertext fails to decrypt.
#[derive(Debug, Clone, Copy)]
pub enum AadColumn {
    ApiKey,
    OauthClientSecret,
    OauthAccessToken,
}

impl AadColumn {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ApiKey => "api_key",
            Self::OauthClientSecret => "oauth_client_secret",
            Self::OauthAccessToken => "oauth_access_token",
        }
    }
}

/// AAD for MCP-server secret ciphertexts stored in `mcp_servers.*_enc`.
pub fn aad_for_mcp_column(server_id: &str, column: AadColumn) -> String {
    format!("mcp_server:{server_id}:{}", column.as_str())
}

/// Maximum `expires_in` we'll accept from a token endpoint (1 year in seconds).
/// Guards against pathological IdP responses that would wedge the refresh
/// scheduler on an effectively infinite token.
const OAUTH_MAX_EXPIRES_IN_SECONDS: i64 = 365 * 24 * 3600;

/// Represents a registered MCP server from the `mcp_servers` table.
#[derive(Debug, Clone, serde::Serialize)]
pub struct McpServer {
    pub server_id: String,
    pub tenant_id: String,
    /// Project scope (MCP-REDESIGN, mig 191): `None` = legacy / tenant-wide;
    /// `Some(pid)` = configured for that project (owner: configure MCPs
    /// project-wise). Set at registration; surfaced + filtered by the console.
    pub project_id: Option<String>,
    pub name: String,
    pub description: String,
    pub url: String,
    pub auth_type: String,
    pub auth_header_name: String,
    #[serde(skip_serializing)]
    pub api_key_enc: String,
    pub status: String,
    pub created_at: String,
    pub updated_at: String,
    // ── OAuth 2.0 client-credentials ──
    // Populated only when `auth_type == OAUTH_AUTH_TYPE`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_client_id: Option<String>,
    /// AES-256-GCM-encrypted client secret. Never serialised.
    #[serde(skip_serializing, default)]
    pub oauth_client_secret_enc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_token_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_scopes: Option<String>,
    /// AES-256-GCM-encrypted access token fetched from the IdP. Never serialised.
    #[serde(skip_serializing, default)]
    pub oauth_access_token_enc: Option<String>,
    /// RFC3339 timestamp at which the cached access token expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_expires_at: Option<String>,
    // ── External secrets manager ──
    /// Where this server's credential is resolved from at injection time.
    /// `"static"` (default) uses `api_key_enc`; otherwise the gateway
    /// resolves a fresh value from the named external backend on cache miss.
    #[serde(default = "default_credential_source")]
    pub credential_source: String,
    /// Backend-specific reference (AWS ARN/name, Vault path, Key Vault URL).
    /// Required when `credential_source != "static"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<String>,
    /// How long the gateway caches a resolved external credential before
    /// re-fetching. Default 300 s.
    #[serde(default = "default_credential_cache_ttl")]
    pub credential_cache_ttl_seconds: i64,
}

/// Default `credential_source` for older rows / wire payloads that omit it.
fn default_credential_source() -> String {
    "static".to_string()
}

fn default_credential_cache_ttl() -> i64 {
    300
}

/// Optional OAuth 2.0 client-credentials configuration supplied at
/// registration time. All four fields are required together when
/// `auth_type == OAUTH_AUTH_TYPE`; the route layer enforces that invariant
/// before calling into the store.
#[derive(Debug, Clone)]
pub struct OAuthClientCredentials<'a> {
    pub client_id: &'a str,
    pub client_secret_plain: &'a str,
    pub token_url: &'a str,
    pub scopes: &'a str,
}

/// In-place credential rotation inputs for `update_from_existing`
/// (MCP-CONFIG-1). Every field is `None` by default → leave the existing
/// stored credential untouched (partial update). A `Some` value rotates that
/// one field. The OAuth client secret is supplied in plaintext and re-encrypted
/// at rest with the same column-bound AAD the register path uses.
///
/// Partial-update invariant: an omitted field never nulls the existing value.
/// For the OAuth client secret specifically, `Some("")` is treated as "leave
/// untouched" (the same blank-means-keep convention the register-vs-rotate UI
/// relies on) rather than clearing the secret to NULL.
#[derive(Debug, Clone, Default)]
pub struct McpCredentialUpdate<'a> {
    pub oauth_client_id: Option<&'a str>,
    /// Plaintext OAuth client secret to rotate in. `None`/`Some("")` = keep.
    pub oauth_client_secret_plain: Option<&'a str>,
    pub oauth_token_url: Option<&'a str>,
    pub oauth_scopes: Option<&'a str>,
    pub credential_source: Option<&'a str>,
    pub credential_ref: Option<&'a str>,
    pub credential_cache_ttl_seconds: Option<i64>,
}

/// External secrets-manager binding supplied at MCP server registration time.
/// Set when the credential value should be resolved
/// from a customer-controlled vault on the gateway hot path rather than read
/// from `api_key_enc`. Callers that want the historical static-key path
/// simply omit this field.
#[derive(Debug, Clone)]
pub struct ExternalCredentialBinding<'a> {
    /// One of the supported source tokens — `"aws_sm"`, `"hashicorp"`,
    /// `"azure_kv"`. Validated against the configured vault backend at
    /// resolve time, not at register time, so an operator can register a
    /// row before the cluster's vault backend is updated.
    pub source: &'a str,
    /// Backend-specific reference (AWS ARN/name, Vault path, Key Vault URL).
    pub reference: &'a str,
    /// Per-server cache TTL. `None` falls back to the migration default
    /// (300 s). Values <= 0 are clamped to the default by the resolver.
    pub cache_ttl_seconds: Option<i64>,
}

/// Shape every `SELECT *` on `mcp_servers` returns. Private to this module.
///
/// All OAuth columns are nullable TEXT. sqlx::Any cannot reliably decode a
/// SQL NULL into `Option<String>` via `#[derive(FromRow)]` on SQLite
/// (driver-level "Rust type `Option<String>` is not compatible with SQL
/// type `NULL`" error), so every OAuth column is COALESCE'd to the empty
/// string at the SELECT site and decoded as plain `String` here. The
/// `none_if_empty` helper restores the semantic `Option` afterwards so the
/// rest of the codebase doesn't have to change.
#[derive(sqlx::FromRow)]
struct ServerRow {
    server_id: String,
    tenant_id: String,
    // COALESCE'd to '' in MCP_SERVER_COLS; '' → None in the From impl.
    project_id: String,
    name: String,
    description: String,
    url: String,
    auth_type: String,
    auth_header_name: String,
    api_key_enc: String,
    status: String,
    created_at: String,
    updated_at: String,
    oauth_client_id: String,
    oauth_client_secret_enc: String,
    oauth_token_url: String,
    oauth_scopes: String,
    oauth_access_token_enc: String,
    oauth_expires_at: String,
    credential_source: String,
    credential_ref: String,
    // Stored as INTEGER on Postgres but sqlx::Any decodes it as i64 for
    // portability. Defaults to 300 in the migration so freshly-upgraded rows
    // have a sane TTL even if older code paths bypass the resolver.
    credential_cache_ttl_seconds: i64,
}

impl From<ServerRow> for McpServer {
    fn from(r: ServerRow) -> Self {
        let credential_source = if r.credential_source.is_empty() {
            default_credential_source()
        } else {
            r.credential_source
        };
        let credential_cache_ttl_seconds = if r.credential_cache_ttl_seconds <= 0 {
            default_credential_cache_ttl()
        } else {
            r.credential_cache_ttl_seconds
        };
        McpServer {
            server_id: r.server_id,
            tenant_id: r.tenant_id,
            project_id: none_if_empty_str(r.project_id),
            name: r.name,
            description: r.description,
            url: r.url,
            auth_type: r.auth_type,
            auth_header_name: r.auth_header_name,
            api_key_enc: r.api_key_enc,
            status: r.status,
            created_at: r.created_at,
            updated_at: r.updated_at,
            oauth_client_id: none_if_empty_str(r.oauth_client_id),
            oauth_client_secret_enc: none_if_empty_str(r.oauth_client_secret_enc),
            oauth_token_url: none_if_empty_str(r.oauth_token_url),
            oauth_scopes: none_if_empty_str(r.oauth_scopes),
            oauth_access_token_enc: none_if_empty_str(r.oauth_access_token_enc),
            oauth_expires_at: none_if_empty_str(r.oauth_expires_at),
            credential_source,
            credential_ref: none_if_empty_str(r.credential_ref),
            credential_cache_ttl_seconds,
        }
    }
}

/// Columns every caller selects from `mcp_servers`. Defined once so adding
/// a column only touches the `ALTER TABLE` migration and this constant.
/// Alias `server_id` / `tenant_id` via `COALESCE(...,'')` because the
/// in-process test fixture may return NULL-defaulted rows for some driver
/// combinations; the alias also mirrors the pre-OAuth SELECT shape.
///
/// All OAuth columns are NULL on non-oauth servers — COALESCE them to the
/// empty string at the SELECT site so sqlx::Any can decode them as plain
/// `String`. See `ServerRow` for the broader rationale.
const MCP_SERVER_COLS: &str = r#"COALESCE(server_id,'') AS server_id, COALESCE(tenant_id,'') AS tenant_id,
    COALESCE(project_id,'') AS project_id,
    name, description, url, auth_type, auth_header_name,
    api_key_enc, status, created_at, updated_at,
    COALESCE(oauth_client_id,'') AS oauth_client_id,
    COALESCE(oauth_client_secret_enc,'') AS oauth_client_secret_enc,
    COALESCE(oauth_token_url,'') AS oauth_token_url,
    COALESCE(oauth_scopes,'') AS oauth_scopes,
    COALESCE(oauth_access_token_enc,'') AS oauth_access_token_enc,
    COALESCE(oauth_expires_at,'') AS oauth_expires_at,
    COALESCE(credential_source,'static') AS credential_source,
    COALESCE(credential_ref,'') AS credential_ref,
    COALESCE(credential_cache_ttl_seconds,300) AS credential_cache_ttl_seconds"#;

/// Qualified-alias variant of [`MCP_SERVER_COLS`] for JOIN queries that use
/// the `mcp_servers s` alias (see `list_agent_servers` and `check_access`).
const MCP_SERVER_COLS_S: &str = r#"COALESCE(s.server_id,'') AS server_id, COALESCE(s.tenant_id,'') AS tenant_id,
    COALESCE(s.project_id,'') AS project_id,
    s.name, s.description, s.url, s.auth_type, s.auth_header_name,
    s.api_key_enc, s.status, s.created_at, s.updated_at,
    COALESCE(s.oauth_client_id,'') AS oauth_client_id,
    COALESCE(s.oauth_client_secret_enc,'') AS oauth_client_secret_enc,
    COALESCE(s.oauth_token_url,'') AS oauth_token_url,
    COALESCE(s.oauth_scopes,'') AS oauth_scopes,
    COALESCE(s.oauth_access_token_enc,'') AS oauth_access_token_enc,
    COALESCE(s.oauth_expires_at,'') AS oauth_expires_at,
    COALESCE(s.credential_source,'static') AS credential_source,
    COALESCE(s.credential_ref,'') AS credential_ref,
    COALESCE(s.credential_cache_ttl_seconds,300) AS credential_cache_ttl_seconds"#;

/// Treat empty strings as `None` for optional TEXT columns. PostgreSQL
/// distinguishes NULL from empty-string on these columns, but the
/// `NULLIF($n,'')` pattern used on INSERT paths means we never write ''
/// through our code — an empty string that does sneak in (e.g. from a
/// test fixture) should still be treated as "unset".
fn none_if_empty_str(s: String) -> Option<String> {
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// Represents an agent's access grant to an MCP server.
#[derive(Debug, Clone, serde::Serialize)]
pub struct McpServerAccess {
    pub access_id: String,
    pub server_id: String,
    pub agent_id: String,
    pub allowed_tools: Vec<String>,
    pub created_at: String,
}

/// A server the agent SELF-DECLARED (via the SDK at `/sdk/register`, persisted
/// to `agent_mcp_servers`), reconciled against the operator-managed grant
/// tables so the MCP console can SEE reach drift.
///
/// MCP-SEE-1: declared inventory is self-reported by the agent and is purely
/// informational — surfacing a `DeclaredMcpServer` must NEVER create, modify,
/// or promote a `mcp_server_access` grant. `enforcement_state` reports how the
/// declared row reconciles against the grant tables; it does not change them.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DeclaredMcpServer {
    /// Self-declared server name (the only stable key stdio MCPs have — there
    /// is no URL for stdio transports like firecrawl/context7).
    pub server_name: String,
    /// Declared transport (`http`, `stdio`, `unknown`, …).
    pub transport: String,
    /// Declared upstream (URL for HTTP transports; may be empty for stdio).
    pub upstream: String,
    /// Declared tool names in LLM wire format, parsed from the stored JSON.
    pub tools: Vec<String>,
    /// When the agent first declared this server.
    pub discovered_at: String,
    /// Reconciliation against the grant tables:
    /// - `granted` — a matching active `mcp_server_access` grant exists.
    /// - `observed-ungoverned` — declared, but no operator grant (drift).
    /// - `revoked` — a matching grant exists but the registered server is
    ///   disabled (operator pulled it).
    pub enforcement_state: String,
    /// Canonical registered `server_id` this declared server reconciles to
    /// (the tenant-scoped registry match by name). `None` when the declared
    /// server isn't registered (observed-ungoverned). Lets the Reach view show
    /// the exact `server_id` a governed declared server maps to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_server_id: Option<String>,
}

/// Result of checking whether an agent can access a given MCP server.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum AccessCheck {
    /// Access granted; includes the server record and the agent's allowed tool list.
    Allowed {
        server: McpServer,
        allowed_tools: Vec<String>,
    },
    /// The upstream URL is not registered in `mcp_servers`.
    ServerNotRegistered,
    /// The server exists but is disabled.
    ServerDisabled,
    /// The server exists and is active, but the agent has no access row.
    AgentNotAuthorized,
    /// The agent has access, but the specific tool is not in their allowed list.
    ToolNotAllowed { tool: String },
}

/// Database-backed store for MCP server registrations and agent access control.
pub struct McpServerStore {
    pool: sqlx::AnyPool,
    encryptor: CredentialEncryptor,
    /// In-memory cache of decrypted API keys keyed by server_id.
    /// Avoids AES-256-GCM decryption on every gateway request; invalidated on
    /// update() and delete(). Uses papaya (epoch-based lock-free map): readers
    /// never block on writes, and the critical section has no async work.
    key_cache: papaya::HashMap<String, String>,
    /// TTL cache for `check_access` results, keyed by `(agent_id, server_url, tool_name)`.
    ///
    /// Eliminates repeated database JOIN queries on the MCP tool-call hot path.
    /// Entries expire after [`ACCESS_CACHE_TTL`] (60 s) so access grants and
    /// revocations propagate within one minute without requiring manual invalidation.
    /// Invalidated on any write operation (grant/revoke/update/delete) since these
    /// are infrequent admin-plane calls and correctness trumps cache efficiency here.
    access_cache: moka::sync::Cache<(String, String, String, String), AccessCheck>,
    /// TTL cache mapping upstream URL → registered server name.
    ///
    /// Populated on the Cedar-eval path so policies can gate on
    /// `context.mcp_server_name`. The `mcp_servers.url`
    /// column is UNIQUE, so this lookup is tenant-agnostic and safe to cache
    /// cross-tenant: the access-check later enforces tenant isolation.
    /// Invalidated alongside [`access_cache`] on any server write.
    url_name_cache: moka::sync::Cache<String, String>,
    /// url → canonical `server_id` (MCP-REDESIGN Phase 2b item 1). Sibling of
    /// `url_name_cache` so the gateway can resolve the canonical server_id
    /// pre-Cedar (for the `mcp/{server_id}/{tool}` resource) without an extra
    /// uncached DB hit. Same cross-tenant-safe rationale (url is UNIQUE).
    /// Invalidated alongside `url_name_cache` on any server write.
    url_id_cache: moka::sync::Cache<String, String>,
    /// Per-server asynchronous mutex used to serialise OAuth token refreshes.
    ///
    /// When several concurrent tool-call requests find the cached access
    /// token expired at the same time, only one of them hits the IdP; the
    /// rest wait behind this lock and re-read the freshly-persisted token.
    /// This is the anti–thundering-herd guard. DashMap is used
    /// for lock-free lookup of the per-server `Arc<tokio::Mutex<()>>`; the
    /// inner `Mutex` is async so holding it across an `await` is sound.
    oauth_refresh_locks: dashmap::DashMap<String, Arc<tokio::sync::Mutex<()>>>,
    /// Per-server external-credential cache. Keyed on
    /// `server_id` rather than `(server_id, credential_ref)` because each
    /// row has at most one external reference at a time and a re-bind
    /// invalidates the entry through `key_cache.pin().remove()` on update.
    /// Entries carry both the plaintext and the wall-clock expiry so the
    /// resolver can distinguish "fresh" from "stale-but-within-grace".
    external_credential_cache: dashmap::DashMap<String, ExternalCredentialEntry>,
    /// Per-server async mutex coalescing concurrent external-credential
    /// refreshes (mirrors `oauth_refresh_locks`).
    external_refresh_locks: dashmap::DashMap<String, Arc<tokio::sync::Mutex<()>>>,
}

/// Cached external-secret value.
#[derive(Clone)]
struct ExternalCredentialEntry {
    plaintext: String,
    /// Wall-clock instant after which the cached value is considered stale
    /// and a refresh should be attempted on the next access.
    expires_at: chrono::DateTime<chrono::Utc>,
    /// Reference the cached value was fetched against — invalidated if the
    /// MCP server's `credential_ref` is later changed.
    fetched_for_ref: String,
}

impl McpServerStore {
    pub fn new(pool: sqlx::AnyPool, encryptor: CredentialEncryptor) -> Self {
        let access_cache = moka::sync::Cache::builder()
            .max_capacity(4096)
            .time_to_live(ACCESS_CACHE_TTL)
            .build();
        let url_name_cache = moka::sync::Cache::builder()
            .max_capacity(1024)
            .time_to_live(ACCESS_CACHE_TTL)
            .build();
        let url_id_cache = moka::sync::Cache::builder()
            .max_capacity(1024)
            .time_to_live(ACCESS_CACHE_TTL)
            .build();
        Self {
            pool,
            encryptor,
            key_cache: papaya::HashMap::new(),
            access_cache,
            url_name_cache,
            url_id_cache,
            oauth_refresh_locks: dashmap::DashMap::new(),
            external_credential_cache: dashmap::DashMap::new(),
            external_refresh_locks: dashmap::DashMap::new(),
        }
    }

    /// Register a new MCP server. The API key is encrypted before storage.
    ///
    /// For OAuth 2.0 client-credentials servers, set `auth_type = "oauth2_cc"`
    /// and pass `oauth` with the IdP configuration; the client secret is
    /// encrypted at rest under the same key as `api_key_enc`. When `oauth`
    /// is `Some`, the legacy `api_key_plain` argument is ignored.
    #[allow(clippy::too_many_arguments)]
    pub async fn register(
        &self,
        name: &str,
        description: &str,
        url: &str,
        auth_type: &str,
        auth_header_name: &str,
        api_key_plain: &str,
        status: &str,
        tenant_id: &str,
    ) -> Result<McpServer, AgentumError> {
        self.register_inner(
            name,
            description,
            url,
            auth_type,
            auth_header_name,
            api_key_plain,
            status,
            tenant_id,
            None,
            None,
        )
        .await
    }

    /// Register a new MCP server that authenticates via OAuth 2.0
    /// client-credentials. Bypasses the static-key path in [`register`] and
    /// persists the supplied client secret encrypted at rest. The cached
    /// access token starts unset — the gateway will fetch one on the first
    /// request.
    // reason: each parameter maps to a distinct mcp_servers row column; bundling
    // would force every callsite to construct a one-shot struct without simpler
    // call ergonomics.
    #[allow(clippy::too_many_arguments)]
    pub async fn register_oauth(
        &self,
        name: &str,
        description: &str,
        url: &str,
        auth_header_name: &str,
        oauth: OAuthClientCredentials<'_>,
        status: &str,
        tenant_id: &str,
    ) -> Result<McpServer, AgentumError> {
        self.register_inner(
            name,
            description,
            url,
            OAUTH_AUTH_TYPE,
            auth_header_name,
            "",
            status,
            tenant_id,
            Some(oauth),
            None,
        )
        .await
    }

    /// Register a new MCP server whose credential is resolved from an
    /// external secrets manager at injection time.
    /// `auth_type` still controls how the resolved value is injected into
    /// the upstream HTTP request (typical choices: `"bearer"`, `"header"`).
    /// `api_key_plain` is intentionally accepted but ignored — there is no
    /// static fallback, by design, so the only credential source is the
    /// configured external backend.
    #[allow(clippy::too_many_arguments)]
    pub async fn register_with_external_credential(
        &self,
        name: &str,
        description: &str,
        url: &str,
        auth_type: &str,
        auth_header_name: &str,
        external: ExternalCredentialBinding<'_>,
        status: &str,
        tenant_id: &str,
    ) -> Result<McpServer, AgentumError> {
        self.register_inner(
            name,
            description,
            url,
            auth_type,
            auth_header_name,
            "",
            status,
            tenant_id,
            None,
            Some(external),
        )
        .await
    }

    /// Set (or clear) the project scope of a registered server (MCP-REDESIGN
    /// mig 191: configure MCPs project-wise). Called by the registration handler
    /// immediately after the revisioned `register*` so a fresh server is scoped
    /// to the project it was registered under. Tenant-checked. Additive — the
    /// `register*` signatures are unchanged so their ~20 existing callers
    /// (tests, enforcer, handler) keep compiling. Empty/`None` clears the scope.
    pub async fn set_project_id(
        &self,
        server_id: &str,
        project_id: Option<&str>,
        tenant_id: &str,
    ) -> Result<(), AgentumError> {
        sqlx::query(
            "UPDATE mcp_servers SET project_id = NULLIF($1,''), updated_at = $2 \
             WHERE server_id = $3 AND tenant_id = $4",
        )
        .bind(project_id.unwrap_or(""))
        .bind(chrono::Utc::now().to_rfc3339())
        .bind(server_id)
        .bind(tenant_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn register_inner(
        &self,
        name: &str,
        description: &str,
        url: &str,
        auth_type: &str,
        auth_header_name: &str,
        api_key_plain: &str,
        status: &str,
        tenant_id: &str,
        oauth: Option<OAuthClientCredentials<'_>>,
        external: Option<ExternalCredentialBinding<'_>>,
    ) -> Result<McpServer, AgentumError> {
        let server_id = uuid::Uuid::new_v4().to_string();
        let now = chrono::Utc::now().to_rfc3339();

        // Each MCP secret column gets its own column-bound AAD
        // so a DB-level blob swap (api_key_enc value moved into
        // oauth_client_secret_enc, etc.) surfaces as a decryption failure
        // instead of silently leaking the wrong value into the wrong header.
        let api_key_enc = if api_key_plain.is_empty() {
            String::new()
        } else {
            let aad = aad_for_mcp_column(&server_id, AadColumn::ApiKey);
            self.encryptor
                .encrypt_with_aad(api_key_plain.as_bytes(), aad.as_bytes())?
        };

        // OAuth fields. We encrypt the client secret at rest using the same
        // CredentialEncryptor that guards `api_key_enc`. Plaintext scopes
        // are stored as-is (they are not a secret).
        let (client_id, client_secret_enc, token_url, scopes) = match oauth.as_ref() {
            Some(o) => {
                let aad = aad_for_mcp_column(&server_id, AadColumn::OauthClientSecret);
                let enc = self
                    .encryptor
                    .encrypt_with_aad(o.client_secret_plain.as_bytes(), aad.as_bytes())?;
                (
                    Some(o.client_id.to_string()),
                    Some(enc),
                    Some(o.token_url.to_string()),
                    Some(o.scopes.to_string()),
                )
            }
            None => (None, None, None, None),
        };

        // External secrets binding. None → defaults
        // ('static', NULL ref, 300s TTL); Some → caller-supplied source/ref
        // and either the supplied TTL or the migration default.
        let (cred_source, cred_ref, cred_ttl): (String, Option<String>, i64) =
            match external.as_ref() {
                Some(e) => (
                    e.source.to_string(),
                    Some(e.reference.to_string()),
                    e.cache_ttl_seconds
                        .filter(|v| *v > 0)
                        .unwrap_or_else(default_credential_cache_ttl),
                ),
                None => ("static".to_string(), None, default_credential_cache_ttl()),
            };

        sqlx::query(
            r#"INSERT INTO mcp_servers
                   (server_id, tenant_id, name, description, url, auth_type, auth_header_name,
                    api_key_enc, status, created_at, updated_at,
                    oauth_client_id, oauth_client_secret_enc, oauth_token_url, oauth_scopes,
                    oauth_access_token_enc, oauth_expires_at,
                    credential_source, credential_ref, credential_cache_ttl_seconds)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11,
                       NULLIF($12,''), NULLIF($13,''), NULLIF($14,''), NULLIF($15,''),
                       NULL, NULL,
                       $16, NULLIF($17,''), $18)"#,
        )
        .bind(&server_id)
        .bind(tenant_id)
        .bind(name)
        .bind(description)
        .bind(url)
        .bind(auth_type)
        .bind(auth_header_name)
        .bind(&api_key_enc)
        .bind(status)
        .bind(&now)
        .bind(&now)
        .bind(client_id.as_deref().unwrap_or(""))
        .bind(client_secret_enc.as_deref().unwrap_or(""))
        .bind(token_url.as_deref().unwrap_or(""))
        .bind(scopes.as_deref().unwrap_or(""))
        .bind(&cred_source)
        .bind(cred_ref.as_deref().unwrap_or(""))
        .bind(cred_ttl)
        .execute(&self.pool)
        .await?;

        Ok(McpServer {
            server_id,
            tenant_id: tenant_id.to_string(),
            // project_id is set by the registration handler via `set_project_id`
            // right after register (kept out of the register* signatures to avoid
            // churning their ~20 callers). The fresh row is NULL here.
            project_id: None,
            name: name.to_string(),
            description: description.to_string(),
            url: url.to_string(),
            auth_type: auth_type.to_string(),
            auth_header_name: auth_header_name.to_string(),
            api_key_enc,
            status: status.to_string(),
            created_at: now.clone(),
            updated_at: now,
            oauth_client_id: client_id,
            oauth_client_secret_enc: client_secret_enc,
            oauth_token_url: token_url,
            oauth_scopes: scopes,
            oauth_access_token_enc: None,
            oauth_expires_at: None,
            credential_source: cred_source,
            credential_ref: cred_ref,
            credential_cache_ttl_seconds: cred_ttl,
        })
    }

    /// Fetch a server by its primary key.
    pub async fn get(&self, server_id: &str) -> Result<McpServer, AgentumError> {
        let sql = format!("SELECT {MCP_SERVER_COLS} FROM mcp_servers WHERE server_id = $1");
        let r: ServerRow = sqlx::query_as(&sql)
            .bind(server_id)
            .fetch_optional(&self.pool)
            .await?
            .ok_or_else(|| AgentumError::NotFound(format!("mcp server not found: {server_id}")))?;
        Ok(r.into())
    }

    /// Fetch a server by its tenant-scoped name. Used by `admin.bootstrap()`
    /// to check whether a named server already exists before
    /// minting a new one. Tenant-scoped on purpose: names are unique per
    /// tenant, not globally.
    pub async fn get_by_name(
        &self,
        tenant_id: &str,
        name: &str,
    ) -> Result<Option<McpServer>, AgentumError> {
        let sql =
            format!("SELECT {MCP_SERVER_COLS} FROM mcp_servers WHERE tenant_id = $1 AND name = $2");
        let r: Option<ServerRow> = sqlx::query_as(&sql)
            .bind(tenant_id)
            .bind(name)
            .fetch_optional(&self.pool)
            .await?;
        Ok(r.map(Into::into))
    }

    /// Fetch a server by its URL (used by gateway for routing; intentionally cross-tenant).
    pub async fn get_by_url(&self, url: &str) -> Result<McpServer, AgentumError> {
        let sql = format!("SELECT {MCP_SERVER_COLS} FROM mcp_servers WHERE url = $1");
        let r: ServerRow = sqlx::query_as(&sql)
            .bind(url)
            .fetch_optional(&self.pool)
            .await?
            .ok_or_else(|| {
                AgentumError::NotFound(format!("mcp server not found for url: {url}"))
            })?;
        Ok(r.into())
    }

    /// Resolve a declared / observed server reference — its upstream URL, or a
    /// known alias (`serverInfo.name`, framework plugin id) — to the canonical
    /// registered `server_id`, **scoped to the tenant**. This is the single
    /// resolver both write-paths (declared-inventory sync + audit-time session
    /// materialisation) use so "the server the agent connects to" maps to the
    /// exact same `server_id` an operator authorized. Best-effort: returns
    /// `None` on miss or DB error so callers on hot / spawned paths never fail.
    /// Tenant-scoped on purpose (unlike the cross-tenant routing `get_by_url`).
    /// MCP-REDESIGN Phase 1 (canonical identity).
    pub async fn resolve_server_id(&self, tenant_id: &str, reference: &str) -> Option<String> {
        if reference.is_empty() {
            return None;
        }
        // 1) Tenant-scoped exact URL match against the registry.
        let by_url: Result<Option<String>, _> = sqlx::query_scalar(
            "SELECT server_id FROM mcp_servers WHERE tenant_id = $1 AND url = $2",
        )
        .bind(tenant_id)
        .bind(reference)
        .fetch_optional(&self.pool)
        .await;
        if let Ok(Some(id)) = by_url {
            return Some(id);
        }
        // 2) Alias match (serverInfo.name / framework plugin id → server_id).
        let by_alias: Result<Option<String>, _> = sqlx::query_scalar(
            "SELECT server_id FROM mcp_server_aliases WHERE tenant_id = $1 AND alias = $2",
        )
        .bind(tenant_id)
        .bind(reference)
        .fetch_optional(&self.pool)
        .await;
        if let Ok(Some(id)) = by_alias {
            return Some(id);
        }
        // 3) Name match — the SDK / host commonly sends the configured server
        //    *name* (stdio servers have no URL; a name may not be aliased, and a
        //    host-configured URL may not byte-match the registry). Last resort so
        //    the more-specific URL/alias lookups win. Names aren't unique →
        //    LIMIT 1, newest first.
        let by_name: Result<Option<String>, _> = sqlx::query_scalar(
            "SELECT server_id FROM mcp_servers WHERE tenant_id = $1 AND name = $2 \
             ORDER BY created_at DESC LIMIT 1",
        )
        .bind(tenant_id)
        .bind(reference)
        .fetch_optional(&self.pool)
        .await;
        match by_name {
            Ok(Some(id)) => Some(id),
            _ => None,
        }
    }

    /// List registered MCP servers for a tenant, most recent first.
    pub async fn list(&self, tenant_id: &str) -> Result<Vec<McpServer>, AgentumError> {
        let sql = format!(
            "SELECT {MCP_SERVER_COLS} FROM mcp_servers WHERE tenant_id = $1 ORDER BY created_at DESC"
        );
        let rows: Vec<ServerRow> = sqlx::query_as(&sql)
            .bind(tenant_id)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    /// Update a server's fields. Only `Some` values are applied; `None` fields
    /// keep their current value. If `api_key_plain` is provided it is encrypted.
    ///
    /// Fetches the current record from DB to fill in unchanged fields.
    /// If the caller already holds the record (e.g. after an IDOR ownership
    /// check), prefer [`update_from_existing`] to avoid a redundant SELECT.
    #[allow(clippy::too_many_arguments)]
    pub async fn update(
        &self,
        server_id: &str,
        name: Option<&str>,
        description: Option<&str>,
        url: Option<&str>,
        auth_type: Option<&str>,
        auth_header_name: Option<&str>,
        api_key_plain: Option<&str>,
        status: Option<&str>,
    ) -> Result<McpServer, AgentumError> {
        let existing = self.get(server_id).await?;
        self.update_from_existing(
            existing,
            name,
            description,
            url,
            auth_type,
            auth_header_name,
            api_key_plain,
            status,
            McpCredentialUpdate::default(),
        )
        .await
    }

    /// Like [`update`] but accepts the already-loaded record to skip an extra
    /// SELECT. Use this when the caller has already fetched the server (e.g.
    /// for an ownership/IDOR check) to avoid a redundant DB round-trip.
    #[allow(clippy::too_many_arguments)]
    pub async fn update_from_existing(
        &self,
        existing: McpServer,
        name: Option<&str>,
        description: Option<&str>,
        url: Option<&str>,
        auth_type: Option<&str>,
        auth_header_name: Option<&str>,
        api_key_plain: Option<&str>,
        status: Option<&str>,
        creds: McpCredentialUpdate<'_>,
    ) -> Result<McpServer, AgentumError> {
        let now = chrono::Utc::now().to_rfc3339();

        let new_name = name.unwrap_or(&existing.name);
        let new_desc = description.unwrap_or(&existing.description);
        let new_url = url.unwrap_or(&existing.url);
        let new_auth_type = auth_type.unwrap_or(&existing.auth_type);
        let new_auth_header = auth_header_name.unwrap_or(&existing.auth_header_name);
        let new_status = status.unwrap_or(&existing.status);

        let new_api_key_enc = match api_key_plain {
            Some("") => String::new(),
            Some(key) => {
                let aad = aad_for_mcp_column(&existing.server_id, AadColumn::ApiKey);
                self.encryptor
                    .encrypt_with_aad(key.as_bytes(), aad.as_bytes())?
            }
            None => existing.api_key_enc.clone(),
        };

        // OAuth fields (MCP-CONFIG-1): partial rotation. `None`/`Some("")` on
        // the client secret keeps the existing ciphertext (never null it);
        // `Some(non-empty)` re-encrypts with the same column-bound AAD the
        // register path uses. The non-secret fields (client_id/token_url/
        // scopes) are simple keep-or-replace.
        let new_oauth_client_id = match creds.oauth_client_id {
            Some(v) => Some(v.to_string()),
            None => existing.oauth_client_id.clone(),
        };
        // Did the operator actually rotate the client secret this call? If so,
        // the cached OAuth access token was minted with the OLD secret and must
        // be discarded so the gateway re-fetches with the new one (fail-safe:
        // never keep serving a token whose backing secret just changed).
        let secret_rotated = matches!(creds.oauth_client_secret_plain, Some(s) if !s.is_empty());
        let new_oauth_client_secret_enc = if secret_rotated {
            let secret = creds.oauth_client_secret_plain.unwrap_or_default();
            let aad = aad_for_mcp_column(&existing.server_id, AadColumn::OauthClientSecret);
            Some(
                self.encryptor
                    .encrypt_with_aad(secret.as_bytes(), aad.as_bytes())?,
            )
        } else {
            existing.oauth_client_secret_enc.clone()
        };
        let new_oauth_token_url = match creds.oauth_token_url {
            Some(v) => Some(v.to_string()),
            None => existing.oauth_token_url.clone(),
        };
        let new_oauth_scopes = match creds.oauth_scopes {
            Some(v) => Some(v.to_string()),
            None => existing.oauth_scopes.clone(),
        };

        // External-credential binding (MCP-CONFIG-1): keep-or-replace per field.
        let new_cred_source = creds
            .credential_source
            .map(str::to_string)
            .unwrap_or_else(|| existing.credential_source.clone());
        let new_cred_ref = match creds.credential_ref {
            Some(v) => Some(v.to_string()),
            None => existing.credential_ref.clone(),
        };
        let new_cred_ttl = creds
            .credential_cache_ttl_seconds
            .filter(|v| *v > 0)
            .unwrap_or(existing.credential_cache_ttl_seconds);

        // On a secret rotation, drop the cached access token + expiry so the
        // gateway re-fetches; otherwise preserve whatever was cached.
        let new_oauth_access_token_enc = if secret_rotated {
            None
        } else {
            existing.oauth_access_token_enc.clone()
        };
        let new_oauth_expires_at = if secret_rotated {
            None
        } else {
            existing.oauth_expires_at.clone()
        };

        // NULLIF($,'') maps the absence of a value (we bind "" for None) to a
        // SQL NULL only when the field was never set; for kept fields we re-bind
        // the existing ciphertext/value so it survives unchanged.
        sqlx::query(
            r#"UPDATE mcp_servers
               SET name = $1, description = $2, url = $3, auth_type = $4,
                   auth_header_name = $5, api_key_enc = $6, status = $7, updated_at = $8,
                   oauth_client_id = NULLIF($10,''),
                   oauth_client_secret_enc = NULLIF($11,''),
                   oauth_token_url = NULLIF($12,''),
                   oauth_scopes = NULLIF($13,''),
                   credential_source = $14,
                   credential_ref = NULLIF($15,''),
                   credential_cache_ttl_seconds = $16,
                   oauth_access_token_enc = NULLIF($17,''),
                   oauth_expires_at = NULLIF($18,'')
               WHERE server_id = $9"#,
        )
        .bind(new_name)
        .bind(new_desc)
        .bind(new_url)
        .bind(new_auth_type)
        .bind(new_auth_header)
        .bind(&new_api_key_enc)
        .bind(new_status)
        .bind(&now)
        .bind(&existing.server_id)
        .bind(new_oauth_client_id.as_deref().unwrap_or(""))
        .bind(new_oauth_client_secret_enc.as_deref().unwrap_or(""))
        .bind(new_oauth_token_url.as_deref().unwrap_or(""))
        .bind(new_oauth_scopes.as_deref().unwrap_or(""))
        .bind(&new_cred_source)
        .bind(new_cred_ref.as_deref().unwrap_or(""))
        .bind(new_cred_ttl)
        .bind(new_oauth_access_token_enc.as_deref().unwrap_or(""))
        .bind(new_oauth_expires_at.as_deref().unwrap_or(""))
        .execute(&self.pool)
        .await?;

        // Invalidate caches — key decryption cache, access check cache, and
        // URL→name cache (the rename may change the server's canonical name).
        self.key_cache.pin().remove(&existing.server_id);
        self.access_cache.invalidate_all();
        self.url_name_cache.invalidate_all();
        self.url_id_cache.invalidate_all();
        // External-credential cache is keyed on server_id; the row's
        // credential_ref / source / TTL may have changed.
        self.external_credential_cache.remove(&existing.server_id);

        Ok(McpServer {
            server_id: existing.server_id,
            // Update preserves project scope (rename/reconfig ≠ re-scope).
            project_id: existing.project_id,
            tenant_id: existing.tenant_id,
            name: new_name.to_string(),
            description: new_desc.to_string(),
            url: new_url.to_string(),
            auth_type: new_auth_type.to_string(),
            auth_header_name: new_auth_header.to_string(),
            api_key_enc: new_api_key_enc,
            status: new_status.to_string(),
            created_at: existing.created_at,
            updated_at: now,
            oauth_client_id: new_oauth_client_id,
            oauth_client_secret_enc: new_oauth_client_secret_enc,
            oauth_token_url: new_oauth_token_url,
            oauth_scopes: new_oauth_scopes,
            oauth_access_token_enc: new_oauth_access_token_enc,
            oauth_expires_at: new_oauth_expires_at,
            credential_source: new_cred_source,
            credential_ref: new_cred_ref,
            credential_cache_ttl_seconds: new_cred_ttl,
        })
    }

    /// Delete a server registration. Cascades to mcp_server_access rows via FK.
    pub async fn delete(&self, server_id: &str) -> Result<(), AgentumError> {
        let result = sqlx::query("DELETE FROM mcp_servers WHERE server_id = $1")
            .bind(server_id)
            .execute(&self.pool)
            .await?;

        if result.rows_affected() == 0 {
            return Err(AgentumError::NotFound(format!(
                "mcp server not found: {server_id}"
            )));
        }
        // Evict the cached decrypted key and all access-check entries for this server.
        self.key_cache.pin().remove(server_id);
        self.access_cache.invalidate_all();
        self.url_name_cache.invalidate_all();
        self.url_id_cache.invalidate_all();
        self.external_credential_cache.remove(server_id);
        Ok(())
    }

    /// Grant (or update via upsert) an agent's access to a server with an
    /// allowed-tools list.
    pub async fn grant_access(
        &self,
        server_id: &str,
        agent_id: &str,
        allowed_tools: Vec<String>,
        tenant_id: &str,
    ) -> Result<McpServerAccess, AgentumError> {
        let access_id = uuid::Uuid::new_v4().to_string();
        let now = chrono::Utc::now().to_rfc3339();
        let tools_json = serde_json::to_string(&allowed_tools)?;

        sqlx::query(
            r#"INSERT INTO mcp_server_access
                   (access_id, tenant_id, server_id, agent_id, allowed_tools, created_at)
               VALUES ($1, $2, $3, $4, $5, $6)
               ON CONFLICT(server_id, agent_id)
               DO UPDATE SET allowed_tools = excluded.allowed_tools"#,
        )
        .bind(&access_id)
        .bind(tenant_id)
        .bind(server_id)
        .bind(agent_id)
        .bind(&tools_json)
        .bind(&now)
        .execute(&self.pool)
        .await?;

        // Invalidate access-check cache — the agent's allowed tools changed.
        self.access_cache.invalidate_all();

        Ok(McpServerAccess {
            access_id,
            server_id: server_id.to_string(),
            agent_id: agent_id.to_string(),
            allowed_tools,
            created_at: now,
        })
    }

    /// GOVERNED-CAPABILITY-LIFECYCLE FIX 3: when an agent is granted access to an
    /// MCP server (via promote or the operator grant UI), also DECLARE the server
    /// in the agent's MCP inventory (`agent_mcp_servers`). Without this the
    /// `granted`/`drift` reconciliation in `list_declared_servers_reconciled`
    /// (which enumerates `FROM agent_mcp_servers`) never sees the server, so the
    /// candidate stays `drift:true` forever and the Agent module never surfaces
    /// the promoted MCP — the "declare" half of discover→declare→enforce.
    ///
    /// Idempotent on `(agent_id, server_name)`: a fresh promote inserts the full
    /// row (display fields derived from the `mcp_servers` registry, `tools` = the
    /// granted set); a server the SDK already declared keeps its row and tools and
    /// only has `mcp_server_id` reconciled in. Skips silently when the server
    /// isn't registered or is cross-tenant — the access grant itself already
    /// landed, so a missing declaration must not fail the grant.
    pub async fn declare_server_for_grant(
        &self,
        agent_id: &str,
        server_id: &str,
        tools: &[String],
        tenant_id: &str,
    ) -> Result<(), AgentumError> {
        let server = match self.get(server_id).await {
            Ok(s) => s,
            Err(_) => return Ok(()),
        };
        if !server.tenant_id.is_empty() && server.tenant_id != tenant_id {
            return Ok(());
        }
        let agent_mcp_id = uuid::Uuid::new_v4().to_string();
        let transport = if server.url.contains("/sse") {
            "sse"
        } else {
            "streamable-http"
        };
        let tools_json = serde_json::to_string(tools)?;
        sqlx::query(
            r#"INSERT INTO agent_mcp_servers
                   (agent_mcp_id, agent_id, server_name, transport, upstream, tools, mcp_server_id)
               VALUES ($1, $2, $3, $4, $5, $6, $7)
               ON CONFLICT(agent_id, server_name)
               DO UPDATE SET mcp_server_id = excluded.mcp_server_id"#,
        )
        .bind(&agent_mcp_id)
        .bind(agent_id)
        .bind(&server.name)
        .bind(transport)
        .bind(&server.url)
        .bind(&tools_json)
        .bind(server_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Revoke an agent's access to a server.
    pub async fn revoke_access(&self, server_id: &str, agent_id: &str) -> Result<(), AgentumError> {
        let result =
            sqlx::query("DELETE FROM mcp_server_access WHERE server_id = $1 AND agent_id = $2")
                .bind(server_id)
                .bind(agent_id)
                .execute(&self.pool)
                .await?;

        if result.rows_affected() == 0 {
            return Err(AgentumError::NotFound(format!(
                "access not found for server={server_id} agent={agent_id}"
            )));
        }
        // Invalidate access-check cache — the agent's access was revoked.
        self.access_cache.invalidate_all();
        Ok(())
    }

    /// List all agents with access to a given server.
    pub async fn list_access(&self, server_id: &str) -> Result<Vec<McpServerAccess>, AgentumError> {
        #[derive(sqlx::FromRow)]
        struct AccessRow {
            access_id: String,
            server_id: String,
            agent_id: String,
            allowed_tools: String,
            created_at: String,
        }

        let rows: Vec<AccessRow> = sqlx::query_as(
            r#"SELECT COALESCE(access_id,'') AS access_id, server_id, agent_id, allowed_tools, created_at
               FROM mcp_server_access WHERE server_id = $1
               ORDER BY created_at DESC"#,
        )
        .bind(server_id)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| {
                let tools: Vec<String> = serde_json::from_str(&r.allowed_tools)
                    .unwrap_or_else(|_| vec!["*".to_string()]);
                McpServerAccess {
                    access_id: r.access_id,
                    server_id: r.server_id,
                    agent_id: r.agent_id,
                    allowed_tools: tools,
                    created_at: r.created_at,
                }
            })
            .collect())
    }

    /// List all servers an agent has access to, scoped to the agent's tenant.
    pub async fn list_agent_servers(
        &self,
        agent_id: &str,
        tenant_id: &str,
    ) -> Result<Vec<McpServer>, AgentumError> {
        let sql = format!(
            r#"SELECT {MCP_SERVER_COLS_S}
               FROM mcp_servers s
               INNER JOIN mcp_server_access a ON s.server_id = a.server_id
               WHERE a.agent_id = $1 AND s.tenant_id = $2
               ORDER BY s.created_at DESC"#
        );
        let rows: Vec<ServerRow> = sqlx::query_as(&sql)
            .bind(agent_id)
            .bind(tenant_id)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    /// List the agent's SELF-DECLARED MCP inventory (`agent_mcp_servers`),
    /// reconciled against the operator-managed grant tables — the SEE half of
    /// the module's purpose (MCP-SEE-1).
    ///
    /// Unlike [`list_agent_servers`] (which INNER JOINs grants and so only
    /// returns what was already governed), this surfaces every server the agent
    /// declared — including URL-less stdio MCPs — tagged with how it reconciles:
    /// `granted`, `observed-ungoverned`, or `revoked`.
    ///
    /// Reconciliation resolves each declared server to its canonical registered
    /// `server_id` the SAME way the `/sdk/register` resolver and the R22 fence
    /// do — so a server the fence governs via an alias is shown `granted` here
    /// too (no more false `observed-ungoverned` from a name-only join). The
    /// resolution chain (tenant-scoped, first hit wins) is: the Phase-1-resolved
    /// `agent_mcp_servers.mcp_server_id` (the authoritative link, written at
    /// register time via URL/alias match); then `mcp_servers.name = server_name`;
    /// then `mcp_servers.url = upstream`; then `mcp_server_aliases.alias =
    /// server_name`. The grant + status are then read off the *resolved*
    /// `server_id`. A declared stdio MCP with no URL, no alias, and a name absent
    /// from the registry stays `observed-ungoverned`. This is a **pure read** —
    /// it never creates, modifies, or promotes a `mcp_server_access` grant.
    pub async fn list_declared_servers_reconciled(
        &self,
        agent_id: &str,
        tenant_id: &str,
    ) -> Result<Vec<DeclaredMcpServer>, AgentumError> {
        #[derive(sqlx::FromRow)]
        struct DeclaredRow {
            server_name: String,
            transport: String,
            upstream: String,
            tools: String,
            discovered_at: String,
            /// 1 when a matching grant row exists for this agent+server, else 0.
            has_grant: i64,
            /// `'active'` / `'disabled'` of the matched registry row; empty
            /// string when the declared server is not in the registry at all.
            server_status: String,
            /// Canonical registered `server_id` the declared server reconciles
            /// to (the registry match); empty when not registered. Lets the
            /// Reach view show the server_id a governed declared server maps to.
            mcp_server_id: String,
        }

        // Resolve each declared server to its canonical `server_id` in a CTE
        // (resolved-column → name → url → alias, tenant-scoped, first hit), then
        // LEFT JOIN status + grant off the RESOLVED id. LEFT JOINs preserve
        // declared rows that don't reconcile (the drift cases we surface).
        // mcp_servers.{name,url} and mcp_server_aliases.alias are unique per
        // tenant, so each correlated subquery yields at most one server_id.
        let sql = r#"
            WITH declared AS (
                SELECT d.agent_id      AS agent_id,
                       d.server_name   AS server_name,
                       d.transport     AS transport,
                       d.upstream      AS upstream,
                       d.tools         AS tools,
                       d.discovered_at AS discovered_at,
                       COALESCE(
                           NULLIF(d.mcp_server_id, ''),
                           (SELECT s.server_id FROM mcp_servers s
                              WHERE s.tenant_id = $2 AND s.name = d.server_name),
                           (SELECT s.server_id FROM mcp_servers s
                              WHERE s.tenant_id = $2 AND d.upstream <> '' AND s.url = d.upstream),
                           (SELECT al.server_id FROM mcp_server_aliases al
                              WHERE al.tenant_id = $2 AND al.alias = d.server_name),
                           ''
                       ) AS resolved_sid
                FROM agent_mcp_servers d
                WHERE d.agent_id = $1
            )
            SELECT declared.server_name   AS server_name,
                   declared.transport     AS transport,
                   declared.upstream      AS upstream,
                   declared.tools         AS tools,
                   declared.discovered_at AS discovered_at,
                   CASE WHEN a.access_id IS NOT NULL THEN 1 ELSE 0 END AS has_grant,
                   COALESCE(s.status, '')   AS server_status,
                   declared.resolved_sid    AS mcp_server_id
            FROM declared
            LEFT JOIN mcp_servers s
                ON declared.resolved_sid <> '' AND s.server_id = declared.resolved_sid
                   AND s.tenant_id = $2
            LEFT JOIN mcp_server_access a
                ON declared.resolved_sid <> '' AND a.server_id = declared.resolved_sid
                   AND a.agent_id = declared.agent_id
            ORDER BY declared.server_name ASC
        "#;

        let rows: Vec<DeclaredRow> = sqlx::query_as(sql)
            .bind(agent_id)
            .bind(tenant_id)
            .fetch_all(&self.pool)
            .await?;

        Ok(rows
            .into_iter()
            .map(|r| {
                // Tools are stored as a JSON array of wire-format names; a
                // malformed row degrades to an empty list rather than failing
                // the whole reconcile read.
                let tools: Vec<String> = serde_json::from_str(&r.tools).unwrap_or_default();

                // Reconcile: a grant present on a disabled registry server is a
                // pulled (`revoked`) reach; a grant on an active server is
                // `granted`; no grant at all is undeclared drift.
                let enforcement_state = if r.has_grant != 0 {
                    if r.server_status == "disabled" {
                        "revoked"
                    } else {
                        "granted"
                    }
                } else {
                    "observed-ungoverned"
                }
                .to_string();

                DeclaredMcpServer {
                    server_name: r.server_name,
                    transport: r.transport,
                    upstream: r.upstream,
                    tools,
                    discovered_at: r.discovered_at,
                    enforcement_state,
                    mcp_server_id: (!r.mcp_server_id.is_empty()).then_some(r.mcp_server_id),
                }
            })
            .collect())
    }

    /// Hot-path access check for the gateway. Performs a single JOIN query to
    /// determine whether an agent may call a tool on a server identified by URL.
    ///
    /// `agent_tenant_id` scopes the server lookup to the agent's tenant, preventing
    /// cross-tenant IDOR. Pass an empty string only in Observe/unauthenticated mode
    /// where no tenant context is available (falls back to URL-only lookup so that
    /// hard controls like ServerDisabled still fire).
    pub async fn check_access(
        &self,
        agent_id: &str,
        server_url: &str,
        tool_name: Option<&str>,
        agent_tenant_id: &str,
    ) -> Result<AccessCheck, AgentumError> {
        #[derive(sqlx::FromRow)]
        struct AccessJoinRow {
            #[sqlx(flatten)]
            server: ServerRow,
            /// Empty string means the agent has no access row (LEFT JOIN returned NULL).
            allowed_tools: String,
        }

        // When a verified tenant is available, restrict the server lookup to that
        // tenant to prevent cross-tenant IDOR. In Observe/unauthenticated mode
        // (agent_tenant_id == "") we fall back to URL-only lookup so that
        // hard controls like ServerDisabled still fire.
        let sql_tenant_scoped = format!(
            r#"SELECT {MCP_SERVER_COLS_S},
                      COALESCE(a.allowed_tools,'') AS allowed_tools
               FROM mcp_servers s
               LEFT JOIN mcp_server_access a
                   ON s.server_id = a.server_id AND a.agent_id = $1
               WHERE s.url = $2 AND s.tenant_id = $3"#
        );
        let sql_any_tenant = format!(
            r#"SELECT {MCP_SERVER_COLS_S},
                      COALESCE(a.allowed_tools,'') AS allowed_tools
               FROM mcp_servers s
               LEFT JOIN mcp_server_access a
                   ON s.server_id = a.server_id AND a.agent_id = $1
               WHERE s.url = $2"#
        );

        let row: Option<AccessJoinRow> = if agent_tenant_id.is_empty() {
            sqlx::query_as(&sql_any_tenant)
                .bind(agent_id)
                .bind(server_url)
                .fetch_optional(&self.pool)
                .await?
        } else {
            sqlx::query_as(&sql_tenant_scoped)
                .bind(agent_id)
                .bind(server_url)
                .bind(agent_tenant_id)
                .fetch_optional(&self.pool)
                .await?
        };

        let row = match row {
            Some(r) => r,
            None => return Ok(AccessCheck::ServerNotRegistered),
        };

        let allowed_tools_raw = row.allowed_tools;
        let server: McpServer = row.server.into();

        if server.status != "active" {
            return Ok(AccessCheck::ServerDisabled);
        }

        if allowed_tools_raw.is_empty() {
            return Ok(AccessCheck::AgentNotAuthorized);
        }
        let allowed_tools_json = allowed_tools_raw;

        let allowed_tools: Vec<String> =
            serde_json::from_str(&allowed_tools_json).unwrap_or_else(|_| vec!["*".to_string()]);

        if let Some(tool) = tool_name {
            let is_wildcard = allowed_tools.iter().any(|t| t == "*");
            if !is_wildcard && !allowed_tools.iter().any(|t| t == tool) {
                return Ok(AccessCheck::ToolNotAllowed {
                    tool: tool.to_string(),
                });
            }
        }

        Ok(AccessCheck::Allowed {
            server,
            allowed_tools,
        })
    }

    /// Cached variant of `check_access` with a 60-second TTL.
    ///
    /// On the MCP tool-call hot path, the same `(agent_id, server_url, tool_name)`
    /// triple is often evaluated many times per second (e.g. an agent repeatedly calling
    /// the same tool). This method short-circuits the database JOIN query on cache hit.
    ///
    /// Cache entries are invalidated by any write operation (grant/revoke/update/delete)
    /// so correctness is maintained without waiting for the TTL to expire on admin changes.
    pub async fn check_access_cached(
        &self,
        agent_id: &str,
        server_url: &str,
        tool_name: Option<&str>,
        agent_tenant_id: &str,
    ) -> Result<AccessCheck, AgentumError> {
        let key = (
            agent_id.to_owned(),
            server_url.to_owned(),
            tool_name.unwrap_or("").to_owned(),
            agent_tenant_id.to_owned(),
        );
        if let Some(cached) = self.access_cache.get(&key) {
            return Ok(cached);
        }
        let result = self
            .check_access(agent_id, server_url, tool_name, agent_tenant_id)
            .await?;
        self.access_cache.insert(key, result.clone());
        Ok(result)
    }

    /// Look up the registered server name for an upstream URL, with a 60-second
    /// TTL cache.
    ///
    /// Used by the MCP enforcer to populate `context.mcp_server_name` for Cedar
    /// policy evaluation. Returns `None` when the URL is not
    /// registered — the caller should treat this as "no server-gated policy can
    /// match", which is the intended behaviour: denying by default and letting
    /// the later access check return `ServerNotRegistered` with the canonical
    /// diagnostic.
    ///
    /// Cache invalidation follows the same rules as `access_cache`: any server
    /// write (register/update/delete) drops the entire cache.
    pub async fn server_name_by_url_cached(&self, url: &str) -> Option<String> {
        if let Some(name) = self.url_name_cache.get(&url.to_owned()) {
            return Some(name);
        }
        match self.get_by_url(url).await {
            Ok(server) => {
                self.url_name_cache
                    .insert(url.to_owned(), server.name.clone());
                Some(server.name)
            }
            Err(_) => None,
        }
    }

    /// Resolve the canonical `server_id` for an upstream URL, moka-cached
    /// (MCP-REDESIGN Phase 2b item 1). Used by the cloud gateway pre-Cedar to
    /// build the canonical `mcp/{server_id}/{tool}` resource. Cross-tenant-safe
    /// (url is UNIQUE; the later access-check enforces tenant isolation).
    pub async fn server_id_by_url_cached(&self, url: &str) -> Option<String> {
        if let Some(sid) = self.url_id_cache.get(&url.to_owned()) {
            return Some(sid);
        }
        match self.get_by_url(url).await {
            Ok(server) => {
                self.url_id_cache
                    .insert(url.to_owned(), server.server_id.clone());
                Some(server.server_id)
            }
            Err(_) => None,
        }
    }

    /// Decrypt the encrypted API key for a registered server.
    pub fn decrypt_api_key(&self, server: &McpServer) -> Result<String, AgentumError> {
        if server.api_key_enc.is_empty() {
            return Ok(String::new());
        }
        let aad = aad_for_mcp_column(&server.server_id, AadColumn::ApiKey);
        let bytes = self
            .encryptor
            .decrypt_with_aad(&server.api_key_enc, aad.as_bytes())?;
        String::from_utf8(bytes).map_err(|e| {
            AgentumError::EncryptionError(format!("decrypted key is not valid UTF-8: {e}"))
        })
    }

    /// Cached variant of `decrypt_api_key`.
    /// On the gateway hot-path, the same server is often accessed many times per second.
    /// This avoids repeated AES-256-GCM decryption by keeping the plaintext key in a
    /// `RwLock<HashMap>`. The cache entry is evicted whenever the server is updated or
    /// deleted through this store.
    pub fn decrypt_api_key_cached(&self, server: &McpServer) -> Result<String, AgentumError> {
        if server.api_key_enc.is_empty() {
            return Ok(String::new());
        }
        // Fast path: lock-free read via pinned epoch guard.
        {
            let guard = self.key_cache.pin();
            if let Some(key) = guard.get(&server.server_id) {
                return Ok(key.clone());
            }
        }
        // Slow path: decrypt and insert.
        let key = self.decrypt_api_key(server)?;
        self.key_cache
            .pin()
            .insert(server.server_id.clone(), key.clone());
        Ok(key)
    }

    // ─────────────────────────────────────────────────────────────────────
    // OAuth 2.0 client-credentials helpers
    // ─────────────────────────────────────────────────────────────────────

    /// Resolve the bearer token that should be injected for an OAuth server.
    ///
    /// Behaviour (matches the RFC 6749 client-credentials flow):
    ///
    /// 1. If the cached access token is still valid for at least
    ///    [`OAUTH_REFRESH_SKEW_SECONDS`] seconds, decrypt and return it.
    /// 2. Otherwise acquire the per-server async mutex and re-check the
    ///    persisted record (a sibling request may already have refreshed).
    /// 3. Call the token endpoint with `grant_type=client_credentials`.
    ///    On success: encrypt + persist `oauth_access_token_enc` + compute
    ///    the new `oauth_expires_at`, return plaintext.
    ///    On failure: if the cached token is still within the
    ///    [`OAUTH_GRACE_SECONDS`] grace window, return it with a warning
    ///    attached; otherwise surface [`OAuthRefreshError::PastGrace`].
    ///
    /// Callers should treat `PastGrace` as a terminal 503 for the request
    /// and emit a `mcp_token_refresh_failed` audit event.
    pub async fn resolve_oauth_bearer(
        &self,
        server: &McpServer,
        http_client: &reqwest::Client,
    ) -> Result<String, OAuthRefreshError> {
        // Fast path — decrypt whatever is cached and check its expiry.
        if let Some(token) = self.oauth_cached_plaintext(server) {
            if token.still_fresh_for(OAUTH_REFRESH_SKEW_SECONDS) {
                return Ok(token.plaintext);
            }
        }

        // Slow path: serialise the refresh per server so the IdP sees at
        // most one concurrent request from us for the same client.
        let lock_slot = self
            .oauth_refresh_locks
            .entry(server.server_id.clone())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .value()
            .clone();
        let _guard = lock_slot.lock().await;

        // Re-load the persisted server so we observe any refresh another
        // task just committed while we were waiting on the mutex.
        let current = self
            .get(&server.server_id)
            .await
            .map_err(|e| OAuthRefreshError::HttpError(format!("reload server record: {e}")))?;
        if let Some(token) = self.oauth_cached_plaintext(&current) {
            if token.still_fresh_for(OAUTH_REFRESH_SKEW_SECONDS) {
                return Ok(token.plaintext);
            }
        }

        // Attempt the refresh.
        match self.perform_oauth_refresh(&current, http_client).await {
            Ok((plaintext, expires_at)) => {
                if let Err(e) = self
                    .persist_oauth_token(&current.server_id, &plaintext, &expires_at)
                    .await
                {
                    tracing::warn!(
                        server_id = %current.server_id,
                        error = %e,
                        "persist refreshed OAuth token failed — serving plaintext from this request only"
                    );
                }
                Ok(plaintext)
            }
            Err(refresh_err) => {
                // Last resort: serve stale within the grace window so a
                // flapping IdP doesn't take out every downstream request.
                if let Some(token) = self.oauth_cached_plaintext(&current) {
                    if token.still_fresh_for(-OAUTH_GRACE_SECONDS) {
                        tracing::warn!(
                            server_id = %current.server_id,
                            error = %refresh_err,
                            "OAuth refresh failed — serving cached token within grace window"
                        );
                        return Ok(token.plaintext);
                    }
                }
                Err(refresh_err)
            }
        }
    }

    /// Decrypt the cached access token (if any) and surface its expiry.
    fn oauth_cached_plaintext(&self, server: &McpServer) -> Option<CachedOAuthToken> {
        let enc = server.oauth_access_token_enc.as_deref()?;
        if enc.is_empty() {
            return None;
        }
        let aad = aad_for_mcp_column(&server.server_id, AadColumn::OauthAccessToken);
        let bytes = self.encryptor.decrypt_with_aad(enc, aad.as_bytes()).ok()?;
        let plaintext = String::from_utf8(bytes).ok()?;
        let expires_at = server
            .oauth_expires_at
            .as_deref()
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .map(|d| d.with_timezone(&chrono::Utc));
        Some(CachedOAuthToken {
            plaintext,
            expires_at,
        })
    }

    /// Perform the client-credentials HTTP round-trip and compute the new
    /// `expires_at` timestamp. Does not touch the DB — the caller decides
    /// whether to persist.
    async fn perform_oauth_refresh(
        &self,
        server: &McpServer,
        http_client: &reqwest::Client,
    ) -> Result<(String, chrono::DateTime<chrono::Utc>), OAuthRefreshError> {
        let client_id = server
            .oauth_client_id
            .as_deref()
            .ok_or_else(|| OAuthRefreshError::MissingConfig("oauth_client_id".into()))?;
        let token_url = server
            .oauth_token_url
            .as_deref()
            .ok_or_else(|| OAuthRefreshError::MissingConfig("oauth_token_url".into()))?;
        let secret_enc = server
            .oauth_client_secret_enc
            .as_deref()
            .ok_or_else(|| OAuthRefreshError::MissingConfig("oauth_client_secret_enc".into()))?;
        let aad = aad_for_mcp_column(&server.server_id, AadColumn::OauthClientSecret);
        let client_secret_bytes = self
            .encryptor
            .decrypt_with_aad(secret_enc, aad.as_bytes())
            .map_err(|e| OAuthRefreshError::MissingConfig(format!("decrypt client secret: {e}")))?;
        let client_secret = String::from_utf8(client_secret_bytes).map_err(|e| {
            OAuthRefreshError::MissingConfig(format!("client secret not UTF-8: {e}"))
        })?;
        let scopes = server.oauth_scopes.clone().unwrap_or_default();

        // RFC 6749 §4.4.2 — POST form-urlencoded body.
        // `scope` is optional; omit the key entirely if empty so the IdP
        // picks its default instead of us submitting an empty string.
        let mut form: Vec<(&str, &str)> = Vec::with_capacity(4);
        form.push(("grant_type", "client_credentials"));
        form.push(("client_id", client_id));
        form.push(("client_secret", client_secret.as_str()));
        if !scopes.is_empty() {
            form.push(("scope", scopes.as_str()));
        }

        let resp = http_client
            .post(token_url)
            .form(&form)
            .send()
            .await
            .map_err(|e| OAuthRefreshError::HttpError(e.to_string()))?;
        let status = resp.status();
        let body_bytes = resp
            .bytes()
            .await
            .map_err(|e| OAuthRefreshError::HttpError(format!("read body: {e}")))?;
        if !status.is_success() {
            // SECURITY: never echo the token-endpoint response body. This error
            // flows into structured logs + the ClickHouse audit on the
            // `mcp_token_refresh_failed` path, and an IdP's body (or a 2xx with
            // an unexpected shape, handled below) can carry the access_token.
            // Status code only.
            return Err(OAuthRefreshError::BadResponse(format!(
                "token endpoint returned {status}"
            )));
        }
        let parsed: OAuthTokenResponse = serde_json::from_slice(&body_bytes).map_err(|e| {
            // Same: do not include the (potentially token-bearing) body.
            OAuthRefreshError::BadResponse(format!("malformed token response: {e}"))
        })?;
        if parsed.access_token.is_empty() {
            return Err(OAuthRefreshError::BadResponse(
                "token endpoint returned empty access_token".into(),
            ));
        }
        let lifetime = parsed
            .expires_in
            .unwrap_or(OAUTH_DEFAULT_EXPIRES_IN_SECONDS)
            .clamp(1, OAUTH_MAX_EXPIRES_IN_SECONDS);
        let expires_at = chrono::Utc::now() + chrono::Duration::seconds(lifetime);
        Ok((parsed.access_token, expires_at))
    }

    /// Encrypt and write back a freshly-fetched access token + expiry.
    /// Factored out so tests can call it directly without standing up an
    /// HTTP endpoint.
    pub async fn persist_oauth_token(
        &self,
        server_id: &str,
        access_token_plain: &str,
        expires_at: &chrono::DateTime<chrono::Utc>,
    ) -> Result<(), AgentumError> {
        let aad = aad_for_mcp_column(server_id, AadColumn::OauthAccessToken);
        let enc = self
            .encryptor
            .encrypt_with_aad(access_token_plain.as_bytes(), aad.as_bytes())?;
        let expires_at_str = expires_at.to_rfc3339();
        sqlx::query(
            r#"UPDATE mcp_servers
               SET oauth_access_token_enc = $1,
                   oauth_expires_at = $2,
                   updated_at = $3
               WHERE server_id = $4"#,
        )
        .bind(&enc)
        .bind(&expires_at_str)
        .bind(chrono::Utc::now().to_rfc3339())
        .bind(server_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    // ─────────────────────────────────────────────────────────────────────
    // External secrets manager integration
    // ─────────────────────────────────────────────────────────────────────

    /// Resolve the credential value the gateway should inject for an MCP
    /// server whose `credential_source` is set to an external backend
    /// (`aws_sm` / `hashicorp` / `azure_kv`).
    ///
    /// Pipeline:
    ///   1. Fast path: if the per-server cache holds a fresh entry whose
    ///      `fetched_for_ref` matches the current `credential_ref`, return it.
    ///   2. Slow path: take the per-server async mutex, re-check the cache
    ///      (a sibling request may have refreshed while we waited).
    ///   3. Call `vault.fetch_external(source, reference)`. On success cache
    ///      the plaintext + new expiry and return.
    ///   4. On failure, if the cached entry is still within `2 × ttl` grace,
    ///      serve it with a warning log; otherwise surface
    ///      [`ExternalCredentialError::PastGrace`] so the gateway can return
    ///      503 + emit `mcp_credential_fetch_failed`.
    ///
    /// Mirrors the OAuth `resolve_oauth_bearer` design: per-server async
    /// mutex coalesces concurrent refreshes, cached value is served stale
    /// during a flap.
    pub async fn resolve_external_credential(
        &self,
        server: &McpServer,
        vault: &agentum_vault::VaultService,
    ) -> Result<String, ExternalCredentialError> {
        let reference = server
            .credential_ref
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ExternalCredentialError::MissingConfig(
                    "credential_ref is required for non-static credential_source".into(),
                )
            })?;
        let ttl_seconds = if server.credential_cache_ttl_seconds > 0 {
            server.credential_cache_ttl_seconds
        } else {
            default_credential_cache_ttl()
        };

        // Fast path: cached entry that matches the current reference and is
        // still fresh.
        if let Some(entry) = self.external_credential_cache.get(&server.server_id) {
            if entry.fetched_for_ref == reference && entry.expires_at > chrono::Utc::now() {
                return Ok(entry.plaintext.clone());
            }
        }

        // Slow path — serialise per server.
        let lock_slot = self
            .external_refresh_locks
            .entry(server.server_id.clone())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .value()
            .clone();
        let _guard = lock_slot.lock().await;

        // Re-check the cache after acquiring the mutex — another task may
        // have refreshed while we were waiting.
        if let Some(entry) = self.external_credential_cache.get(&server.server_id) {
            if entry.fetched_for_ref == reference && entry.expires_at > chrono::Utc::now() {
                return Ok(entry.plaintext.clone());
            }
        }

        // Attempt the upstream fetch.
        match vault
            .fetch_external(&server.credential_source, reference)
            .await
        {
            Ok(plaintext) => {
                let entry = ExternalCredentialEntry {
                    plaintext: plaintext.clone(),
                    expires_at: chrono::Utc::now() + chrono::Duration::seconds(ttl_seconds),
                    fetched_for_ref: reference.to_string(),
                };
                self.external_credential_cache
                    .insert(server.server_id.clone(), entry);
                Ok(plaintext)
            }
            Err(err) => {
                // Past-grace fallback: serve the stale cached value if it
                // matches the current reference and we're still within
                // `2 × ttl` of the original expiry.
                let grace_horizon =
                    chrono::Utc::now() - chrono::Duration::seconds(ttl_seconds.saturating_mul(2));
                if let Some(entry) = self.external_credential_cache.get(&server.server_id) {
                    if entry.fetched_for_ref == reference && entry.expires_at > grace_horizon {
                        tracing::warn!(
                            server_id = %server.server_id,
                            credential_source = %server.credential_source,
                            error = %err,
                            "external credential refresh failed — serving cached value within grace window"
                        );
                        return Ok(entry.plaintext.clone());
                    }
                }
                Err(ExternalCredentialError::PastGrace(err.to_string()))
            }
        }
    }
}

/// Errors surfaced from [`McpServerStore::resolve_oauth_bearer`]. Distinct
/// from [`AgentumError`] so the gateway can map each failure mode to a
/// specific HTTP status / audit signal without pattern-matching on strings.
#[derive(Debug, thiserror::Error)]
pub enum OAuthRefreshError {
    #[error("OAuth configuration incomplete: {0}")]
    MissingConfig(String),
    #[error("HTTP error contacting token endpoint: {0}")]
    HttpError(String),
    #[error("unexpected token endpoint response: {0}")]
    BadResponse(String),
}

/// Errors surfaced from [`McpServerStore::resolve_external_credential`].
/// Mirrors the OAuth pattern: distinct types so the
/// gateway can choose the right HTTP status / audit event without parsing
/// string error messages.
#[derive(Debug, thiserror::Error)]
pub enum ExternalCredentialError {
    #[error("external credential configuration incomplete: {0}")]
    MissingConfig(String),
    #[error("external credential fetch past grace window: {0}")]
    PastGrace(String),
}

/// RFC 6749 §5.1 token endpoint success payload. We only care about two
/// fields; unknown extras (e.g. `token_type`, `refresh_token`) are ignored.
#[derive(serde::Deserialize)]
struct OAuthTokenResponse {
    access_token: String,
    #[serde(default)]
    expires_in: Option<i64>,
}

/// Snapshot of a cached access token + its expiry, used inside the store
/// so we can make freshness decisions without re-parsing strings multiple
/// times on the hot path.
struct CachedOAuthToken {
    plaintext: String,
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl CachedOAuthToken {
    /// `true` when the token is still valid for at least `skew` seconds.
    /// Pass a negative `skew` to probe the grace window (is `now - |skew|`
    /// still before the expiry?).
    fn still_fresh_for(&self, skew: i64) -> bool {
        let Some(expires_at) = self.expires_at else {
            // Missing expiry string means we've never refreshed and have
            // no idea when the cached token dies. Safer to treat as
            // expired so the gateway refreshes now.
            return false;
        };
        let deadline = chrono::Utc::now() + chrono::Duration::seconds(skew);
        deadline < expires_at
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn test_pool() -> sqlx::AnyPool {
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .unwrap();
        // Create an isolated schema for this test run
        let schema = format!("test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(&format!("SET search_path TO \"{schema}\""))
            .execute(&pool)
            .await
            .unwrap();

        sqlx::query(
            r#"CREATE TABLE IF NOT EXISTS mcp_servers (
                server_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001',
                project_id TEXT,
                name TEXT NOT NULL UNIQUE,
                description TEXT NOT NULL DEFAULT '',
                url TEXT NOT NULL UNIQUE,
                auth_type TEXT NOT NULL DEFAULT 'none',
                auth_header_name TEXT NOT NULL DEFAULT 'Authorization',
                api_key_enc TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'active',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                oauth_client_id TEXT,
                oauth_client_secret_enc TEXT,
                oauth_token_url TEXT,
                oauth_scopes TEXT,
                oauth_access_token_enc TEXT,
                oauth_expires_at TEXT,
                credential_source TEXT DEFAULT 'static',
                credential_ref TEXT,
                credential_cache_ttl_seconds INTEGER DEFAULT 300
            )"#,
        )
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query(
            r#"CREATE TABLE IF NOT EXISTS agents (
                agent_id TEXT PRIMARY KEY
            )"#,
        )
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query(
            r#"CREATE TABLE IF NOT EXISTS mcp_server_access (
                access_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001',
                server_id TEXT NOT NULL REFERENCES mcp_servers(server_id) ON DELETE CASCADE,
                agent_id TEXT NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
                allowed_tools TEXT NOT NULL DEFAULT '["*"]',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(server_id, agent_id)
            )"#,
        )
        .execute(&pool)
        .await
        .unwrap();

        // MCP-REDESIGN: alias → server_id (the Reach reconciler + resolve_server_id
        // consult it). Migration 191 in production; created here for tests.
        sqlx::query(
            r#"CREATE TABLE IF NOT EXISTS mcp_server_aliases (
                alias_id   TEXT PRIMARY KEY,
                tenant_id  TEXT NOT NULL,
                server_id  TEXT NOT NULL REFERENCES mcp_servers(server_id) ON DELETE CASCADE,
                alias      TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(tenant_id, alias)
            )"#,
        )
        .execute(&pool)
        .await
        .unwrap();

        pool
    }

    fn test_encryptor() -> CredentialEncryptor {
        let (enc, _) = CredentialEncryptor::generate();
        enc
    }

    async fn insert_agent(pool: &sqlx::AnyPool, agent_id: &str) {
        sqlx::query("INSERT INTO agents (agent_id) VALUES ($1) ON CONFLICT DO NOTHING")
            .bind(agent_id)
            .execute(pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn register_and_get() {
        let pool = test_pool().await;
        let store = McpServerStore::new(pool, test_encryptor());

        let server = store
            .register(
                "test-server",
                "A test MCP server",
                "http://localhost:9000",
                "bearer",
                "Authorization",
                "sk-secret-key",
                "active",
                "tenant-a",
            )
            .await
            .unwrap();

        assert_eq!(server.name, "test-server");
        assert_eq!(server.description, "A test MCP server");
        assert_eq!(server.url, "http://localhost:9000");
        assert_eq!(server.auth_type, "bearer");
        assert_eq!(server.status, "active");
        assert!(!server.api_key_enc.is_empty());

        let fetched = store.get(&server.server_id).await.unwrap();
        assert_eq!(fetched.name, "test-server");
        assert_eq!(fetched.server_id, server.server_id);
    }

    #[tokio::test]
    async fn list_servers() {
        let pool = test_pool().await;
        let store = McpServerStore::new(pool, test_encryptor());

        store
            .register(
                "srv-a",
                "",
                "http://a.example.com",
                "none",
                "Authorization",
                "",
                "active",
                "tenant-a",
            )
            .await
            .unwrap();
        store
            .register(
                "srv-b",
                "",
                "http://b.example.com",
                "none",
                "Authorization",
                "",
                "active",
                "tenant-a",
            )
            .await
            .unwrap();
        // Register a server in a different tenant — must NOT appear in tenant-a's list.
        store
            .register(
                "srv-c",
                "",
                "http://c.example.com",
                "none",
                "Authorization",
                "",
                "active",
                "tenant-b",
            )
            .await
            .unwrap();

        let servers = store.list("tenant-a").await.unwrap();
        assert_eq!(servers.len(), 2);
    }

    #[tokio::test]
    async fn grant_and_revoke_access() {
        let pool = test_pool().await;
        let enc = test_encryptor();
        insert_agent(&pool, "agent-1").await;
        let store = McpServerStore::new(pool, enc);

        let server = store
            .register(
                "srv-access",
                "",
                "http://access.test",
                "none",
                "Authorization",
                "",
                "active",
                "tenant-a",
            )
            .await
            .unwrap();

        let access = store
            .grant_access(
                &server.server_id,
                "agent-1",
                vec!["*".to_string()],
                "tenant-a",
            )
            .await
            .unwrap();
        assert_eq!(access.agent_id, "agent-1");
        assert_eq!(access.allowed_tools, vec!["*"]);

        let list = store.list_access(&server.server_id).await.unwrap();
        assert_eq!(list.len(), 1);

        store
            .revoke_access(&server.server_id, "agent-1")
            .await
            .unwrap();

        let list = store.list_access(&server.server_id).await.unwrap();
        assert_eq!(list.len(), 0);
    }

    #[tokio::test]
    async fn check_access_allowed() {
        let pool = test_pool().await;
        let enc = test_encryptor();
        insert_agent(&pool, "agent-2").await;
        let store = McpServerStore::new(pool, enc);

        let server = store
            .register(
                "srv-check",
                "",
                "http://check.test",
                "none",
                "Authorization",
                "",
                "active",
                "tenant-a",
            )
            .await
            .unwrap();
        store
            .grant_access(
                &server.server_id,
                "agent-2",
                vec!["*".to_string()],
                "tenant-a",
            )
            .await
            .unwrap();

        let result = store
            .check_access("agent-2", "http://check.test", None, "tenant-a")
            .await
            .unwrap();
        assert!(matches!(result, AccessCheck::Allowed { .. }));
    }

    #[tokio::test]
    async fn check_access_denied() {
        let pool = test_pool().await;
        let store = McpServerStore::new(pool, test_encryptor());

        let result = store
            .check_access("agent-x", "http://no-such-server", None, "tenant-a")
            .await
            .unwrap();
        assert!(matches!(result, AccessCheck::ServerNotRegistered));

        store
            .register(
                "srv-deny",
                "",
                "http://deny.test",
                "none",
                "Authorization",
                "",
                "active",
                "tenant-a",
            )
            .await
            .unwrap();

        let result = store
            .check_access("agent-x", "http://deny.test", None, "tenant-a")
            .await
            .unwrap();
        assert!(matches!(result, AccessCheck::AgentNotAuthorized));
    }

    #[tokio::test]
    async fn check_access_disabled_server() {
        let pool = test_pool().await;
        let enc = test_encryptor();
        insert_agent(&pool, "agent-3").await;
        let store = McpServerStore::new(pool, enc);

        let server = store
            .register(
                "srv-disabled",
                "",
                "http://disabled.test",
                "none",
                "Authorization",
                "",
                "disabled",
                "tenant-a",
            )
            .await
            .unwrap();
        store
            .grant_access(
                &server.server_id,
                "agent-3",
                vec!["*".to_string()],
                "tenant-a",
            )
            .await
            .unwrap();

        let result = store
            .check_access("agent-3", "http://disabled.test", None, "tenant-a")
            .await
            .unwrap();
        assert!(matches!(result, AccessCheck::ServerDisabled));
    }

    #[tokio::test]
    async fn check_access_tool_filtering() {
        let pool = test_pool().await;
        let enc = test_encryptor();
        insert_agent(&pool, "agent-4").await;
        let store = McpServerStore::new(pool, enc);

        let server = store
            .register(
                "srv-tools",
                "",
                "http://tools.test",
                "none",
                "Authorization",
                "",
                "active",
                "tenant-a",
            )
            .await
            .unwrap();
        store
            .grant_access(
                &server.server_id,
                "agent-4",
                vec!["read_file".to_string(), "list_dir".to_string()],
                "tenant-a",
            )
            .await
            .unwrap();

        let result = store
            .check_access(
                "agent-4",
                "http://tools.test",
                Some("read_file"),
                "tenant-a",
            )
            .await
            .unwrap();
        assert!(matches!(result, AccessCheck::Allowed { .. }));

        let result = store
            .check_access(
                "agent-4",
                "http://tools.test",
                Some("delete_file"),
                "tenant-a",
            )
            .await
            .unwrap();
        assert!(matches!(result, AccessCheck::ToolNotAllowed { tool } if tool == "delete_file"));

        let result = store
            .check_access("agent-4", "http://tools.test", None, "tenant-a")
            .await
            .unwrap();
        assert!(matches!(result, AccessCheck::Allowed { .. }));
    }

    #[tokio::test]
    async fn delete_cascades_to_access() {
        let pool = test_pool().await;
        let enc = test_encryptor();
        insert_agent(&pool, "agent-5").await;
        let store = McpServerStore::new(pool.clone(), enc);

        let server = store
            .register(
                "srv-cascade",
                "",
                "http://cascade.test",
                "none",
                "Authorization",
                "",
                "active",
                "tenant-a",
            )
            .await
            .unwrap();
        store
            .grant_access(
                &server.server_id,
                "agent-5",
                vec!["*".to_string()],
                "tenant-a",
            )
            .await
            .unwrap();

        let list = store.list_access(&server.server_id).await.unwrap();
        assert_eq!(list.len(), 1);

        store.delete(&server.server_id).await.unwrap();

        assert!(store.get(&server.server_id).await.is_err());

        let cnt: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM mcp_server_access WHERE server_id = $1")
                .bind(&server.server_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(cnt, 0);
    }

    #[tokio::test]
    async fn encrypt_decrypt_api_key_roundtrip() {
        let pool = test_pool().await;
        let enc = test_encryptor();
        let store = McpServerStore::new(pool, enc);

        let server = store
            .register(
                "srv-enc",
                "",
                "http://enc.test",
                "bearer",
                "Authorization",
                "my-super-secret-key-12345",
                "active",
                "tenant-a",
            )
            .await
            .unwrap();

        assert_ne!(server.api_key_enc, "my-super-secret-key-12345");
        assert!(!server.api_key_enc.is_empty());

        let decrypted = store.decrypt_api_key(&server).unwrap();
        assert_eq!(decrypted, "my-super-secret-key-12345");

        let fetched = store.get(&server.server_id).await.unwrap();
        let decrypted2 = store.decrypt_api_key(&fetched).unwrap();
        assert_eq!(decrypted2, "my-super-secret-key-12345");
    }

    #[tokio::test]
    async fn decrypt_empty_key_returns_empty() {
        let pool = test_pool().await;
        let store = McpServerStore::new(pool, test_encryptor());

        let server = store
            .register(
                "srv-nokey",
                "",
                "http://nokey.test",
                "none",
                "Authorization",
                "",
                "active",
                "tenant-a",
            )
            .await
            .unwrap();

        let decrypted = store.decrypt_api_key(&server).unwrap();
        assert_eq!(decrypted, "");
    }

    #[tokio::test]
    async fn grant_access_upsert() {
        let pool = test_pool().await;
        let enc = test_encryptor();
        insert_agent(&pool, "agent-6").await;
        let store = McpServerStore::new(pool, enc);

        let server = store
            .register(
                "srv-upsert",
                "",
                "http://upsert.test",
                "none",
                "Authorization",
                "",
                "active",
                "tenant-a",
            )
            .await
            .unwrap();

        store
            .grant_access(
                &server.server_id,
                "agent-6",
                vec!["*".to_string()],
                "tenant-a",
            )
            .await
            .unwrap();
        store
            .grant_access(
                &server.server_id,
                "agent-6",
                vec!["read_only".to_string()],
                "tenant-a",
            )
            .await
            .unwrap();

        let list = store.list_access(&server.server_id).await.unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].allowed_tools, vec!["read_only"]);
    }

    #[tokio::test]
    async fn list_agent_servers() {
        let pool = test_pool().await;
        let enc = test_encryptor();
        insert_agent(&pool, "agent-7").await;
        let store = McpServerStore::new(pool, enc);

        let s1 = store
            .register(
                "srv-ls-1",
                "",
                "http://ls1.test",
                "none",
                "Authorization",
                "",
                "active",
                "tenant-a",
            )
            .await
            .unwrap();
        let s2 = store
            .register(
                "srv-ls-2",
                "",
                "http://ls2.test",
                "none",
                "Authorization",
                "",
                "active",
                "tenant-a",
            )
            .await
            .unwrap();
        store
            .register(
                "srv-ls-3",
                "",
                "http://ls3.test",
                "none",
                "Authorization",
                "",
                "active",
                "tenant-a",
            )
            .await
            .unwrap();

        store
            .grant_access(&s1.server_id, "agent-7", vec!["*".to_string()], "tenant-a")
            .await
            .unwrap();
        store
            .grant_access(&s2.server_id, "agent-7", vec!["*".to_string()], "tenant-a")
            .await
            .unwrap();

        let servers = store
            .list_agent_servers("agent-7", "tenant-a")
            .await
            .unwrap();
        assert_eq!(servers.len(), 2);
    }

    /// Create the `agent_mcp_servers` declared-inventory table in the test
    /// schema (test_pool doesn't, since most tests don't touch declared rows).
    async fn create_agent_mcp_servers_table(pool: &sqlx::AnyPool) {
        sqlx::query(
            r#"CREATE TABLE IF NOT EXISTS agent_mcp_servers (
                agent_mcp_id  TEXT PRIMARY KEY,
                agent_id      TEXT NOT NULL,
                server_name   TEXT NOT NULL,
                transport     TEXT NOT NULL DEFAULT 'unknown',
                upstream      TEXT NOT NULL DEFAULT '',
                tools         TEXT NOT NULL DEFAULT '[]',
                discovered_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                mcp_server_id TEXT,
                UNIQUE(agent_id, server_name)
            )"#,
        )
        .execute(pool)
        .await
        .unwrap();
    }

    async fn declare_server(
        pool: &sqlx::AnyPool,
        agent_id: &str,
        server_name: &str,
        transport: &str,
        upstream: &str,
        tools_json: &str,
    ) {
        sqlx::query(
            "INSERT INTO agent_mcp_servers (agent_mcp_id, agent_id, server_name, transport, upstream, tools) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(agent_id)
        .bind(server_name)
        .bind(transport)
        .bind(upstream)
        .bind(tools_json)
        .execute(pool)
        .await
        .unwrap();
    }

    /// MCP-SEE-1: declared inventory is reconciled against grants, surfaces
    /// URL-less stdio MCPs, flips ungoverned→granted when a grant lands, and
    /// NEVER writes to `mcp_server_access`.
    #[tokio::test]
    async fn list_declared_servers_reconciled_tags_and_never_writes() {
        let pool = test_pool().await;
        create_agent_mcp_servers_table(&pool).await;
        insert_agent(&pool, "agent-d").await;
        let store = McpServerStore::new(pool.clone(), test_encryptor());

        // A registered HTTP server the agent declares AND that matches by name.
        let http_srv = store
            .register(
                "declared-http",
                "",
                "http://declared-http.test",
                "none",
                "Authorization",
                "",
                "active",
                "tenant-a",
            )
            .await
            .unwrap();

        // Declared rows: one matching the registered server (initially
        // ungranted), and one URL-less stdio MCP with no registry row at all.
        declare_server(
            &pool,
            "agent-d",
            "declared-http",
            "http",
            "http://declared-http.test",
            r#"["scrape_mcp_declared-http"]"#,
        )
        .await;
        declare_server(&pool, "agent-d", "context7", "stdio", "", "[]").await;

        let baseline_grants: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mcp_server_access")
            .fetch_one(&pool)
            .await
            .unwrap();

        // Before any grant: both are observed-ungoverned (declared, no grant).
        let declared = store
            .list_declared_servers_reconciled("agent-d", "tenant-a")
            .await
            .unwrap();
        assert_eq!(declared.len(), 2);
        let by_name = |n: &str| -> DeclaredMcpServer {
            declared
                .iter()
                .find(|d| d.server_name == n)
                .cloned()
                .unwrap()
        };
        assert_eq!(
            by_name("declared-http").enforcement_state,
            "observed-ungoverned"
        );
        // URL-less stdio MCP is present and ungoverned.
        let stdio = by_name("context7");
        assert_eq!(stdio.enforcement_state, "observed-ungoverned");
        assert_eq!(stdio.upstream, "");
        assert_eq!(stdio.transport, "stdio");

        // The pure read must not have created any grant rows.
        let after_read: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mcp_server_access")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(after_read, baseline_grants, "reconcile read must not write");

        // After an operator grant lands, the matching declared row flips to
        // granted; the stdio MCP (no registry row) stays ungoverned.
        store
            .grant_access(
                &http_srv.server_id,
                "agent-d",
                vec!["*".to_string()],
                "tenant-a",
            )
            .await
            .unwrap();
        let declared = store
            .list_declared_servers_reconciled("agent-d", "tenant-a")
            .await
            .unwrap();
        let by_name = |n: &str| -> DeclaredMcpServer {
            declared
                .iter()
                .find(|d| d.server_name == n)
                .cloned()
                .unwrap()
        };
        assert_eq!(by_name("declared-http").enforcement_state, "granted");
        assert_eq!(by_name("context7").enforcement_state, "observed-ungoverned");
    }

    /// MCP-REDESIGN follow-up: the Reach reconciler resolves a declared server to
    /// its registered `server_id` via the canonical chain (resolved-column →
    /// name → URL → alias), NOT name alone — so a server the fence governs via an
    /// ALIAS (the real LobeChat case: plugin id `agentum-fs` ≠ registered name)
    /// shows `granted`, not a false `observed-ungoverned`.
    #[tokio::test]
    async fn list_declared_reconciles_via_alias_url_and_resolved_id() {
        let pool = test_pool().await;
        create_agent_mcp_servers_table(&pool).await;
        insert_agent(&pool, "agent-r").await;
        let store = McpServerStore::new(pool.clone(), test_encryptor());

        // Registered server whose NAME differs from the plugin id the agent declares.
        let srv = store
            .register(
                "secure-fs-server",
                "",
                "http://fs.test/mcp",
                "none",
                "Authorization",
                "",
                "active",
                "tenant-a",
            )
            .await
            .unwrap();
        store
            .grant_access(&srv.server_id, "agent-r", vec!["*".to_string()], "tenant-a")
            .await
            .unwrap();
        // Operator aliases the framework plugin id → the registered server.
        sqlx::query(
            "INSERT INTO mcp_server_aliases (alias_id, tenant_id, server_id, alias) VALUES ($1,$2,$3,$4)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind("tenant-a")
        .bind(&srv.server_id)
        .bind("agentum-fs")
        .execute(&pool)
        .await
        .unwrap();

        // (1) declared by ALIAS (name != registered, no URL — the stdio/plugin case).
        declare_server(&pool, "agent-r", "agentum-fs", "stdio", "", "[]").await;
        // (2) declared by URL (name != registered, upstream matches the registry).
        declare_server(
            &pool,
            "agent-r",
            "other-name",
            "http",
            "http://fs.test/mcp",
            "[]",
        )
        .await;
        // (3) declared with the Phase-1-resolved mcp_server_id column set directly.
        sqlx::query(
            "INSERT INTO agent_mcp_servers (agent_mcp_id, agent_id, server_name, transport, upstream, tools, mcp_server_id) \
             VALUES ($1,$2,$3,$4,$5,$6,$7)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind("agent-r")
        .bind("resolved-col")
        .bind("http")
        .bind("http://unrelated.test")
        .bind("[]")
        .bind(&srv.server_id)
        .execute(&pool)
        .await
        .unwrap();
        // (4) a genuinely unknown declared server → stays observed-ungoverned.
        declare_server(&pool, "agent-r", "ghost", "stdio", "", "[]").await;

        let declared = store
            .list_declared_servers_reconciled("agent-r", "tenant-a")
            .await
            .unwrap();
        let by = |n: &str| -> DeclaredMcpServer {
            declared
                .iter()
                .find(|d| d.server_name == n)
                .cloned()
                .unwrap()
        };
        // (1) alias, (2) URL, (3) resolved-column all reconcile → granted + the registered server_id.
        for name in ["agentum-fs", "other-name", "resolved-col"] {
            assert_eq!(
                by(name).enforcement_state,
                "granted",
                "{name} should reconcile to granted"
            );
            assert_eq!(
                by(name).mcp_server_id.as_deref(),
                Some(srv.server_id.as_str()),
                "{name} should surface the registered server_id"
            );
        }
        // (4) the unknown declared server stays ungoverned with no reconciled id.
        assert_eq!(by("ghost").enforcement_state, "observed-ungoverned");
        assert_eq!(by("ghost").mcp_server_id, None);
    }

    #[tokio::test]
    async fn get_by_url() {
        let pool = test_pool().await;
        let store = McpServerStore::new(pool, test_encryptor());

        store
            .register(
                "srv-url",
                "desc",
                "http://url-lookup.test",
                "none",
                "Authorization",
                "",
                "active",
                "tenant-a",
            )
            .await
            .unwrap();

        let server = store.get_by_url("http://url-lookup.test").await.unwrap();
        assert_eq!(server.name, "srv-url");

        assert!(store.get_by_url("http://nonexistent.test").await.is_err());
    }

    /// Regression test: an agent from tenant-b must NOT be able to access a server
    /// registered under tenant-a, even if it knows the server URL and has been
    /// granted access via a cross-tenant grant_access call.
    #[tokio::test]
    async fn check_access_cross_tenant_isolation() {
        let pool = test_pool().await;
        let enc = test_encryptor();
        insert_agent(&pool, "agent-cross").await;
        let store = McpServerStore::new(pool, enc);

        // Register server under tenant-a and grant access to agent-cross.
        let server = store
            .register(
                "srv-tenant-a",
                "",
                "http://tenant-a-only.test",
                "none",
                "Authorization",
                "",
                "active",
                "tenant-a",
            )
            .await
            .unwrap();
        store
            .grant_access(
                &server.server_id,
                "agent-cross",
                vec!["*".to_string()],
                "tenant-a",
            )
            .await
            .unwrap();

        // Access with the correct tenant → should succeed.
        let result = store
            .check_access("agent-cross", "http://tenant-a-only.test", None, "tenant-a")
            .await
            .unwrap();
        assert!(matches!(result, AccessCheck::Allowed { .. }));

        // Access with the wrong tenant (tenant-b) → server appears unregistered.
        // This prevents cross-tenant IDOR: the server's existence is not disclosed.
        let result = store
            .check_access("agent-cross", "http://tenant-a-only.test", None, "tenant-b")
            .await
            .unwrap();
        assert!(matches!(result, AccessCheck::ServerNotRegistered));
    }

    #[tokio::test]
    async fn server_name_by_url_cached_happy_path_and_miss() {
        let pool = test_pool().await;
        let store = McpServerStore::new(pool, test_encryptor());

        store
            .register(
                "jira-server",
                "",
                "http://mcp.jira.test",
                "none",
                "Authorization",
                "",
                "active",
                "tenant-a",
            )
            .await
            .unwrap();

        // First lookup: DB miss, populates cache.
        let name = store
            .server_name_by_url_cached("http://mcp.jira.test")
            .await;
        assert_eq!(name.as_deref(), Some("jira-server"));

        // Second lookup: cache hit — we can't observe directly, but asserting
        // the same return value keeps the contract covered.
        let name2 = store
            .server_name_by_url_cached("http://mcp.jira.test")
            .await;
        assert_eq!(name2.as_deref(), Some("jira-server"));

        // Unknown URL: None (no registered server).
        let missing = store
            .server_name_by_url_cached("http://not-registered.test")
            .await;
        assert_eq!(missing, None);
    }

    #[tokio::test]
    async fn server_name_by_url_cache_invalidated_on_update_and_delete() {
        let pool = test_pool().await;
        let store = McpServerStore::new(pool, test_encryptor());

        let srv = store
            .register(
                "pre-rename",
                "",
                "http://rename.test",
                "none",
                "Authorization",
                "",
                "active",
                "tenant-a",
            )
            .await
            .unwrap();

        // Populate cache.
        let before = store.server_name_by_url_cached("http://rename.test").await;
        assert_eq!(before.as_deref(), Some("pre-rename"));

        // Rename the server — cache must be invalidated so the new name is
        // returned on the next lookup.
        store
            .update(
                &srv.server_id,
                Some("post-rename"),
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();

        let after = store.server_name_by_url_cached("http://rename.test").await;
        assert_eq!(after.as_deref(), Some("post-rename"));

        // Delete — lookup must return None even though cache previously held
        // the name.
        store.delete(&srv.server_id).await.unwrap();
        let gone = store.server_name_by_url_cached("http://rename.test").await;
        assert_eq!(gone, None);
    }

    #[tokio::test]
    async fn update_server() {
        let pool = test_pool().await;
        let enc = test_encryptor();
        let store = McpServerStore::new(pool, enc);

        let server = store
            .register(
                "srv-update",
                "old desc",
                "http://update.test",
                "none",
                "Authorization",
                "",
                "active",
                "tenant-a",
            )
            .await
            .unwrap();

        let updated = store
            .update(
                &server.server_id,
                Some("srv-updated"),
                Some("new desc"),
                None,
                None,
                None,
                Some("new-api-key"),
                Some("disabled"),
            )
            .await
            .unwrap();

        assert_eq!(updated.name, "srv-updated");
        assert_eq!(updated.description, "new desc");
        assert_eq!(updated.url, "http://update.test");
        assert_eq!(updated.status, "disabled");
        assert!(!updated.api_key_enc.is_empty());

        let decrypted = store.decrypt_api_key(&updated).unwrap();
        assert_eq!(decrypted, "new-api-key");
    }

    // ─────────────────────────────────────────────────────────────────────
    // OAuth 2.0 client-credentials flow
    // ─────────────────────────────────────────────────────────────────────

    /// `register_oauth` persists the client secret encrypted and leaves
    /// the access token + expiry unset.
    #[tokio::test]
    async fn register_oauth_persists_config_without_access_token() {
        let pool = test_pool().await;
        let store = McpServerStore::new(pool, test_encryptor());

        let server = store
            .register_oauth(
                "oauth-srv",
                "OAuth-protected upstream",
                "http://oauth-upstream.test",
                "Authorization",
                OAuthClientCredentials {
                    client_id: "agentum-test-client",
                    client_secret_plain: "super-secret-value",
                    token_url: "https://idp.example.com/oauth/token",
                    scopes: "read write",
                },
                "active",
                "tenant-a",
            )
            .await
            .unwrap();

        assert_eq!(server.auth_type, OAUTH_AUTH_TYPE);
        assert_eq!(
            server.oauth_client_id.as_deref(),
            Some("agentum-test-client")
        );
        assert_eq!(
            server.oauth_token_url.as_deref(),
            Some("https://idp.example.com/oauth/token")
        );
        assert_eq!(server.oauth_scopes.as_deref(), Some("read write"));
        assert!(
            server.oauth_client_secret_enc.is_some(),
            "client secret should be stored encrypted"
        );
        assert!(
            server.oauth_access_token_enc.is_none(),
            "access token must start unset — the gateway fetches it on the first request"
        );
        assert!(server.oauth_expires_at.is_none());

        // Round-trip via get — the OAuth columns must survive re-read.
        let reloaded = store.get(&server.server_id).await.unwrap();
        assert_eq!(reloaded.auth_type, OAUTH_AUTH_TYPE);
        assert_eq!(reloaded.oauth_client_id, server.oauth_client_id);
        assert_eq!(reloaded.oauth_token_url, server.oauth_token_url);
        assert!(reloaded.oauth_client_secret_enc.is_some());

        // Decrypting the stored secret matches what we sent in.
        // v2 ciphertexts require the column-bound AAD.
        let enc = reloaded.oauth_client_secret_enc.as_deref().unwrap();
        let aad = aad_for_mcp_column(&reloaded.server_id, AadColumn::OauthClientSecret);
        let bytes = store
            .encryptor
            .decrypt_with_aad(enc, aad.as_bytes())
            .unwrap();
        assert_eq!(String::from_utf8(bytes).unwrap(), "super-secret-value");
    }

    /// MCP-CONFIG-1: rotating an OAuth client secret in place via
    /// `update_from_existing` re-encrypts the new secret, drops the cached
    /// access token, preserves untouched fields, and — crucially — leaves
    /// every `mcp_server_access` grant intact (no delete + re-register).
    #[tokio::test]
    async fn update_rotates_oauth_secret_and_preserves_grants() {
        let pool = test_pool().await;
        insert_agent(&pool, "agent-rot").await;
        let store = McpServerStore::new(pool.clone(), test_encryptor());

        let server = store
            .register_oauth(
                "oauth-rotate",
                "rotate me",
                "http://oauth-rotate.test",
                "Authorization",
                OAuthClientCredentials {
                    client_id: "client-keep",
                    client_secret_plain: "old-secret",
                    token_url: "https://idp.example.com/token",
                    scopes: "read",
                },
                "active",
                "tenant-a",
            )
            .await
            .unwrap();

        // Grant an agent access — this is what a DELETE + re-register would
        // CASCADE-drop. It must survive an in-place rotation.
        store
            .grant_access(
                &server.server_id,
                "agent-rot",
                vec!["*".to_string()],
                "tenant-a",
            )
            .await
            .unwrap();
        let grants_before: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM mcp_server_access WHERE server_id = $1")
                .bind(&server.server_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(grants_before, 1);

        // Rotate ONLY the client secret + token URL; leave client_id/scopes/
        // name untouched (partial update).
        let rotated = store
            .update_from_existing(
                server.clone(),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                McpCredentialUpdate {
                    oauth_client_secret_plain: Some("new-secret"),
                    oauth_token_url: Some("https://idp.example.com/token2"),
                    ..McpCredentialUpdate::default()
                },
            )
            .await
            .unwrap();

        // Untouched fields preserved.
        assert_eq!(rotated.name, "oauth-rotate");
        assert_eq!(rotated.oauth_client_id.as_deref(), Some("client-keep"));
        assert_eq!(rotated.oauth_scopes.as_deref(), Some("read"));
        // Rotated fields applied.
        assert_eq!(
            rotated.oauth_token_url.as_deref(),
            Some("https://idp.example.com/token2")
        );

        // New secret decrypts to the rotated value (round-trip via get).
        let reloaded = store.get(&server.server_id).await.unwrap();
        let enc = reloaded.oauth_client_secret_enc.as_deref().unwrap();
        let aad = aad_for_mcp_column(&reloaded.server_id, AadColumn::OauthClientSecret);
        let bytes = store
            .encryptor
            .decrypt_with_aad(enc, aad.as_bytes())
            .unwrap();
        assert_eq!(String::from_utf8(bytes).unwrap(), "new-secret");

        // Grants survived the rotation — the whole point of in-place update.
        let grants_after: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM mcp_server_access WHERE server_id = $1")
                .bind(&server.server_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(grants_after, 1, "in-place rotation must preserve grants");
    }

    /// MCP-CONFIG-1: a partial update that touches no credential fields leaves
    /// the stored OAuth secret untouched (never nulls it).
    #[tokio::test]
    async fn update_without_creds_preserves_existing_oauth_secret() {
        let pool = test_pool().await;
        let store = McpServerStore::new(pool.clone(), test_encryptor());

        let server = store
            .register_oauth(
                "oauth-keep",
                "keep secret",
                "http://oauth-keep.test",
                "Authorization",
                OAuthClientCredentials {
                    client_id: "client-x",
                    client_secret_plain: "keep-me",
                    token_url: "https://idp.example.com/token",
                    scopes: "read",
                },
                "active",
                "tenant-a",
            )
            .await
            .unwrap();

        // Update only the description — no credential fields supplied.
        let updated = store
            .update(
                &server.server_id,
                None,
                Some("new description"),
                None,
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(updated.description, "new description");

        // The OAuth secret must still decrypt to the original value.
        let reloaded = store.get(&server.server_id).await.unwrap();
        let enc = reloaded
            .oauth_client_secret_enc
            .as_deref()
            .expect("secret must not be nulled by an unrelated partial update");
        let aad = aad_for_mcp_column(&reloaded.server_id, AadColumn::OauthClientSecret);
        let bytes = store
            .encryptor
            .decrypt_with_aad(enc, aad.as_bytes())
            .unwrap();
        assert_eq!(String::from_utf8(bytes).unwrap(), "keep-me");
    }

    /// `resolve_oauth_bearer` performs the full RFC 6749 §4.4 round-trip:
    /// POST form-encoded credentials → decode access_token + expires_in →
    /// persist encrypted → serve cached on the next call.
    #[tokio::test]
    async fn resolve_oauth_bearer_fetches_and_caches_token() {
        use wiremock::matchers::{body_string_contains, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let pool = test_pool().await;
        let store = McpServerStore::new(pool, test_encryptor());
        let mock = MockServer::start().await;

        // IdP returns a fresh access token + 3600s lifetime.
        Mock::given(method("POST"))
            .and(path("/oauth/token"))
            .and(body_string_contains("grant_type=client_credentials"))
            .and(body_string_contains("client_id=agentum-client"))
            .and(body_string_contains("client_secret=shh"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "fresh-bearer-1",
                "token_type": "Bearer",
                "expires_in": 3600
            })))
            .expect(1)
            .mount(&mock)
            .await;

        let token_url = format!("{}/oauth/token", mock.uri());
        let server = store
            .register_oauth(
                "oauth-fetch",
                "",
                "http://oauth-upstream-fetch.test",
                "Authorization",
                OAuthClientCredentials {
                    client_id: "agentum-client",
                    client_secret_plain: "shh",
                    token_url: &token_url,
                    scopes: "",
                },
                "active",
                "tenant-a",
            )
            .await
            .unwrap();

        let http = reqwest::Client::new();
        // First call: cache empty → refresh.
        let tok1 = store.resolve_oauth_bearer(&server, &http).await.unwrap();
        assert_eq!(tok1, "fresh-bearer-1");

        // Post-refresh row must have oauth_expires_at populated and an
        // encrypted access token. Second call reads the persisted row, sees
        // it is still fresh, and skips the IdP (Mock has expect(1)).
        let reloaded = store.get(&server.server_id).await.unwrap();
        assert!(reloaded.oauth_access_token_enc.is_some());
        assert!(reloaded.oauth_expires_at.is_some());

        let tok2 = store.resolve_oauth_bearer(&reloaded, &http).await.unwrap();
        assert_eq!(tok2, "fresh-bearer-1");
    }

    /// When the IdP returns 500 for the refresh AND the cached token is
    /// past its grace window, `resolve_oauth_bearer` returns an error so
    /// the gateway can return 503 to the agent.
    #[tokio::test]
    async fn resolve_oauth_bearer_past_grace_returns_error() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let pool = test_pool().await;
        let store = McpServerStore::new(pool, test_encryptor());
        let mock = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&mock)
            .await;

        let token_url = format!("{}/token", mock.uri());
        let server = store
            .register_oauth(
                "oauth-fail",
                "",
                "http://oauth-fail.test",
                "Authorization",
                OAuthClientCredentials {
                    client_id: "x",
                    client_secret_plain: "y",
                    token_url: &token_url,
                    scopes: "",
                },
                "active",
                "tenant-a",
            )
            .await
            .unwrap();

        // Plant an expired token *past* grace (>5 min ago) so the
        // refresh-failure path cannot serve stale.
        let past = chrono::Utc::now() - chrono::Duration::seconds(OAUTH_GRACE_SECONDS + 60);
        store
            .persist_oauth_token(&server.server_id, "expired-tok", &past)
            .await
            .unwrap();
        let stale = store.get(&server.server_id).await.unwrap();

        let http = reqwest::Client::new();
        let err = store
            .resolve_oauth_bearer(&stale, &http)
            .await
            .expect_err("refresh fails AND no in-grace token");
        assert!(
            matches!(err, OAuthRefreshError::BadResponse(_)),
            "got {err:?}"
        );
    }

    /// Grace window: refresh fails but the last good token is still within
    /// 5 min of its expiry, so the gateway serves the stale token rather
    /// than 503-ing the agent.
    #[tokio::test]
    async fn resolve_oauth_bearer_serves_stale_within_grace_window() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let pool = test_pool().await;
        let store = McpServerStore::new(pool, test_encryptor());
        let mock = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/t"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&mock)
            .await;

        let token_url = format!("{}/t", mock.uri());
        let server = store
            .register_oauth(
                "oauth-grace",
                "",
                "http://oauth-grace.test",
                "Authorization",
                OAuthClientCredentials {
                    client_id: "x",
                    client_secret_plain: "y",
                    token_url: &token_url,
                    scopes: "",
                },
                "active",
                "tenant-a",
            )
            .await
            .unwrap();

        // Plant a token that just expired (30s ago) — still inside the
        // 5-minute grace window.
        let recently = chrono::Utc::now() - chrono::Duration::seconds(30);
        store
            .persist_oauth_token(&server.server_id, "stale-but-usable", &recently)
            .await
            .unwrap();
        let stale = store.get(&server.server_id).await.unwrap();

        let http = reqwest::Client::new();
        let tok = store
            .resolve_oauth_bearer(&stale, &http)
            .await
            .expect("grace window should serve stale token");
        assert_eq!(tok, "stale-but-usable");
    }

    /// RFC 6749 omits `expires_in` from some IdP responses; we fall back
    /// to a one-hour default rather than refusing the token.
    #[tokio::test]
    async fn resolve_oauth_bearer_handles_missing_expires_in() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let pool = test_pool().await;
        let store = McpServerStore::new(pool, test_encryptor());
        let mock = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/token-no-ttl"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "no-ttl-tok",
                "token_type": "Bearer"
            })))
            .mount(&mock)
            .await;

        let token_url = format!("{}/token-no-ttl", mock.uri());
        let server = store
            .register_oauth(
                "oauth-no-ttl",
                "",
                "http://oauth-no-ttl.test",
                "Authorization",
                OAuthClientCredentials {
                    client_id: "a",
                    client_secret_plain: "b",
                    token_url: &token_url,
                    scopes: "",
                },
                "active",
                "tenant-a",
            )
            .await
            .unwrap();
        let http = reqwest::Client::new();
        let tok = store.resolve_oauth_bearer(&server, &http).await.unwrap();
        assert_eq!(tok, "no-ttl-tok");

        let reloaded = store.get(&server.server_id).await.unwrap();
        let expires =
            chrono::DateTime::parse_from_rfc3339(reloaded.oauth_expires_at.as_deref().unwrap())
                .unwrap()
                .with_timezone(&chrono::Utc);
        let lifetime = (expires - chrono::Utc::now()).num_seconds();
        // Default is 3600s; allow generous slack for test jitter.
        assert!(
            (3500..=3700).contains(&lifetime),
            "expected ~1h default, got {lifetime}s"
        );
    }

    // ─────────────────────────────────────────────────────────────────
    // External secrets manager binding tests.
    // ─────────────────────────────────────────────────────────────────

    use agentum_vault::{CredentialProvider, EphemeralCredential, VaultService};
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
    use std::sync::Mutex as StdMutex;

    /// Backend-agnostic mock provider for the external-credential resolver.
    /// Returns whatever is in the VecDeque on each call; if the deque is
    /// empty, returns an error (so we can simulate flap → grace).
    struct MockExternalProvider {
        backend_name: &'static str,
        responses: StdMutex<std::collections::VecDeque<Result<String, AgentumError>>>,
        fetch_count: AtomicUsize,
    }

    impl MockExternalProvider {
        fn new(backend_name: &'static str, responses: Vec<Result<String, AgentumError>>) -> Self {
            Self {
                backend_name,
                responses: StdMutex::new(responses.into_iter().collect()),
                fetch_count: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait]
    impl CredentialProvider for MockExternalProvider {
        async fn fetch(
            &self,
            _: &str,
            _: &str,
            _: &str,
        ) -> Result<EphemeralCredential, AgentumError> {
            unimplemented!("not used by external-credential tests")
        }
        async fn revoke(&self, _: &str) -> Result<(), AgentumError> {
            unimplemented!("not used by external-credential tests")
        }
        async fn fetch_by_reference(&self, _reference: &str) -> Result<String, AgentumError> {
            self.fetch_count.fetch_add(1, AtomicOrdering::SeqCst);
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| Err(AgentumError::Gateway("mock: no more responses".into())))
        }
        async fn resolve_secret_value(
            &self,
            _: &str,
            _: &str,
            _: &str,
        ) -> Result<String, AgentumError> {
            unimplemented!("not used by external-credential tests")
        }
        fn backend_name(&self) -> &str {
            self.backend_name
        }
    }

    async fn make_vault_service(
        backend_name: &'static str,
        responses: Vec<Result<String, AgentumError>>,
    ) -> (Arc<VaultService>, Arc<MockExternalProvider>) {
        // Reuse the test_pool helper; LeaseTracker is just a constructor
        // requirement here — none of the external-credential tests
        // exercise lease tracking.
        let pool = test_pool().await;
        let tracker = Arc::new(agentum_vault::LeaseTracker::new(pool));
        let provider = Arc::new(MockExternalProvider::new(backend_name, responses));
        let vault = Arc::new(VaultService::new(provider.clone(), tracker));
        (vault, provider)
    }

    /// `resolve_external_credential` on a fresh server fetches from the
    /// vault and caches the result; the second call serves from cache.
    #[tokio::test]
    async fn resolve_external_credential_caches_on_first_fetch() {
        let pool = test_pool().await;
        let store = McpServerStore::new(pool, test_encryptor());
        let (vault, provider) =
            make_vault_service("aws", vec![Ok("sk-fresh-from-aws".to_string())]).await;

        let server = store
            .register_with_external_credential(
                "ext-cache",
                "",
                "http://ext-cache.test",
                "bearer",
                "Authorization",
                ExternalCredentialBinding {
                    source: "aws_sm",
                    reference: "arn:aws:secretsmanager:us-east-1:123:secret:my-key-AbCdEf",
                    cache_ttl_seconds: Some(60),
                },
                "active",
                "tenant-a",
            )
            .await
            .unwrap();
        assert_eq!(server.credential_source, "aws_sm");
        assert_eq!(
            server.credential_ref.as_deref(),
            Some("arn:aws:secretsmanager:us-east-1:123:secret:my-key-AbCdEf")
        );
        assert_eq!(server.credential_cache_ttl_seconds, 60);

        let v1 = store
            .resolve_external_credential(&server, &vault)
            .await
            .unwrap();
        assert_eq!(v1, "sk-fresh-from-aws");
        assert_eq!(provider.fetch_count.load(AtomicOrdering::SeqCst), 1);

        // Second resolve should hit the cache, not the upstream.
        let v2 = store
            .resolve_external_credential(&server, &vault)
            .await
            .unwrap();
        assert_eq!(v2, "sk-fresh-from-aws");
        assert_eq!(provider.fetch_count.load(AtomicOrdering::SeqCst), 1);
    }

    /// When the upstream fetch fails AND the cached value is still within
    /// the 2× TTL grace window, the resolver serves the stale value.
    #[tokio::test]
    async fn resolve_external_credential_serves_stale_within_grace() {
        let pool = test_pool().await;
        let store = McpServerStore::new(pool, test_encryptor());
        let (vault, _provider) = make_vault_service(
            "aws",
            vec![
                Ok("first-good-secret".to_string()),
                Err(AgentumError::Gateway("aws 500".into())),
            ],
        )
        .await;

        let server = store
            .register_with_external_credential(
                "ext-grace",
                "",
                "http://ext-grace.test",
                "bearer",
                "Authorization",
                ExternalCredentialBinding {
                    source: "aws_sm",
                    reference: "arn:test",
                    cache_ttl_seconds: Some(1),
                },
                "active",
                "tenant-a",
            )
            .await
            .unwrap();

        // Prime cache.
        assert_eq!(
            store
                .resolve_external_credential(&server, &vault)
                .await
                .unwrap(),
            "first-good-secret"
        );

        // Force the cache to look stale (TTL=1 so wait 1.1s).
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

        // Refresh fails but cache is within 2*TTL grace → returns stale.
        let v = store
            .resolve_external_credential(&server, &vault)
            .await
            .unwrap();
        assert_eq!(v, "first-good-secret");
    }

    /// Past the 2× TTL grace window with no successful refresh, the
    /// resolver surfaces `PastGrace` (gateway maps to 503).
    #[tokio::test]
    async fn resolve_external_credential_past_grace_surfaces_error() {
        let pool = test_pool().await;
        let store = McpServerStore::new(pool, test_encryptor());
        let (vault, _provider) = make_vault_service(
            "aws",
            vec![Err(AgentumError::Gateway("aws 500 forever".into()))],
        )
        .await;

        let server = store
            .register_with_external_credential(
                "ext-past-grace",
                "",
                "http://ext-past-grace.test",
                "bearer",
                "Authorization",
                ExternalCredentialBinding {
                    source: "aws_sm",
                    reference: "arn:test",
                    cache_ttl_seconds: Some(60),
                },
                "active",
                "tenant-a",
            )
            .await
            .unwrap();

        // No cached value at all + provider fails → PastGrace.
        let err = store
            .resolve_external_credential(&server, &vault)
            .await
            .unwrap_err();
        match err {
            ExternalCredentialError::PastGrace(_) => {}
            other => panic!("expected PastGrace, got {other:?}"),
        }
    }

    /// `credential_source` mismatched against the configured vault backend
    /// surfaces as a clean configuration error, not a confusing fetch
    /// failure.
    #[tokio::test]
    async fn fetch_external_rejects_source_mismatch() {
        // Vault is wired with the AWS backend, but the row says hashicorp.
        let (vault, _provider) = make_vault_service("aws", vec![Ok("nope".to_string())]).await;
        let err = vault
            .fetch_external("hashicorp", "secret/data/foo")
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("does not match configured vault_backend"),
            "expected backend-mismatch error, got: {err}"
        );
    }

    /// Missing credential_ref on a server marked external → MissingConfig.
    #[tokio::test]
    async fn resolve_external_credential_requires_ref() {
        let pool = test_pool().await;
        let store = McpServerStore::new(pool, test_encryptor());
        let (vault, _) = make_vault_service("aws", vec![]).await;

        // Manually build a server record bypassing the route validation
        // to simulate a corrupted DB row.
        let server = McpServer {
            server_id: "fake".into(),
            tenant_id: "tenant-a".into(),
            project_id: None,
            name: "no-ref".into(),
            description: "".into(),
            url: "http://no-ref.test".into(),
            auth_type: "bearer".into(),
            auth_header_name: "Authorization".into(),
            api_key_enc: "".into(),
            status: "active".into(),
            created_at: "now".into(),
            updated_at: "now".into(),
            oauth_client_id: None,
            oauth_client_secret_enc: None,
            oauth_token_url: None,
            oauth_scopes: None,
            oauth_access_token_enc: None,
            oauth_expires_at: None,
            credential_source: "aws_sm".into(),
            credential_ref: None,
            credential_cache_ttl_seconds: 300,
        };
        let err = store
            .resolve_external_credential(&server, &vault)
            .await
            .unwrap_err();
        match err {
            ExternalCredentialError::MissingConfig(msg) => {
                assert!(msg.contains("credential_ref"), "got: {msg}");
            }
            other => panic!("expected MissingConfig, got {other:?}"),
        }
    }

    /// Default `fetch_by_reference` impl on a backend that doesn't
    /// override (e.g. static fallback) returns a Config error — not a
    /// silent success or panic.
    #[tokio::test]
    async fn vault_default_fetch_by_reference_errors_for_unsupporting_backend() {
        struct PlainProvider;
        #[async_trait]
        impl CredentialProvider for PlainProvider {
            async fn fetch(
                &self,
                _: &str,
                _: &str,
                _: &str,
            ) -> Result<EphemeralCredential, AgentumError> {
                unimplemented!()
            }
            async fn revoke(&self, _: &str) -> Result<(), AgentumError> {
                unimplemented!()
            }
            async fn resolve_secret_value(
                &self,
                _: &str,
                _: &str,
                _: &str,
            ) -> Result<String, AgentumError> {
                unimplemented!()
            }
            fn backend_name(&self) -> &str {
                "static"
            }
            // No fetch_by_reference override.
        }
        let provider: Arc<dyn CredentialProvider> = Arc::new(PlainProvider);
        let err = provider.fetch_by_reference("anything").await.unwrap_err();
        assert!(
            err.to_string()
                .contains("does not support external-reference"),
            "got: {err}"
        );
    }
}

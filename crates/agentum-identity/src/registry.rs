use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use moka::future::Cache;
use moka::sync::Cache as SyncCache;
use uuid::Uuid;

use agentum_core::{
    models::agent::{Agent, AgentStatus, RegisterAgentRequest, TrustLevel},
    models::shadow::ShadowAgent,
    AgentumError,
};

use crate::crypto::CredentialEncryptor;
use crate::passport::AgentPassport;

/// Capacity and TTL/TTI for the in-process agent cache.
const AGENT_CACHE_CAPACITY: u64 = 10_000;
/// Safety-net TTL from insertion: evicts entries that were never accessed for a long
/// time, even if no explicit invalidate() was called (e.g. during a crash-recovery path).
/// All write paths call cache.invalidate() explicitly, so correctness does not depend on
/// this value — it is purely a memory-pressure backstop.
const AGENT_CACHE_TTL_SECS: u64 = 300;
/// TTI (time-to-idle): resets on every cache hit.  Keeps actively-used agents warm
/// indefinitely while letting cold entries expire promptly without wasting slots.
const AGENT_CACHE_TTI_SECS: u64 = 60;

#[derive(sqlx::FromRow)]
#[allow(dead_code)]
struct AgentRow {
    agent_id: String,
    tenant_id: String,
    name: String,
    owner_email: String,
    purpose: String,
    framework: String,
    declared_tools: String,
    data_classes: String,
    trust_level: String,
    status: String,
    version: i64,
    public_key_pem: String,
    private_key_enc: String,
    created_at: String,
    updated_at: String,
    last_active: String,
    /// Stored as a boolean in Postgres; sqlx's `Any` driver represents
    /// it as `i64` (0/1) for cross-backend portability, matching how
    /// `acked` is decoded in `notifier.rs`. We coerce to `bool` in
    /// `agent_from_row`.
    shared_user_model: i64,
    /// Capabilities-v2 column (migration 088). JSON object
    /// of higher-level agent powers; `'{}'` for pre-088 rows.
    capabilities: String,
    /// auth_mode column (migration 092). String form
    /// (`public` | `authenticated`); defaults to `authenticated` on
    /// older rows via the migration's column default.
    auth_mode: String,
    /// `projects.deleted_at` exposed via `LEFT JOIN projects p ON
    /// p.project_id = a.project_id`. Empty string for healthy or
    /// `project_id IS NULL` agents; an RFC 3339 / Postgres
    /// timestamp string when the owning workspace was soft-deleted.
    /// The helper-level JOIN deliberately does NOT add a `WHERE` filter;
    /// filtering happens at the call site. Stored as a `String` (rather
    /// than `Option<String>`) and COALESCEd to `''` in the SELECT to
    /// dodge sqlx 0.7 AnyPool's `Option<_>` NULL-decoding bug (mirrors
    /// the `last_active` pattern documented above on `agent_select()`).
    /// Parsed back to `Option<DateTime<Utc>>` in `agent_from_row`.
    workspace_archived_at: String,
    /// `agents.governance_posture` (migration 202), COALESCE'd to '' so a
    /// NULL ("inherit") column decodes through sqlx 0.7 AnyPool. Empty string
    /// → `None` in `agent_from_row` (legacy fence behavior preserved).
    governance_posture: String,
}

#[derive(sqlx::FromRow)]
struct AgentRowNoKey {
    agent_id: String,
    tenant_id: String,
    name: String,
    owner_email: String,
    purpose: String,
    framework: String,
    declared_tools: String,
    data_classes: String,
    trust_level: String,
    status: String,
    version: i64,
    public_key_pem: String,
    created_at: String,
    updated_at: String,
    last_active: String,
    shared_user_model: i64,
    capabilities: String,
    auth_mode: String,
    /// See `AgentRow::workspace_archived_at` for details. Same
    /// COALESCE-to-empty-string contract.
    workspace_archived_at: String,
    /// See `AgentRow::governance_posture`. COALESCE'd to '' = inherit (None).
    governance_posture: String,
}

#[derive(sqlx::FromRow)]
struct ShadowAgentRow {
    shadow_id: String,
    source_ip: String,
    detected_framework: String,
    endpoint: String,
    first_seen: String,
    last_seen: String,
    request_count: i64,
    promoted: i64,
}

#[derive(sqlx::FromRow)]
struct PrivateKeyRow {
    private_key_enc: String,
}

/// SELECT clause that coalesces NULLable columns to empty strings.
/// sqlx 0.7 AnyPool has a bug where Option<String> cannot decode SQL NULL
/// (AnyValueRef::is_null() always returns false). Using COALESCE avoids sending NULL
/// to the decoder and lets us check for empty string in agent_from_row.
///
/// Adds `LEFT JOIN projects p ON p.project_id = a.project_id` so the
/// SELECT can surface `p.deleted_at` as `workspace_archived_at`. The JOIN does
/// **NOT** add a `WHERE` filter; `warm_all_active`, `list_inactive`, `list`,
/// `count_active`, and every other consumer continues to see ALL agents.
/// Filtering happens at individual call sites (frozen-during-grace semantics).
fn agent_select() -> String {
    format!(
        "SELECT COALESCE(a.agent_id,'') AS agent_id, \
         COALESCE(a.tenant_id,'{}') AS tenant_id, \
         a.name, a.owner_email, \
         a.purpose, a.framework, a.declared_tools, a.data_classes, \
         a.trust_level, a.status, a.version, a.public_key_pem, a.private_key_enc, a.created_at, a.updated_at, \
         COALESCE(a.last_active,'') AS last_active, \
         CASE WHEN a.shared_user_model THEN 1 ELSE 0 END AS shared_user_model, \
         COALESCE(a.capabilities, '{{}}') AS capabilities, \
         COALESCE(a.auth_mode, 'authenticated') AS auth_mode, \
         COALESCE(CAST(p.deleted_at AS TEXT),'') AS workspace_archived_at, \
         COALESCE(a.governance_posture, '') AS governance_posture \
         FROM agents a \
         LEFT JOIN projects p ON p.project_id = a.project_id",
        agentum_core::SYSTEM_TENANT_ID_STR,
    )
}

/// Like agent_select() but omits `private_key_enc`.
/// Used by warm_all_active() — the encrypted private key is never stored in the
/// Agent struct, so fetching it at cache warm-up would waste bandwidth and briefly
/// allocate hundreds of bytes per agent just to discard them.
///
/// Same `LEFT JOIN projects` + `workspace_archived_at` column as
/// `agent_select()`. No `WHERE` filter at the helper level.
fn agent_select_no_key() -> String {
    format!(
        "SELECT COALESCE(a.agent_id,'') AS agent_id, \
         COALESCE(a.tenant_id,'{}') AS tenant_id, \
         a.name, a.owner_email, \
         a.purpose, a.framework, a.declared_tools, a.data_classes, \
         a.trust_level, a.status, a.version, a.public_key_pem, a.created_at, a.updated_at, \
         COALESCE(a.last_active,'') AS last_active, \
         CASE WHEN a.shared_user_model THEN 1 ELSE 0 END AS shared_user_model, \
         COALESCE(a.capabilities, '{{}}') AS capabilities, \
         COALESCE(a.auth_mode, 'authenticated') AS auth_mode, \
         COALESCE(CAST(p.deleted_at AS TEXT),'') AS workspace_archived_at, \
         COALESCE(a.governance_posture, '') AS governance_posture \
         FROM agents a \
         LEFT JOIN projects p ON p.project_id = a.project_id",
        agentum_core::SYSTEM_TENANT_ID_STR,
    )
}

pub struct AgentRegistry {
    pool: sqlx::AnyPool,
    encryptor: CredentialEncryptor,
    /// In-process LRU cache keyed by agent UUID.
    /// Eliminates 1-5ms DB round-trips on the hot-path.
    cache: Cache<Uuid, Arc<Agent>>,
    /// Secondary index: (tenant_id, name) → UUID.
    /// Populated on register() and DB-miss lookups; invalidated alongside the
    /// main cache on every mutation so stale entries are never served.
    ///
    /// The key is (tenant_id, name) so two tenants that happen to
    /// register an agent with the same `name` cannot cache-collide. Previously
    /// the key was `String` (name only), which let the gateway's LocalDevice
    /// `declared_tools` resolver receive the wrong tenant's agent row.
    name_index: SyncCache<(String, String), Uuid>,
}

impl AgentRegistry {
    pub fn new(pool: sqlx::AnyPool, encryptor: CredentialEncryptor) -> Self {
        let cache = Cache::builder()
            .max_capacity(AGENT_CACHE_CAPACITY)
            .time_to_live(Duration::from_secs(AGENT_CACHE_TTL_SECS))
            .time_to_idle(Duration::from_secs(AGENT_CACHE_TTI_SECS))
            .build();
        let name_index = SyncCache::builder()
            .max_capacity(AGENT_CACHE_CAPACITY)
            .time_to_live(Duration::from_secs(AGENT_CACHE_TTL_SECS))
            .time_to_idle(Duration::from_secs(AGENT_CACHE_TTI_SECS))
            .build();
        Self {
            pool,
            encryptor,
            cache,
            name_index,
        }
    }

    pub fn pool(&self) -> &sqlx::AnyPool {
        &self.pool
    }

    pub fn encryptor(&self) -> &CredentialEncryptor {
        &self.encryptor
    }

    pub async fn register(
        &self,
        req: RegisterAgentRequest,
        tenant_id: &str,
    ) -> Result<(Agent, String), AgentumError> {
        let passport = AgentPassport::generate();
        let agent_id = Uuid::new_v4();
        let now = Utc::now().to_rfc3339();

        // AAD binds this ciphertext to this specific agent's
        // `private_key_enc` column. A DB-level row swap (attacker copies
        // agent A's ciphertext into agent B's row) surfaces as a decryption
        // failure on load_passport instead of silently letting B sign as A.
        let aad = aad_for_agent_private_key(&agent_id.to_string());
        let encrypted_private_key = self
            .encryptor
            .encrypt_with_aad(&passport.private_key_bytes(), aad.as_bytes())?;
        let public_key_pem = passport.public_key_pem();

        let trust_level = req.trust_level.clone().unwrap_or(TrustLevel::Medium);
        let trust_str = trust_level.to_string();
        let tools_json = serde_json::to_string(&req.declared_tools)?;
        let classes_json = serde_json::to_string(&req.data_classes)?;
        let agent_id_str = agent_id.to_string();

        // Single INSERT with status='active' + RETURNING eliminates the previous
        // 3-RTT pattern: INSERT(provisioning) → UPDATE(active) → SELECT(lookup).
        // PostgreSQL evaluates RETURNING after the write, so the returned row
        // always reflects the inserted values — no second DB call needed.
        // `shared_user_model` is bound as a real boolean. Postgres rejects
        // a bigint→boolean cast (SQLSTATE 42846, "cannot cast type bigint
        // to boolean") so we must hand sqlx the bool value directly. The
        // `Any` driver maps Rust `bool` → Postgres BOOLEAN and SQLite
        // INTEGER (0/1) automatically — no driver-specific branching.
        let shared_user_model_val: bool = req.shared_user_model;
        let capabilities_json = serde_json::to_string(&req.capabilities)?;
        let auth_mode_str = req.auth_mode.to_string();
        let insert_sql = format!(
            "INSERT INTO agents (
                agent_id, tenant_id, name, owner_email, purpose,
                framework, declared_tools, data_classes, trust_level,
                status, version, public_key_pem, private_key_enc,
                created_at, updated_at, shared_user_model, capabilities, auth_mode
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'active', 1, $10, $11, $12, $13, $14, $15, $16)
            RETURNING
                COALESCE(agent_id,'') AS agent_id,
                COALESCE(tenant_id,'{}') AS tenant_id,
                name, owner_email,
                purpose, framework,
                declared_tools, data_classes, trust_level, status, version,
                public_key_pem, private_key_enc, created_at, updated_at,
                COALESCE(last_active,'') AS last_active,
                CASE WHEN shared_user_model THEN 1 ELSE 0 END AS shared_user_model,
                COALESCE(capabilities, '{{}}') AS capabilities,
                COALESCE(auth_mode, 'authenticated') AS auth_mode,
                /* A freshly INSERTed agent has no project_id yet
                   (onboarding attaches one later), so the
                   workspace can't possibly be archived. Hardcode empty
                   string here to keep the AgentRow shape stable without
                   an extra JOIN in the RETURNING clause. */
                '' AS workspace_archived_at,
                /* A freshly registered agent has no posture set — NULL =
                   inherit = legacy fence behavior. Hardcode '' (which
                   `agent_from_row` maps to None) so the AgentRow shape stays
                   stable; operators flip the posture later. */
                COALESCE(governance_posture, '') AS governance_posture",
            agentum_core::SYSTEM_TENANT_ID_STR,
        );
        let row: AgentRow = sqlx::query_as(&insert_sql)
            .bind(&agent_id_str)
            .bind(tenant_id)
            .bind(&req.name)
            .bind(&req.owner_email)
            .bind(&req.purpose)
            .bind(&req.framework)
            .bind(&tools_json)
            .bind(&classes_json)
            .bind(&trust_str)
            .bind(&public_key_pem)
            .bind(&encrypted_private_key)
            .bind(&now)
            .bind(&now)
            .bind(shared_user_model_val)
            .bind(&capabilities_json)
            .bind(&auth_mode_str)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| {
                if let sqlx::Error::Database(ref db_err) = e {
                    let code = db_err.code();
                    if code.as_deref() == Some("23505")
                        || code.as_deref() == Some("2067")
                        || db_err.message().contains("UNIQUE constraint failed")
                        || db_err.message().contains("duplicate key")
                    {
                        return AgentumError::Conflict(format!(
                            "an agent with that name already exists: {}",
                            req.name
                        ));
                    }
                }
                AgentumError::Database(e)
            })?;

        let agent = agent_from_row(row)?;
        // Populate both the UUID→agent cache and the (tenant_id, name)→UUID
        // secondary index (tenant-scoped key prevents cross-tenant
        // cache poisoning for same-name agents).
        self.name_index
            .insert((agent.tenant_id.clone(), agent.name.clone()), agent_id);
        self.cache.insert(agent_id, agent.clone()).await;
        Ok(((*agent).clone(), encrypted_private_key))
    }

    /// Transaction-aware agent insert for the atomic create-project path.
    ///
    /// Mirrors [`Self::register`]'s keypair-generation + AES-GCM-AAD
    /// encryption + `INSERT INTO agents` exactly, but:
    ///   * runs against a caller-supplied `&mut Transaction` (so the project
    ///     row inserted earlier in the same tx satisfies the
    ///     `agents.project_id → projects(project_id)` FK from migration 113);
    ///   * takes a caller-supplied `agent_id` (the create handler pre-generates
    ///     it so the project row can carry `agent_id` before the agent exists —
    ///     `projects.agent_id` has no FK, only the `uq_projects_agent` unique
    ///     index, per `108_projects.sql:20-21`);
    ///   * sets the new `agents.project_id` column;
    ///   * does NOT touch the moka cache, the quota gate, the session JWT, or
    ///     the starter policy — the caller owns all of those post-commit.
    ///
    /// Returns `(Agent, encrypted_private_key_pem, AgentPassport)`. The
    /// encrypted blob is the AAD-bound ciphertext of the raw private-key bytes
    /// (identical to what `register` stores and what `load_passport` decrypts);
    /// the passport lets the caller mint the bootstrap session JWT post-commit
    /// without a second DB round-trip.
    ///
    /// SECURITY: the keypair + AAD encryption are reused verbatim from
    /// `register`. Do NOT replace this with a bare `INSERT INTO agents` that
    /// omits the crypto — that would persist an agent with no usable identity.
    #[allow(clippy::too_many_arguments)]
    pub async fn insert_agent_in_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Any>,
        agent_id: Uuid,
        tenant_id: &str,
        project_id: Uuid,
        req: RegisterAgentRequest,
    ) -> Result<(Agent, String, AgentPassport), AgentumError> {
        let passport = AgentPassport::generate();
        let now = Utc::now().to_rfc3339();

        // AAD binds this ciphertext to this specific agent's
        // `private_key_enc` column. Identical to `register` so the same
        // `load_passport` / decrypt path opens it on the gateway hot path.
        let aad = aad_for_agent_private_key(&agent_id.to_string());
        let encrypted_private_key = self
            .encryptor
            .encrypt_with_aad(&passport.private_key_bytes(), aad.as_bytes())?;
        let public_key_pem = passport.public_key_pem();

        let trust_level = req.trust_level.clone().unwrap_or(TrustLevel::Medium);
        let trust_str = trust_level.to_string();
        let tools_json = serde_json::to_string(&req.declared_tools)?;
        let classes_json = serde_json::to_string(&req.data_classes)?;
        let agent_id_str = agent_id.to_string();
        let project_id_str = project_id.to_string();
        let shared_user_model_val: bool = req.shared_user_model;
        let capabilities_json = serde_json::to_string(&req.capabilities)?;
        let auth_mode_str = req.auth_mode.to_string();

        // Mirror `register`'s column list + binds; add the `project_id` column
        // (UUID — explicit `::uuid` cast on the bind so the AnyPool driver does
        // not mis-bind the TEXT value into a UUID column). The RETURNING clause
        // hardcodes `'' AS workspace_archived_at`: the owning project was just
        // created inside this tx, so it cannot be soft-deleted.
        let insert_sql = format!(
            "INSERT INTO agents (
                agent_id, tenant_id, project_id, name, owner_email, purpose,
                framework, declared_tools, data_classes, trust_level,
                status, version, public_key_pem, private_key_enc,
                created_at, updated_at, shared_user_model, capabilities, auth_mode
            ) VALUES ($1, $2, $3::uuid, $4, $5, $6, $7, $8, $9, $10, 'active', 1, $11, $12, $13, $14, $15, $16, $17)
            RETURNING
                COALESCE(agent_id,'') AS agent_id,
                COALESCE(tenant_id,'{}') AS tenant_id,
                name, owner_email,
                purpose, framework,
                declared_tools, data_classes, trust_level, status, version,
                public_key_pem, private_key_enc, created_at, updated_at,
                COALESCE(last_active,'') AS last_active,
                CASE WHEN shared_user_model THEN 1 ELSE 0 END AS shared_user_model,
                COALESCE(capabilities, '{{}}') AS capabilities,
                COALESCE(auth_mode, 'authenticated') AS auth_mode,
                '' AS workspace_archived_at,
                COALESCE(governance_posture, '') AS governance_posture",
            agentum_core::SYSTEM_TENANT_ID_STR,
        );
        let row: AgentRow = sqlx::query_as(&insert_sql)
            .bind(&agent_id_str)
            .bind(tenant_id)
            .bind(&project_id_str)
            .bind(&req.name)
            .bind(&req.owner_email)
            .bind(&req.purpose)
            .bind(&req.framework)
            .bind(&tools_json)
            .bind(&classes_json)
            .bind(&trust_str)
            .bind(&public_key_pem)
            .bind(&encrypted_private_key)
            .bind(&now)
            .bind(&now)
            .bind(shared_user_model_val)
            .bind(&capabilities_json)
            .bind(&auth_mode_str)
            .fetch_one(&mut **tx)
            .await
            .map_err(|e| {
                if let sqlx::Error::Database(ref db_err) = e {
                    let code = db_err.code();
                    if code.as_deref() == Some("23505")
                        || code.as_deref() == Some("2067")
                        || db_err.message().contains("UNIQUE constraint failed")
                        || db_err.message().contains("duplicate key")
                    {
                        return AgentumError::Conflict(format!(
                            "an agent with that name already exists: {}",
                            req.name
                        ));
                    }
                }
                AgentumError::Database(e)
            })?;

        let agent = agent_from_row(row)?;
        // Caller owns cache population (post-commit) — do NOT warm the moka
        // cache here, since the surrounding tx may still roll back.
        Ok(((*agent).clone(), encrypted_private_key, passport))
    }

    /// Warm the in-process caches for a freshly-committed agent.
    ///
    /// The atomic create-project path inserts the agent via
    /// [`Self::insert_agent_in_tx`] (which deliberately does NOT touch the
    /// cache, since the tx may roll back) and calls this AFTER `tx.commit()`
    /// to mirror the cache warm that `register` does inline. Populates both the
    /// UUID→agent cache and the `(tenant_id, name)→UUID` secondary index
    /// (tenant-scoped key).
    pub async fn cache_insert(&self, agent: &Agent) {
        self.name_index.insert(
            (agent.tenant_id.clone(), agent.name.clone()),
            agent.agent_id,
        );
        self.cache
            .insert(agent.agent_id, Arc::new(agent.clone()))
            .await;
    }

    pub async fn lookup(&self, agent_id: &Uuid) -> Result<Agent, AgentumError> {
        // Fast path: serve from in-process cache (~200ns vs 1-5ms for SQLite).
        let agent_arc = self
            .cache
            .try_get_with(*agent_id, self.fetch_from_db(agent_id))
            .await
            // moka wraps the init error in Arc<E>; unwrap to restore the original variant.
            .map_err(|e| match e.as_ref() {
                AgentumError::AgentNotFound(id) => AgentumError::AgentNotFound(id.clone()),
                other => AgentumError::Gateway(other.to_string()),
            })?;
        Ok((*agent_arc).clone())
    }

    /// Tenant-bound [`Self::lookup`]: resolve `agent_id` only if it belongs to
    /// `tenant_id`. An agent owned by another tenant is reported as
    /// [`AgentumError::AgentNotFound`], exactly like an unknown id, so a caller
    /// probing UUIDs cannot tell "exists elsewhere" from "does not exist".
    ///
    /// Use this on every request path where the agent id comes from the caller
    /// (request body, URL) rather than from a credential the server minted.
    /// [`Self::lookup`] itself stays unscoped for internal callers that already
    /// hold a server-trusted id.
    pub async fn lookup_in_tenant(
        &self,
        agent_id: &Uuid,
        tenant_id: &str,
    ) -> Result<Agent, AgentumError> {
        let agent = self.lookup(agent_id).await?;
        if agent.tenant_id != tenant_id {
            return Err(AgentumError::AgentNotFound(agent_id.to_string()));
        }
        Ok(agent)
    }

    /// Fetch a single agent row from the DB and deserialise it.
    async fn fetch_from_db(&self, agent_id: &Uuid) -> Result<Arc<Agent>, AgentumError> {
        let id_str = agent_id.to_string();
        // Column references are `a.`-qualified after agent_select()
        // grew a `LEFT JOIN projects p`. `a.agent_id` disambiguates from a
        // hypothetical future `projects.agent_id` (today the column lives only
        // on `agents`, but the LEFT JOIN makes unqualified references brittle).
        let row: AgentRow = sqlx::query_as(&format!("{} WHERE a.agent_id = $1", agent_select()))
            .bind(&id_str)
            .fetch_optional(&self.pool)
            .await?
            .ok_or_else(|| AgentumError::AgentNotFound(agent_id.to_string()))?;

        let agent = agent_from_row(row)?;
        // Populate (tenant_id, name)→UUID index so subsequent lookup_by_name
        // hits cache.
        self.name_index
            .insert((agent.tenant_id.clone(), agent.name.clone()), *agent_id);
        Ok(agent)
    }

    /// Look up an agent by (tenant_id, name).
    ///
    /// Both the in-memory secondary index and the DB
    /// `SELECT` are tenant-scoped. Previously this method took only `name`
    /// and the DB query did `WHERE name = $1`, allowing a multi-tenant
    /// deployment in which two tenants happened to register an agent with
    /// the same name to silently swap declared_tools / capabilities across
    /// tenants on the gateway hot path.
    pub async fn lookup_by_name(&self, name: &str, tenant_id: &str) -> Result<Agent, AgentumError> {
        // Fast path: resolve (tenant_id, name) → UUID from secondary index,
        // then main cache. Avoids DB entirely when the agent was recently
        // fetched by UUID.
        let cache_key = (tenant_id.to_string(), name.to_string());
        if let Some(uuid) = self.name_index.get(&cache_key) {
            if let Ok(agent) = self.lookup(&uuid).await {
                // Defense-in-depth: the cache returned a UUID — verify the
                // resolved agent's tenant matches what the caller asked for.
                // Drops a poisoned-cache entry on the floor rather than
                // serving cross-tenant data if the invariant ever slipped.
                if agent.tenant_id == tenant_id {
                    return Ok(agent);
                }
                self.name_index.invalidate(&cache_key);
            }
            // Main cache miss (TTL expired) or tenant mismatch — fall through to DB.
        }

        let row: AgentRow = sqlx::query_as(&format!(
            "{} WHERE a.name = $1 AND a.tenant_id = $2",
            agent_select()
        ))
        .bind(name)
        .bind(tenant_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| AgentumError::AgentNotFound(name.to_string()))?;

        let agent = agent_from_row(row)?;
        let uuid = agent.agent_id;
        // Populate both caches on DB miss so next call is fast.
        self.name_index
            .insert((tenant_id.to_string(), name.to_string()), uuid);
        self.cache.insert(uuid, agent.clone()).await;
        Ok((*agent).clone())
    }

    /// Evict an agent from the in-process cache so the next
    /// `lookup()` re-reads from DB and re-computes the
    /// `workspace_archived_at` flag from the LEFT JOIN.
    ///
    /// Called by `routes/workspaces.rs::delete_workspace` /
    /// `::restore_workspace` after `tx.commit()` succeeds so cached
    /// rows for cascaded agents reflect the new project lifecycle
    /// state. Mirrors the internal cache-eviction pattern in
    /// `update_status` / `update_metadata` / `update_last_active`.
    ///
    /// Best-effort: the brief window between `tx.commit()` and this
    /// call may serve stale `workspace_archived_at = None` to
    /// concurrent lookups; the next request after invalidation gets
    /// the correct flag.
    pub async fn invalidate(&self, agent_id: &Uuid) {
        // Mirror the (tenant_id, name) name_index invalidation used by
        // the existing private write paths so a follow-up
        // `lookup_by_name` re-reads from DB.
        if let Some(agent) = self.cache.get(agent_id).await {
            self.name_index
                .invalidate(&(agent.tenant_id.clone(), agent.name.clone()));
        }
        self.cache.invalidate(agent_id).await;
    }

    pub async fn update_status(
        &self,
        agent_id: &Uuid,
        status: AgentStatus,
    ) -> Result<(), AgentumError> {
        let status_str = status.to_string();
        let now = Utc::now().to_rfc3339();
        let id_str = agent_id.to_string();
        sqlx::query("UPDATE agents SET status = $1, updated_at = $2 WHERE agent_id = $3")
            .bind(&status_str)
            .bind(&now)
            .bind(&id_str)
            .execute(&self.pool)
            .await?;
        // Keep name_index consistent with the main cache (tenant-scoped key).
        if let Some(agent) = self.cache.get(agent_id).await {
            self.name_index
                .invalidate(&(agent.tenant_id.clone(), agent.name.clone()));
        }
        // Invalidate so the next lookup re-fetches the updated row.
        self.cache.invalidate(agent_id).await;
        Ok(())
    }

    pub async fn update_metadata(
        &self,
        agent_id: &Uuid,
        req: &agentum_core::models::agent::UpdateAgentRequest,
    ) -> Result<Agent, AgentumError> {
        let now = Utc::now().to_rfc3339();
        let id_str = agent_id.to_string();

        // Pre-serialise JSON fields before building the query.
        let tools_json = req
            .declared_tools
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let classes_json = req
            .data_classes
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let trust_str = req.trust_level.as_ref().map(|v| v.to_string());
        let capabilities_json = req
            .capabilities
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let auth_mode_str = req.auth_mode.as_ref().map(|v| v.to_string());
        // Normalize the posture write: "inherit"/"none"/"" → clear to NULL
        // (follow the global gateway_mode); "observe"/"enforce" → set the
        // per-agent override. `None` = field absent (leave the column
        // untouched), `Some(None)` = clear to NULL, `Some(Some(s))` = set.
        let posture_update: Option<Option<String>> = req.governance_posture.as_ref().map(|p| {
            let t = p.trim().to_ascii_lowercase();
            if t == "inherit" || t == "none" || t.is_empty() {
                None
            } else {
                Some(t)
            }
        });

        // Build a single dynamic UPDATE so all changed fields are written in one
        // B-tree lookup instead of up to 7 sequential statements + a transaction.
        let mut set_clauses: Vec<String> = Vec::new();
        let mut idx: usize = 1;

        if req.owner_email.is_some() {
            set_clauses.push(format!("owner_email = ${idx}"));
            idx += 1;
        }
        if req.purpose.is_some() {
            set_clauses.push(format!("purpose = ${idx}"));
            idx += 1;
        }
        if req.framework.is_some() {
            set_clauses.push(format!("framework = ${idx}"));
            idx += 1;
        }
        if tools_json.is_some() {
            set_clauses.push(format!("declared_tools = ${idx}"));
            idx += 1;
        }
        if classes_json.is_some() {
            set_clauses.push(format!("data_classes = ${idx}"));
            idx += 1;
        }
        if trust_str.is_some() {
            set_clauses.push(format!("trust_level = ${idx}"));
            idx += 1;
        }
        if capabilities_json.is_some() {
            set_clauses.push(format!("capabilities = ${idx}"));
            idx += 1;
        }
        if auth_mode_str.is_some() {
            set_clauses.push(format!("auth_mode = ${idx}"));
            idx += 1;
        }
        if let Some(pu) = &posture_update {
            match pu {
                Some(_) => {
                    set_clauses.push(format!("governance_posture = ${idx}"));
                    idx += 1;
                }
                // Clear-to-NULL needs no bound parameter.
                None => set_clauses.push("governance_posture = NULL".to_string()),
            }
        }

        if set_clauses.is_empty() {
            // Nothing to update; return current state without hitting the DB.
            return self.lookup(agent_id).await;
        }

        // Always update updated_at; agent_id is the last bound parameter.
        set_clauses.push(format!("updated_at = ${idx}"));
        let agent_id_idx = idx + 1;

        let sql = format!(
            "UPDATE agents SET {} WHERE agent_id = ${}",
            set_clauses.join(", "),
            agent_id_idx,
        );

        let mut q = sqlx::query(&sql);
        if let Some(v) = &req.owner_email {
            q = q.bind(v.as_str());
        }
        if let Some(v) = &req.purpose {
            q = q.bind(v.as_str());
        }
        if let Some(v) = &req.framework {
            q = q.bind(v.as_str());
        }
        if let Some(v) = &tools_json {
            q = q.bind(v.as_str());
        }
        if let Some(v) = &classes_json {
            q = q.bind(v.as_str());
        }
        if let Some(v) = &trust_str {
            q = q.bind(v.as_str());
        }
        if let Some(v) = &capabilities_json {
            q = q.bind(v.as_str());
        }
        if let Some(v) = &auth_mode_str {
            q = q.bind(v.as_str());
        }
        // Only the set case binds; the clear-to-NULL case emitted a literal.
        if let Some(Some(v)) = &posture_update {
            q = q.bind(v.as_str());
        }
        q = q.bind(now.as_str()).bind(id_str.as_str());

        q.execute(&self.pool)
            .await
            .map_err(AgentumError::Database)?;

        // Keep name_index consistent with the main cache (tenant-scoped key).
        if let Some(agent) = self.cache.get(agent_id).await {
            self.name_index
                .invalidate(&(agent.tenant_id.clone(), agent.name.clone()));
        }
        self.cache.invalidate(agent_id).await;
        self.lookup(agent_id).await
    }

    pub async fn update_last_active(&self, agent_id: &Uuid) -> Result<(), AgentumError> {
        let now = Utc::now().to_rfc3339();
        let id_str = agent_id.to_string();
        sqlx::query("UPDATE agents SET last_active = $1, updated_at = $2 WHERE agent_id = $3")
            .bind(&now)
            .bind(&now)
            .bind(&id_str)
            .execute(&self.pool)
            .await?;
        // Keep name_index consistent with the main cache (tenant-scoped key).
        if let Some(agent) = self.cache.get(agent_id).await {
            self.name_index
                .invalidate(&(agent.tenant_id.clone(), agent.name.clone()));
        }
        // Invalidate so last_active reflects reality on the next lookup.
        self.cache.invalidate(agent_id).await;
        Ok(())
    }

    /// List agents for a tenant.
    ///
    /// `include_archived` controls the frozen-during-grace filter.
    /// `false` (default behavior for operator-facing endpoints) hides agents
    /// whose owning project's workspace is in the 30-day soft-delete grace
    /// window: appends `AND (a.project_id IS NULL OR p.deleted_at IS NULL)`.
    /// `true` (opt-in for WorkspaceOwner / ProjectAdmin) returns all agents
    /// including the cascaded ones. Agents with `project_id IS NULL` are
    /// always returned.
    pub async fn list(
        &self,
        tenant_id: &str,
        status_filter: Option<&str>,
        include_archived: bool,
    ) -> Result<Vec<Agent>, AgentumError> {
        // agent_select_no_key() omits private_key_enc — the Agent struct does not
        // include the encrypted private key so fetching it wastes DB bandwidth.
        // LIMIT 10000 is a safety cap; callers that need true pagination should
        // use the API-layer list_agents handler which builds its own paginated SQL.
        let sel = agent_select_no_key();
        let archive_clause = if include_archived {
            ""
        } else {
            " AND (a.project_id IS NULL OR p.deleted_at IS NULL)"
        };
        let rows: Vec<AgentRowNoKey> = if let Some(s) = status_filter {
            sqlx::query_as(&format!(
                "{sel} WHERE a.tenant_id = $1 AND a.status = $2{archive_clause} \
                 ORDER BY a.created_at DESC LIMIT 10000"
            ))
            .bind(tenant_id)
            .bind(s)
            .fetch_all(&self.pool)
            .await?
        } else {
            sqlx::query_as(&format!(
                "{sel} WHERE a.tenant_id = $1{archive_clause} \
                 ORDER BY a.created_at DESC LIMIT 10000"
            ))
            .bind(tenant_id)
            .fetch_all(&self.pool)
            .await?
        };

        rows.into_iter()
            .map(|row| agent_from_row_no_key(row).map(|a| (*a).clone()))
            .collect()
    }

    /// Count active agents for a specific tenant.
    ///
    /// Deliberately NOT filtered by `projects.deleted_at`. Under the
    /// frozen-during-grace model, cascaded agents keep their quota slot through
    /// the 30-day grace window; releasing slots on soft-delete would enable a
    /// double-book exploit (soft-delete N → register N → restore → over quota).
    /// Slots release only at hard-purge time when the sweeper removes the rows.
    pub async fn count_active(&self, tenant_id: &str) -> Result<usize, AgentumError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM agents WHERE tenant_id = $1 AND status = 'active'",
        )
        .bind(tenant_id)
        .fetch_one(&self.pool)
        .await?;
        Ok(count as usize)
    }

    /// Return agents for a tenant that have been inactive beyond `threshold_days`.
    ///
    /// Pushes the inactivity filter to the DB instead of loading all agents into
    /// memory and filtering in Rust.  On an installation with 100 K agents and
    /// 200 inactive ones this reduces the result set by 500×.
    ///
    /// Uses `(status, last_active)` composite index added in migration 018.
    pub async fn list_inactive(
        &self,
        tenant_id: &str,
        threshold_days: i64,
    ) -> Result<Vec<Agent>, AgentumError> {
        let cutoff = (Utc::now() - chrono::Duration::days(threshold_days)).to_rfc3339();
        // list_inactive intentionally does NOT add a `WHERE p.deleted_at IS NULL`
        // filter. The orphan detector must see EVERY agent in the tenant —
        // including those in soft-deleted workspaces during the 30-day grace
        // window — so its "no recent activity" signal isn't blinded by
        // workspace lifecycle. The LEFT JOIN to projects is present (via
        // agent_select_no_key()) but its purpose here is solely to populate
        // the Agent.workspace_archived_at field on the returned rows so
        // downstream consumers can branch on it.
        let rows: Vec<AgentRowNoKey> = sqlx::query_as(&format!(
            "{} WHERE a.tenant_id = $1 AND a.status = 'active' \
             AND (a.last_active IS NULL OR a.last_active < $2) \
             ORDER BY a.last_active ASC NULLS FIRST \
             LIMIT 10000",
            agent_select_no_key(),
        ))
        .bind(tenant_id)
        .bind(&cutoff)
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter()
            .map(|row| agent_from_row_no_key(row).map(|a| (*a).clone()))
            .collect()
    }

    pub async fn list_shadow(&self) -> Result<Vec<ShadowAgent>, AgentumError> {
        let rows: Vec<ShadowAgentRow> = sqlx::query_as(
            "SELECT COALESCE(shadow_id,'') AS shadow_id, COALESCE(source_ip,'') AS source_ip, \
             COALESCE(detected_framework,'') AS detected_framework, COALESCE(endpoint,'') AS endpoint, \
             first_seen, last_seen, COALESCE(request_count,1) AS request_count, COALESCE(promoted,0) AS promoted \
             FROM shadow_agents WHERE promoted = 0 ORDER BY last_seen DESC LIMIT 1000"
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| ShadowAgent {
                shadow_id: r.shadow_id,
                source_ip: if r.source_ip.is_empty() {
                    None
                } else {
                    Some(r.source_ip)
                },
                detected_framework: if r.detected_framework.is_empty() {
                    None
                } else {
                    Some(r.detected_framework)
                },
                endpoint: if r.endpoint.is_empty() {
                    None
                } else {
                    Some(r.endpoint)
                },
                first_seen: parse_dt(&r.first_seen),
                last_seen: parse_dt(&r.last_seen),
                request_count: r.request_count,
                promoted: r.promoted != 0,
            })
            .collect())
    }

    /// Pre-load all active agents into the in-process cache at startup.
    ///
    /// Executes a single `SELECT ... FROM agents WHERE status = 'active'` and
    /// inserts each row directly into the moka cache so the first real request
    /// for any active agent hits the ~200 ns cache path instead of the 1–2 ms
    /// DB round-trip.  Non-fatal: a DB error is logged and zero is returned
    /// rather than aborting startup.
    ///
    /// Returns the number of agents loaded.
    /// Maximum number of agents loaded during cache warm-up.
    /// Prevents OOM on deployments with very large agent tables.
    const WARM_LIMIT: u32 = 50_000;

    pub async fn warm_all_active(&self) -> Result<usize, AgentumError> {
        // `a.`-qualified after agent_select_no_key() grew a
        // `LEFT JOIN projects p`. NO archive filter: warm includes cascaded
        // agents so `lookup()` doesn't miss during the grace window.
        let rows: Vec<AgentRowNoKey> = sqlx::query_as(&format!(
            "{} WHERE a.status = 'active' ORDER BY a.created_at DESC LIMIT {}",
            agent_select_no_key(),
            Self::WARM_LIMIT,
        ))
        .fetch_all(&self.pool)
        .await?;

        let count = rows.len();
        for row in rows {
            let agent_id_raw = row.agent_id.clone();
            let agent_id = match Uuid::parse_str(&agent_id_raw) {
                Ok(id) => id,
                Err(e) => {
                    tracing::warn!(agent_id = %agent_id_raw, error = %e, "warm_all_active: skipping agent with invalid UUID");
                    continue;
                }
            };
            let agent = match agent_from_row_no_key(row) {
                Ok(a) => a,
                Err(e) => {
                    tracing::error!(agent_id = %agent_id_raw, error = %e, "warm_all_active: skipping agent with parse error");
                    continue;
                }
            };
            // (tenant_id, name) tenant-scoped index key.
            self.name_index
                .insert((agent.tenant_id.clone(), agent.name.clone()), agent_id);
            self.cache.insert(agent_id, agent).await;
        }

        if count == Self::WARM_LIMIT as usize {
            tracing::warn!(
                limit = Self::WARM_LIMIT,
                "warm_all_active: hit the warm-up limit — some active agents were not pre-loaded; \
                 they will be fetched on first access"
            );
        }
        tracing::info!(
            count,
            "warm_all_active: pre-loaded active agents into cache"
        );
        Ok(count)
    }

    pub fn load_passport(
        &self,
        agent_id: &str,
        encrypted_private_key: &str,
    ) -> Result<AgentPassport, AgentumError> {
        // v2 blobs require the matching agent AAD; v1 (legacy)
        // blobs still open via the no-AAD fallback inside decrypt_with_aad.
        let aad = aad_for_agent_private_key(agent_id);
        let key_bytes = self
            .encryptor
            .decrypt_with_aad(encrypted_private_key, aad.as_bytes())?;
        AgentPassport::from_private_bytes(&key_bytes)
    }

    /// Decrypt the agent's private key and return it as a PKCS#8 PEM string,
    /// ready for use with `jsonwebtoken::EncodingKey::from_ed_pem`.
    pub async fn get_decrypted_private_key_pem(
        &self,
        agent_id: &Uuid,
    ) -> Result<String, AgentumError> {
        let passport = self.get_passport_for_agent(agent_id).await?;
        passport.private_key_pem()
    }

    pub async fn get_passport_for_agent(
        &self,
        agent_id: &Uuid,
    ) -> Result<AgentPassport, AgentumError> {
        let id_str = agent_id.to_string();
        let row: PrivateKeyRow =
            sqlx::query_as("SELECT private_key_enc FROM agents WHERE agent_id = $1")
                .bind(&id_str)
                .fetch_optional(&self.pool)
                .await?
                .ok_or_else(|| AgentumError::AgentNotFound(agent_id.to_string()))?;

        self.load_passport(&id_str, &row.private_key_enc)
    }
}

/// AAD for agent private-key ciphertexts stored in `agents.private_key_enc`.
/// Shared between `AgentRegistry::register` (encrypt) and
/// `AgentRegistry::load_passport` (decrypt) + the lifecycle credential
/// rotator. Callers outside this crate can also import the helper.
pub fn aad_for_agent_private_key(agent_id: &str) -> String {
    format!("agent:{agent_id}:private_key")
}

fn agent_from_row(row: AgentRow) -> Result<Arc<Agent>, AgentumError> {
    let agent_id_raw = &row.agent_id;
    let trust_level = row.trust_level.parse::<TrustLevel>().unwrap_or_else(|_| {
        tracing::warn!(agent_id = agent_id_raw.as_str(), value = %row.trust_level, "unknown trust_level in DB, defaulting to Medium");
        TrustLevel::Medium
    });
    let status = row.status.parse::<AgentStatus>().map_err(|_| {
        tracing::error!(agent_id = agent_id_raw.as_str(), value = %row.status, "unrecognised agent status in DB — failing closed");
        AgentumError::Config(format!("unrecognised agent status '{}' for agent {}", row.status, agent_id_raw))
    })?;

    let last_active = if row.last_active.is_empty() {
        None
    } else {
        Some(parse_dt(&row.last_active))
    };

    let workspace_archived_at = if row.workspace_archived_at.is_empty() {
        None
    } else {
        Some(parse_dt(&row.workspace_archived_at))
    };
    Ok(Arc::new(Agent {
        agent_id: Uuid::parse_str(agent_id_raw)?,
        tenant_id: row.tenant_id,
        name: row.name,
        owner_email: row.owner_email,
        purpose: row.purpose,
        framework: row.framework,
        declared_tools: serde_json::from_str(&row.declared_tools)?,
        data_classes: serde_json::from_str(&row.data_classes)?,
        trust_level,
        status,
        version: row.version as i32,
        public_key_pem: row.public_key_pem,
        created_at: parse_dt(&row.created_at),
        updated_at: parse_dt(&row.updated_at),
        last_active,
        shared_user_model: row.shared_user_model != 0,
        auth_mode: row.auth_mode.parse().unwrap_or_else(|_| {
            tracing::warn!(
                agent_id = agent_id_raw.as_str(),
                value = %row.auth_mode,
                "unknown auth_mode in DB, defaulting to Authenticated"
            );
            agentum_core::models::agent::AuthMode::Authenticated
        }),
        capabilities: serde_json::from_str(&row.capabilities).unwrap_or_default(),
        workspace_archived_at,
        // Empty string (COALESCE of NULL) = "inherit" = None — preserves the
        // exact legacy fence behavior. A non-empty value parses to the posture;
        // an unrecognised string falls back to None (inherit) so a future
        // posture string can't fail-CLOSED an agent on an older binary.
        governance_posture: parse_governance_posture(&row.governance_posture, agent_id_raw),
    }))
}

fn agent_from_row_no_key(row: AgentRowNoKey) -> Result<Arc<Agent>, AgentumError> {
    let agent_id_raw = &row.agent_id;
    let trust_level = row.trust_level.parse::<TrustLevel>().unwrap_or_else(|_| {
        tracing::warn!(agent_id = agent_id_raw.as_str(), value = %row.trust_level, "unknown trust_level in DB, defaulting to Medium");
        TrustLevel::Medium
    });
    let status = row.status.parse::<AgentStatus>().map_err(|_| {
        tracing::error!(agent_id = agent_id_raw.as_str(), value = %row.status, "unrecognised agent status in DB — failing closed");
        AgentumError::Config(format!("unrecognised agent status '{}' for agent {}", row.status, agent_id_raw))
    })?;
    let last_active = if row.last_active.is_empty() {
        None
    } else {
        Some(parse_dt(&row.last_active))
    };
    let workspace_archived_at = if row.workspace_archived_at.is_empty() {
        None
    } else {
        Some(parse_dt(&row.workspace_archived_at))
    };
    Ok(Arc::new(Agent {
        agent_id: Uuid::parse_str(agent_id_raw)?,
        tenant_id: row.tenant_id,
        name: row.name,
        owner_email: row.owner_email,
        purpose: row.purpose,
        framework: row.framework,
        declared_tools: serde_json::from_str(&row.declared_tools)?,
        data_classes: serde_json::from_str(&row.data_classes)?,
        trust_level,
        status,
        version: row.version as i32,
        public_key_pem: row.public_key_pem,
        created_at: parse_dt(&row.created_at),
        updated_at: parse_dt(&row.updated_at),
        last_active,
        shared_user_model: row.shared_user_model != 0,
        auth_mode: row.auth_mode.parse().unwrap_or_else(|_| {
            tracing::warn!(
                agent_id = agent_id_raw.as_str(),
                value = %row.auth_mode,
                "unknown auth_mode in DB, defaulting to Authenticated"
            );
            agentum_core::models::agent::AuthMode::Authenticated
        }),
        capabilities: serde_json::from_str(&row.capabilities).unwrap_or_default(),
        workspace_archived_at,
        governance_posture: parse_governance_posture(&row.governance_posture, agent_id_raw),
    }))
}

/// Parse the COALESCE'd `governance_posture` column into the optional posture.
///
/// Empty string (the COALESCE of a NULL column = "inherit") maps to `None`,
/// preserving the exact legacy declared-tools fence behavior. A recognised
/// string maps to the posture; an unrecognised value logs and falls back to
/// `None` (inherit) — a posture string from a newer central must never
/// fail an older binary's row decode.
fn parse_governance_posture(
    raw: &str,
    agent_id_raw: &str,
) -> Option<agentum_core::models::agent::GovernancePosture> {
    if raw.is_empty() {
        return None;
    }
    match raw.parse() {
        Ok(p) => Some(p),
        Err(_) => {
            tracing::warn!(
                agent_id = agent_id_raw,
                value = %raw,
                "unknown governance_posture in DB, defaulting to inherit (None)"
            );
            None
        }
    }
}

fn parse_dt(s: &str) -> DateTime<Utc> {
    // Postgres `CURRENT_TIMESTAMP` (used as the DEFAULT for `agents.created_at`,
    // `updated_at`, etc.) renders as space-separated `YYYY-MM-DD HH:MM:SS.us+00`
    // — not RFC 3339 (which uses `T` and full `+00:00`). Try RFC 3339 first
    // (the format Rust writes), then the Postgres native format, before
    // falling back to the epoch sentinel.
    if let Ok(d) = DateTime::parse_from_rfc3339(s) {
        return d.with_timezone(&Utc);
    }
    for fmt in &["%Y-%m-%d %H:%M:%S%.f%#z", "%Y-%m-%d %H:%M:%S%#z"] {
        if let Ok(d) = DateTime::parse_from_str(s, fmt) {
            return d.with_timezone(&Utc);
        }
    }
    tracing::warn!(
        raw = s,
        "DB timestamp parse failed — returning Unix epoch as sentinel"
    );
    DateTime::UNIX_EPOCH
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_core::models::agent::{AgentStatus, RegisterAgentRequest, TrustLevel};

    const TEST_KEY_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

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
        sqlx::query(&format!(
            r#"CREATE TABLE IF NOT EXISTS agents (
                agent_id        TEXT PRIMARY KEY,
                tenant_id       TEXT NOT NULL DEFAULT '{}',
                name            TEXT NOT NULL UNIQUE,
                owner_email     TEXT NOT NULL,
                purpose         TEXT NOT NULL DEFAULT '',
                framework       TEXT NOT NULL DEFAULT '',
                declared_tools  TEXT NOT NULL DEFAULT '[]',
                data_classes    TEXT NOT NULL DEFAULT '[]',
                trust_level     TEXT NOT NULL DEFAULT 'medium',
                status          TEXT NOT NULL DEFAULT 'provisioning',
                version         INTEGER NOT NULL DEFAULT 1,
                public_key_pem  TEXT NOT NULL DEFAULT '',
                private_key_enc TEXT NOT NULL DEFAULT '',
                created_at      TEXT NOT NULL,
                updated_at      TEXT NOT NULL,
                last_active     TEXT,
                shared_user_model BOOLEAN NOT NULL DEFAULT FALSE,
                capabilities    TEXT NOT NULL DEFAULT '{{}}',
                auth_mode       TEXT NOT NULL DEFAULT 'authenticated',
                project_id      UUID,
                governance_posture TEXT
            )"#,
            agentum_core::SYSTEM_TENANT_ID_STR,
        ))
        .execute(&pool)
        .await
        .unwrap();
        // The agent_select() helpers now LEFT JOIN projects to
        // expose `p.deleted_at` as `workspace_archived_at`. Tests that
        // exercise lookup / list / register need a projects table to
        // satisfy the JOIN even if no project rows are inserted.
        sqlx::query(
            r#"CREATE TABLE IF NOT EXISTS projects (
                project_id              UUID PRIMARY KEY,
                workspace_id            UUID,
                tenant_id               TEXT NOT NULL,
                name                    TEXT NOT NULL,
                slug                    TEXT NOT NULL,
                archetype               TEXT NOT NULL,
                agent_id                TEXT,
                created_by_email        TEXT NOT NULL,
                created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                deleted_at              TIMESTAMPTZ,
                delete_purge_after      TIMESTAMPTZ
            )"#,
        )
        .execute(&pool)
        .await
        .unwrap();
        pool
    }

    fn make_registry(pool: sqlx::AnyPool) -> AgentRegistry {
        let enc = CredentialEncryptor::from_hex(TEST_KEY_HEX).unwrap();
        AgentRegistry::new(pool, enc)
    }

    fn make_request(name: &str) -> RegisterAgentRequest {
        RegisterAgentRequest {
            name: name.to_string(),
            owner_email: "owner@example.com".to_string(),
            purpose: "test agent".to_string(),
            framework: "test".to_string(),
            declared_tools: vec!["http.get".to_string()],
            data_classes: vec![],
            trust_level: Some(TrustLevel::Medium),
            policy_profile: None,
            shared_user_model: false,
            auth_mode: Default::default(),
            capabilities: Default::default(),
            mint_scoped_key: None,
            scoped_key_expires_at: None,
        }
    }

    #[tokio::test]
    async fn register_and_lookup_roundtrip() {
        let pool = test_pool().await;
        let registry = make_registry(pool);

        let (agent, _enc_key) = registry
            .register(
                make_request("agent-alpha"),
                agentum_core::SYSTEM_TENANT_ID_STR,
            )
            .await
            .unwrap();
        assert_eq!(agent.name, "agent-alpha");
        assert_eq!(agent.status, AgentStatus::Active);
        assert_eq!(agent.trust_level, TrustLevel::Medium);

        let looked_up = registry.lookup(&agent.agent_id).await.unwrap();
        assert_eq!(looked_up.agent_id, agent.agent_id);
        assert_eq!(looked_up.owner_email, "owner@example.com");
    }

    #[tokio::test]
    async fn lookup_by_name_works() {
        let pool = test_pool().await;
        let registry = make_registry(pool);

        let (agent, _) = registry
            .register(
                make_request("named-agent"),
                agentum_core::SYSTEM_TENANT_ID_STR,
            )
            .await
            .unwrap();
        let found = registry
            .lookup_by_name("named-agent", agentum_core::SYSTEM_TENANT_ID_STR)
            .await
            .unwrap();
        assert_eq!(found.agent_id, agent.agent_id);
    }

    /// Regression: same agent name in two different tenants resolves
    /// each tenant's own row, never cross-poisons the cache.
    #[tokio::test]
    async fn lookup_by_name_is_tenant_scoped() {
        let pool = test_pool().await;
        let registry = make_registry(pool);

        // Register one agent under SYSTEM_TENANT.
        let (system_agent, _) = registry
            .register(
                make_request("shared-name"),
                agentum_core::SYSTEM_TENANT_ID_STR,
            )
            .await
            .unwrap();

        // Look it up under SYSTEM_TENANT — must succeed.
        let found = registry
            .lookup_by_name("shared-name", agentum_core::SYSTEM_TENANT_ID_STR)
            .await
            .unwrap();
        assert_eq!(found.agent_id, system_agent.agent_id);

        // Look it up under a *different* tenant — must NOT return the
        // SYSTEM tenant's row even though the name matches. The fast-path
        // name_index is keyed on (tenant_id, name); the DB query carries
        // `AND tenant_id = $2`. Either way the answer is AgentNotFound.
        let err = registry
            .lookup_by_name("shared-name", "other-tenant-uuid")
            .await
            .unwrap_err();
        assert!(matches!(err, AgentumError::AgentNotFound(_)));
    }

    /// A caller-supplied agent id resolves only inside the caller's tenant; an
    /// agent owned by another tenant answers exactly like an unknown id.
    #[tokio::test]
    async fn lookup_in_tenant_hides_other_tenants_agents() {
        let pool = test_pool().await;
        let registry = make_registry(pool);

        let (agent, _) = registry
            .register(
                make_request("tenant-bound-agent"),
                agentum_core::SYSTEM_TENANT_ID_STR,
            )
            .await
            .unwrap();

        let found = registry
            .lookup_in_tenant(&agent.agent_id, agentum_core::SYSTEM_TENANT_ID_STR)
            .await
            .unwrap();
        assert_eq!(found.agent_id, agent.agent_id);

        // Same id, foreign tenant: hidden (served from the warm cache too).
        let err = registry
            .lookup_in_tenant(&agent.agent_id, "11111111-1111-1111-1111-111111111111")
            .await
            .unwrap_err();
        assert!(matches!(err, AgentumError::AgentNotFound(_)), "{err:?}");

        // Unknown id: same error shape.
        let err = registry
            .lookup_in_tenant(&Uuid::new_v4(), agentum_core::SYSTEM_TENANT_ID_STR)
            .await
            .unwrap_err();
        assert!(matches!(err, AgentumError::AgentNotFound(_)), "{err:?}");
    }

    #[tokio::test]
    async fn lookup_nonexistent_returns_error() {
        let pool = test_pool().await;
        let registry = make_registry(pool);
        let id = Uuid::new_v4();
        assert!(registry.lookup(&id).await.is_err());
    }

    #[tokio::test]
    async fn update_status_and_cache_invalidation() {
        let pool = test_pool().await;
        let registry = make_registry(pool);

        let (agent, _) = registry
            .register(
                make_request("status-agent"),
                agentum_core::SYSTEM_TENANT_ID_STR,
            )
            .await
            .unwrap();
        assert_eq!(
            registry.lookup(&agent.agent_id).await.unwrap().status,
            AgentStatus::Active
        );

        registry
            .update_status(&agent.agent_id, AgentStatus::Suspended)
            .await
            .unwrap();
        assert_eq!(
            registry.lookup(&agent.agent_id).await.unwrap().status,
            AgentStatus::Suspended
        );
    }

    #[tokio::test]
    async fn list_filters_by_status() {
        let pool = test_pool().await;
        let registry = make_registry(pool);

        let (a1, _) = registry
            .register(
                make_request("list-agent-1"),
                agentum_core::SYSTEM_TENANT_ID_STR,
            )
            .await
            .unwrap();
        let (a2, _) = registry
            .register(
                make_request("list-agent-2"),
                agentum_core::SYSTEM_TENANT_ID_STR,
            )
            .await
            .unwrap();
        registry
            .update_status(&a1.agent_id, AgentStatus::Suspended)
            .await
            .unwrap();

        let active = registry
            .list(agentum_core::SYSTEM_TENANT_ID_STR, Some("active"), false)
            .await
            .unwrap();
        assert!(active.iter().any(|a| a.agent_id == a2.agent_id));
        assert!(!active.iter().any(|a| a.agent_id == a1.agent_id));
    }

    #[tokio::test]
    async fn warm_all_active_pre_loads_cache() {
        let pool = test_pool().await;
        let registry = make_registry(pool);

        let (a1, _) = registry
            .register(
                make_request("warm-agent-1"),
                agentum_core::SYSTEM_TENANT_ID_STR,
            )
            .await
            .unwrap();
        let (a2, _) = registry
            .register(
                make_request("warm-agent-2"),
                agentum_core::SYSTEM_TENANT_ID_STR,
            )
            .await
            .unwrap();
        // Suspend one so it should not be warmed
        registry
            .update_status(&a1.agent_id, AgentStatus::Suspended)
            .await
            .unwrap();

        // Cold cache: invalidate both
        registry.cache.invalidate(&a1.agent_id).await;
        registry.cache.invalidate(&a2.agent_id).await;

        let count = registry.warm_all_active().await.unwrap();
        assert_eq!(count, 1, "only 1 active agent should be warmed");

        // a2 must be in cache now (cache hit: no DB call)
        assert!(registry.cache.get(&a2.agent_id).await.is_some());
        // a1 (suspended) must not be in cache
        assert!(registry.cache.get(&a1.agent_id).await.is_none());
    }

    #[tokio::test]
    async fn passport_roundtrip() {
        let pool = test_pool().await;
        let registry = make_registry(pool);

        let (agent, _) = registry
            .register(
                make_request("passport-agent"),
                agentum_core::SYSTEM_TENANT_ID_STR,
            )
            .await
            .unwrap();
        // Should be able to load and use the passport
        let passport = registry
            .get_passport_for_agent(&agent.agent_id)
            .await
            .unwrap();
        let pem = passport.public_key_pem();
        assert!(
            pem.contains("PUBLIC KEY"),
            "expected PEM-encoded public key"
        );
    }

    // ─────────────────────────────────────────────────────────────────
    // Static-source + cache regression tests.
    //
    // These do NOT need a live Postgres; they exercise pure-Rust /
    // string-grep invariants. Live-PG tests for the SQL behaviour
    // (filter sites, 410 GONE, etc.) live in the integration harness.
    // ─────────────────────────────────────────────────────────────────

    /// No `WHERE p.deleted_at IS NULL` smear at the
    /// helper level. The `agent_select()` / `agent_select_no_key()`
    /// helpers must add ONLY a SELECT column + LEFT JOIN, never a WHERE
    /// filter, because consumers like `warm_all_active`, `list_inactive`,
    /// `count_active` must see ALL agents under the frozen-during-grace
    /// model.
    ///
    /// Regression guard against an over-eager future fix that "tidies"
    /// the helper by adding the filter centrally — that would silently
    /// break the audit-retention and quota contracts.
    #[test]
    fn helper_sql_has_join_and_column_but_no_where_filter() {
        let sel = agent_select();
        let sel_nokey = agent_select_no_key();

        // Both helpers contain the LEFT JOIN.
        assert!(
            sel.contains("LEFT JOIN projects p"),
            "agent_select() must LEFT JOIN projects",
        );
        assert!(
            sel_nokey.contains("LEFT JOIN projects p"),
            "agent_select_no_key() must LEFT JOIN projects",
        );

        // Both helpers expose the new column.
        assert!(
            sel.contains("workspace_archived_at"),
            "agent_select() must SELECT workspace_archived_at",
        );
        assert!(
            sel_nokey.contains("workspace_archived_at"),
            "agent_select_no_key() must SELECT workspace_archived_at",
        );

        // CRITICAL — neither helper introduces a WHERE filter on
        // `p.deleted_at`. That filter must live at individual call
        // sites only.
        assert!(
            !sel.contains("WHERE p.deleted_at"),
            "agent_select() must NOT WHERE on p.deleted_at",
        );
        assert!(
            !sel_nokey.contains("WHERE p.deleted_at"),
            "agent_select_no_key() must NOT WHERE on p.deleted_at",
        );
        // The phrase `p.deleted_at IS NULL` in any context is suspect
        // at the helper level — assert nothing matches.
        assert!(
            !sel.contains("p.deleted_at IS NULL"),
            "agent_select() must NOT filter on p.deleted_at IS NULL",
        );
        assert!(
            !sel_nokey.contains("p.deleted_at IS NULL"),
            "agent_select_no_key() must NOT filter on p.deleted_at IS NULL",
        );
    }

    /// `AgentRegistry::invalidate(agent_id)` evicts
    /// the cache. We exercise this without a live DB by populating the
    /// moka cache directly (the public `invalidate` wrapper is a thin
    /// shim over `self.cache.invalidate`).
    #[tokio::test]
    async fn invalidate_evicts_cached_agent() {
        // No DB call is made — we construct a registry with a lazy
        // AnyPool that never actually connects, and only exercise the
        // cache primitives.
        sqlx::any::install_default_drivers();
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect_lazy("postgres://invalid:invalid@127.0.0.1:1/none")
            .expect("lazy any pool");
        let registry = make_registry(pool);

        let agent_id = Uuid::new_v4();
        let agent = Arc::new(Agent {
            agent_id,
            tenant_id: agentum_core::SYSTEM_TENANT_ID_STR.into(),
            name: "cache-fixture".into(),
            owner_email: "ops@example.com".into(),
            purpose: "ws07b".into(),
            framework: "test".into(),
            declared_tools: vec![],
            data_classes: vec![],
            trust_level: TrustLevel::Medium,
            status: AgentStatus::Active,
            version: 1,
            public_key_pem: String::new(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            last_active: None,
            shared_user_model: false,
            auth_mode: Default::default(),
            capabilities: Default::default(),
            workspace_archived_at: None,
            governance_posture: None,
        });
        registry.cache.insert(agent_id, agent.clone()).await;
        assert!(
            registry.cache.get(&agent_id).await.is_some(),
            "agent should be in cache after insert",
        );

        // Public invalidate wrapper — the call site for
        // `delete_workspace` / `restore_workspace`.
        registry.invalidate(&agent_id).await;

        // moka's invalidate is sync-by-policy but async-by-implementation;
        // run the pending tasks before re-checking.
        registry.cache.run_pending_tasks().await;
        assert!(
            registry.cache.get(&agent_id).await.is_none(),
            "agent should be evicted by AgentRegistry::invalidate",
        );
    }

    /// Assert the deliberate `list_inactive` cascaded-visibility
    /// comment is present and intact. Catches future drift if someone
    /// strips the explanation and re-adds a stale short version
    /// that no longer surfaces the design intent.
    #[test]
    fn list_inactive_comment_explains_cascaded_visibility() {
        let src = include_str!("registry.rs");
        // Assemble the needle at runtime so this test's own source text
        // doesn't self-match. Sentinel is
        // "orphan detector " + "must see EVERY agent".
        let needle: String = format!("{}{}", "orphan detector ", "must see EVERY agent");
        let hits = src.matches(needle.as_str()).count();
        assert_eq!(
            hits, 1,
            "expected exactly one occurrence of the list_inactive cascaded-visibility \
             comment sentinel ({needle:?}); found {hits}",
        );
    }
}

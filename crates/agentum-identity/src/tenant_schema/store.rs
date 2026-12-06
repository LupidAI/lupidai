//! Postgres-backed DAO for `agent_schemas`.
//!
//! Stores parsed per-agent identity schemas — the declarative dimension
//! model. The original migration
//! lives at `migrations/100_tenant_schemas.sql`; the rename + per-agent PK
//! lives at `migrations/134_rename_tenant_schemas_to_agent_schemas.sql`.
//!
//! Every downstream reader/writer (the parser, audit columns, SDK upload,
//! validate endpoint) goes via this DAO; nothing
//! else in the repo touches the `agent_schemas` table directly.
//!
//! ## House style (matches [`PgPolicyStore`])
//!
//! - Constructor returns [`Arc<Self>`] so callers don't manually wrap.
//! - Borrows an existing `sqlx::AnyPool` (no new pool).
//! - Raw `sqlx::query(...).bind(...)` — no compile-time macros.
//! - Crate-local [`AgentSchemaStoreError`] (`thiserror`) wraps `sqlx::Error`;
//!   `From<AgentSchemaStoreError> for AgentumError` lets handlers `?`-propagate.
//!
//! ## `AnyPool` row-mapping
//!
//! Under [`sqlx::AnyPool`]:
//! - `UUID` columns come back as `String` (parse via [`Uuid::parse_str`]).
//! - `JSONB` columns come back as `String` (parse via [`serde_json::from_str`]).
//! - `TIMESTAMPTZ` columns come back as `String` (parse via
//!   [`chrono::DateTime::parse_from_rfc3339`] / native Postgres format).
//!
//! `sqlx::types::Json<T>` is NOT usable here — its decode bound is
//! Postgres-specific.

use chrono::{DateTime, Utc};
use sqlx::AnyPool;
use sqlx::Row;
use std::sync::Arc;
use uuid::Uuid;

use agentum_core::AgentumError;

/// Errors returned by [`PgAgentSchemaStore`].
#[derive(Debug, thiserror::Error)]
pub enum AgentSchemaStoreError {
    #[error("db: {0}")]
    Db(#[from] sqlx::Error),
    #[error("json decode: {0}")]
    Json(#[from] serde_json::Error),
    #[error("uuid decode: {0}")]
    Uuid(#[from] uuid::Error),
    #[error("timestamp decode: {0}")]
    Timestamp(String),
    #[error("schema not found: tenant={tenant_id} agent={agent_id} version={version}")]
    NotFound {
        tenant_id: Uuid,
        agent_id: Uuid,
        version: i32,
    },
}

/// Deprecated alias for [`AgentSchemaStoreError`].
#[deprecated(note = "Renamed per PRE-S2-08; will be removed at S2-LAYER-D2")]
pub type TenantSchemaStoreError = AgentSchemaStoreError;

impl From<AgentSchemaStoreError> for AgentumError {
    fn from(err: AgentSchemaStoreError) -> Self {
        match err {
            AgentSchemaStoreError::Db(e) => AgentumError::Database(e),
            AgentSchemaStoreError::Json(e) => AgentumError::Serialization(e),
            AgentSchemaStoreError::Uuid(e) => AgentumError::Uuid(e),
            AgentSchemaStoreError::Timestamp(msg) => {
                AgentumError::Config(format!("agent_schemas timestamp: {msg}"))
            }
            AgentSchemaStoreError::NotFound {
                tenant_id,
                agent_id,
                version,
            } => AgentumError::NotFound(format!(
                "agent_schema: tenant={tenant_id} agent={agent_id} version={version}"
            )),
        }
    }
}

/// A row of [`agent_schemas`]. PK is `(tenant_id, agent_id, version)`.
/// `applied_at` / `retired_at` follow the lifecycle described on
/// [`PgAgentSchemaStore::promote`].
#[derive(Debug, Clone)]
pub struct StoredAgentSchema {
    pub tenant_id: Uuid,
    /// Per-agent key. Two agents in the same tenant may carry
    /// independent schemas.
    pub agent_id: Uuid,
    pub version: i32,
    pub definition: serde_json::Value,
    pub scoping_dimension: Option<String>,
    /// Nullable for now — a later change lands the FK + `NOT NULL`
    /// tightening once `agent_revisions` ships.
    pub manifest_revision_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub applied_at: Option<DateTime<Utc>>,
    pub retired_at: Option<DateTime<Utc>>,
}

/// Deprecated alias for [`StoredAgentSchema`].
#[deprecated(note = "Renamed per PRE-S2-08; will be removed at S2-LAYER-D2")]
pub type StoredTenantSchema = StoredAgentSchema;

/// Payload for [`PgAgentSchemaStore::insert`]. `applied_at` / `retired_at` /
/// `created_at` are set by the DB; `manifest_revision_id` stays `None`
/// until the revisions FK lands.
#[derive(Debug, Clone)]
pub struct NewAgentSchema {
    pub tenant_id: Uuid,
    pub agent_id: Uuid,
    pub version: i32,
    pub definition: serde_json::Value,
    pub scoping_dimension: Option<String>,
}

/// Deprecated alias for [`NewAgentSchema`].
#[deprecated(note = "Renamed per PRE-S2-08; will be removed at S2-LAYER-D2")]
pub type NewTenantSchema = NewAgentSchema;

/// Postgres-backed `agent_schemas` DAO. Construct via [`Self::new`];
/// the returned `Arc` is cheap to clone and is stored on `AppState`.
pub struct PgAgentSchemaStore {
    pool: AnyPool,
}

/// Deprecated alias for [`PgAgentSchemaStore`].
#[deprecated(note = "Renamed per PRE-S2-08; will be removed at S2-LAYER-D2")]
pub type PgTenantSchemaStore = PgAgentSchemaStore;

impl PgAgentSchemaStore {
    /// Wrap an existing [`AnyPool`]. The store does not own the pool —
    /// passing the same pool to multiple subsystems is the intended usage
    /// pattern (matches [`PgPolicyStore::new`]).
    pub fn new(pool: AnyPool) -> Arc<Self> {
        Arc::new(Self { pool })
    }

    /// Fetch the live (applied, not retired) schema for an `(tenant, agent)`
    /// pair, if any.
    ///
    /// "Live" means `applied_at IS NOT NULL AND retired_at IS NULL` —
    /// the partial unique index `agent_schemas_live_idx` enforces at most
    /// one such row per `(tenant_id, agent_id)`.
    pub async fn get_live(
        &self,
        tenant_id: Uuid,
        agent_id: Uuid,
    ) -> Result<Option<StoredAgentSchema>, AgentSchemaStoreError> {
        let row = sqlx::query(
            "SELECT tenant_id::text AS tenant_id, agent_id::text AS agent_id, version, definition::text AS definition, \
                    scoping_dimension, COALESCE(manifest_revision_id::text, '') AS manifest_revision_id, \
                    created_at::text AS created_at, COALESCE(applied_at::text, '') AS applied_at, \
                    COALESCE(retired_at::text, '') AS retired_at \
             FROM agent_schemas \
             WHERE tenant_id = $1::uuid \
               AND agent_id = $2::uuid \
               AND applied_at IS NOT NULL \
               AND retired_at IS NULL \
             LIMIT 1",
        )
        .bind(tenant_id.to_string())
        .bind(agent_id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| row_to_stored(&r)).transpose()
    }

    /// Fetch a specific `(tenant_id, agent_id, version)` row regardless of
    /// lifecycle state.
    pub async fn get_version(
        &self,
        tenant_id: Uuid,
        agent_id: Uuid,
        version: i32,
    ) -> Result<Option<StoredAgentSchema>, AgentSchemaStoreError> {
        let row = sqlx::query(
            "SELECT tenant_id::text AS tenant_id, agent_id::text AS agent_id, version, definition::text AS definition, \
                    scoping_dimension, COALESCE(manifest_revision_id::text, '') AS manifest_revision_id, \
                    created_at::text AS created_at, COALESCE(applied_at::text, '') AS applied_at, \
                    COALESCE(retired_at::text, '') AS retired_at \
             FROM agent_schemas \
             WHERE tenant_id = $1::uuid AND agent_id = $2::uuid AND version = $3",
        )
        .bind(tenant_id.to_string())
        .bind(agent_id.to_string())
        .bind(version)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| row_to_stored(&r)).transpose()
    }

    /// Live (applied, not retired) schemas across all `(tenant_id, agent_id)`
    /// pairs. Used by the ClickHouse schema-apply path and the
    /// scope-index populator. Ordered by `tenant_id, agent_id,
    /// version` for a deterministic application order.
    pub async fn list_all_live(&self) -> Result<Vec<StoredAgentSchema>, AgentSchemaStoreError> {
        let rows = sqlx::query(
            "SELECT tenant_id::text AS tenant_id, agent_id::text AS agent_id, version, definition::text AS definition, \
                    scoping_dimension, COALESCE(manifest_revision_id::text, '') AS manifest_revision_id, \
                    created_at::text AS created_at, COALESCE(applied_at::text, '') AS applied_at, \
                    COALESCE(retired_at::text, '') AS retired_at \
             FROM agent_schemas \
             WHERE applied_at IS NOT NULL \
               AND retired_at IS NULL \
             ORDER BY tenant_id, agent_id, version",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            out.push(row_to_stored(r)?);
        }
        Ok(out)
    }

    /// Live (applied, not retired) schemas for every agent in a single
    /// tenant. Used by the ClickHouse union-column resolver to enumerate
    /// the candidate column set for `audit_events`.
    pub async fn list_live_for_tenant(
        &self,
        tenant_id: Uuid,
    ) -> Result<Vec<StoredAgentSchema>, AgentSchemaStoreError> {
        let rows = sqlx::query(
            "SELECT tenant_id::text AS tenant_id, agent_id::text AS agent_id, version, definition::text AS definition, \
                    scoping_dimension, COALESCE(manifest_revision_id::text, '') AS manifest_revision_id, \
                    created_at::text AS created_at, COALESCE(applied_at::text, '') AS applied_at, \
                    COALESCE(retired_at::text, '') AS retired_at \
             FROM agent_schemas \
             WHERE tenant_id = $1::uuid \
               AND applied_at IS NOT NULL \
               AND retired_at IS NULL \
             ORDER BY agent_id, version",
        )
        .bind(tenant_id.to_string())
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            out.push(row_to_stored(r)?);
        }
        Ok(out)
    }

    /// List every schema row for an `(tenant, agent)` pair, newest-first
    /// by `created_at`, up to `limit`.
    pub async fn list_history(
        &self,
        tenant_id: Uuid,
        agent_id: Uuid,
        limit: i64,
    ) -> Result<Vec<StoredAgentSchema>, AgentSchemaStoreError> {
        let rows = sqlx::query(
            "SELECT tenant_id::text AS tenant_id, agent_id::text AS agent_id, version, definition::text AS definition, \
                    scoping_dimension, COALESCE(manifest_revision_id::text, '') AS manifest_revision_id, \
                    created_at::text AS created_at, COALESCE(applied_at::text, '') AS applied_at, \
                    COALESCE(retired_at::text, '') AS retired_at \
             FROM agent_schemas \
             WHERE tenant_id = $1::uuid AND agent_id = $2::uuid \
             ORDER BY created_at DESC \
             LIMIT $3",
        )
        .bind(tenant_id.to_string())
        .bind(agent_id.to_string())
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            out.push(row_to_stored(r)?);
        }
        Ok(out)
    }

    /// Append a new schema row. PK uniqueness on
    /// `(tenant_id, agent_id, version)` is enforced by Postgres — duplicate
    /// inserts surface as [`AgentSchemaStoreError::Db`] with SQLSTATE
    /// `23505`. The row lands with `applied_at = NULL` and `retired_at =
    /// NULL`; promote it via [`Self::promote`].
    pub async fn insert(
        &self,
        row: NewAgentSchema,
    ) -> Result<StoredAgentSchema, AgentSchemaStoreError> {
        let definition_text = serde_json::to_string(&row.definition)?;
        let scoping = row.scoping_dimension.clone();
        let inserted = sqlx::query(
            "INSERT INTO agent_schemas \
                 (tenant_id, agent_id, version, definition, scoping_dimension) \
             VALUES ($1::uuid, $2::uuid, $3, $4::jsonb, $5) \
             RETURNING tenant_id::text AS tenant_id, agent_id::text AS agent_id, version, definition::text AS definition, \
                       scoping_dimension, COALESCE(manifest_revision_id::text, '') AS manifest_revision_id, \
                       created_at::text AS created_at, COALESCE(applied_at::text, '') AS applied_at, \
                       COALESCE(retired_at::text, '') AS retired_at",
        )
        .bind(row.tenant_id.to_string())
        .bind(row.agent_id.to_string())
        .bind(row.version)
        .bind(definition_text)
        // sqlx::Any 0.7 mishandles Option<String> against Postgres TEXT
        // (sends binary metadata, server rejects). The house workaround is
        // the empty-string stand-in used elsewhere — but here
        // scoping_dimension is genuinely nullable in the schema, so we
        // must keep NULL semantics. Empirically `Option::as_deref()` is
        // the safest portable pattern under the AnyPool ABI.
        .bind(scoping.as_deref())
        .fetch_one(&self.pool)
        .await?;
        row_to_stored(&inserted)
    }

    /// Promote `(tenant_id, agent_id, version)` to live, atomically:
    ///
    /// 1. Set `applied_at = NOW()` on the target row (if `NULL`).
    /// 2. Set `retired_at = NOW()` on every prior live row for the same
    ///    `(tenant_id, agent_id)` pair.
    ///
    /// Wrapped in a single transaction so the partial unique index
    /// `agent_schemas_live_idx` never observes two live rows for one
    /// `(tenant, agent)`. Re-promoting an already-live version is a no-op
    /// (no rows changed) plus a `tracing::warn!`.
    ///
    /// Returns `NotFound` if the target version does not exist.
    pub async fn promote(
        &self,
        tenant_id: Uuid,
        agent_id: Uuid,
        version: i32,
    ) -> Result<(), AgentSchemaStoreError> {
        let tenant_str = tenant_id.to_string();
        let agent_str = agent_id.to_string();
        let mut tx = self.pool.begin().await?;

        // Fetch the target row's current applied_at to detect the no-op case.
        let target = sqlx::query(
            "SELECT applied_at FROM agent_schemas \
             WHERE tenant_id = $1::uuid AND agent_id = $2::uuid AND version = $3 \
             FOR UPDATE",
        )
        .bind(&tenant_str)
        .bind(&agent_str)
        .bind(version)
        .fetch_optional(&mut *tx)
        .await?;

        let target = match target {
            Some(r) => r,
            None => {
                tx.rollback().await?;
                return Err(AgentSchemaStoreError::NotFound {
                    tenant_id,
                    agent_id,
                    version,
                });
            }
        };
        let already_applied: Option<String> = target.try_get("applied_at").ok();
        if already_applied.is_some() {
            tracing::warn!(
                tenant_id = %tenant_id,
                agent_id = %agent_id,
                version,
                "agent_schema promote: version is already live, no-op"
            );
            tx.commit().await?;
            return Ok(());
        }

        // Retire all currently-live rows for this (tenant, agent). Done
        // first so there's never an interleaving where two rows are
        // simultaneously live.
        sqlx::query(
            "UPDATE agent_schemas \
             SET retired_at = NOW() \
             WHERE tenant_id = $1::uuid \
               AND agent_id = $2::uuid \
               AND applied_at IS NOT NULL \
               AND retired_at IS NULL",
        )
        .bind(&tenant_str)
        .bind(&agent_str)
        .execute(&mut *tx)
        .await?;

        // Mark the target as live.
        sqlx::query(
            "UPDATE agent_schemas \
             SET applied_at = NOW() \
             WHERE tenant_id = $1::uuid AND agent_id = $2::uuid AND version = $3",
        )
        .bind(&tenant_str)
        .bind(&agent_str)
        .bind(version)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }
}

/// Map an `AnyRow` to [`StoredAgentSchema`]. Under `sqlx::Any`, UUID /
/// JSONB / TIMESTAMPTZ all decode as `String`; we parse here.
fn row_to_stored(row: &sqlx::any::AnyRow) -> Result<StoredAgentSchema, AgentSchemaStoreError> {
    let tenant_id_s: String = row.try_get("tenant_id")?;
    let tenant_id = Uuid::parse_str(&tenant_id_s)?;
    let agent_id_s: String = row.try_get("agent_id")?;
    let agent_id = Uuid::parse_str(&agent_id_s)?;
    let version: i32 = row.try_get("version")?;
    let definition_text: String = row.try_get("definition")?;
    let definition: serde_json::Value = serde_json::from_str(&definition_text)?;
    let scoping_dimension: Option<String> = row.try_get("scoping_dimension").ok();
    // SQL emits `COALESCE(manifest_revision_id::text, '')` so the column
    // is always non-NULL TEXT (sqlx::Any cannot decode SQL NULL into
    // Option<String> reliably). Empty string means the underlying column
    // was NULL.
    let manifest_revision_id = match row.try_get::<String, _>("manifest_revision_id") {
        Ok(s) if s.is_empty() => None,
        Ok(s) => Some(Uuid::parse_str(&s)?),
        Err(_) => None,
    };
    let created_at = parse_dt_required(row, "created_at")?;
    let applied_at = parse_dt_optional(row, "applied_at")?;
    let retired_at = parse_dt_optional(row, "retired_at")?;
    Ok(StoredAgentSchema {
        tenant_id,
        agent_id,
        version,
        definition,
        scoping_dimension,
        manifest_revision_id,
        created_at,
        applied_at,
        retired_at,
    })
}

/// Parse a required `TIMESTAMPTZ` column (typed as `String` under
/// `AnyPool`). Postgres native rendering is space-separated
/// `YYYY-MM-DD HH:MM:SS.us+00`; some drivers emit RFC 3339. Try both,
/// mirroring `agentum-authn::session::parse_dt`.
fn parse_dt_required(
    row: &sqlx::any::AnyRow,
    col: &str,
) -> Result<DateTime<Utc>, AgentSchemaStoreError> {
    let s: String = row.try_get(col)?;
    parse_dt_str(&s)
        .ok_or_else(|| AgentSchemaStoreError::Timestamp(format!("{col}: {s:?} unparseable")))
}

fn parse_dt_optional(
    row: &sqlx::any::AnyRow,
    col: &str,
) -> Result<Option<DateTime<Utc>>, AgentSchemaStoreError> {
    // SQL emits `COALESCE(col::text, '')`; empty string represents NULL.
    match row.try_get::<String, _>(col) {
        Ok(s) if s.is_empty() => Ok(None),
        Ok(s) => Ok(Some(parse_dt_str(&s).ok_or_else(|| {
            AgentSchemaStoreError::Timestamp(format!("{col}: {s:?} unparseable"))
        })?)),
        Err(_) => Ok(None),
    }
}

fn parse_dt_str(s: &str) -> Option<DateTime<Utc>> {
    if let Ok(d) = chrono::DateTime::parse_from_rfc3339(s) {
        return Some(d.with_timezone(&Utc));
    }
    for fmt in &["%Y-%m-%d %H:%M:%S%.f%#z", "%Y-%m-%d %H:%M:%S%#z"] {
        if let Ok(d) = chrono::DateTime::parse_from_str(s, fmt) {
            return Some(d.with_timezone(&Utc));
        }
    }
    None
}

//! Postgres-backed DAO for `scope_index` (per-agent PK).
//!
//! Stores the searchable directory of known scope-dimension values per
//! `(tenant, agent)` — the read-side companion to `agent_schemas`. When an
//! operator opens an embed UI scope dropdown ("show me known
//! `account_id` values"), the BFF queries this table, not ClickHouse.
//! Rows are maintained asynchronously by
//! [`crate::scope_index::populator::ScopeIndexPopulator`] (60 s tokio
//! interval) so per-event Postgres writes never block the audit ingest
//! hot path.
//!
//! ## Per-agent storage, tenant-aggregate read surface
//!
//! The `scope_index` PK is `(tenant_id, agent_id, scope_dimension,
//! scope_value)` as of migration 134. **Public list/metadata/archive
//! methods stay tenant-keyed** because the embed-UI scope dropdown is
//! operator-side and doesn't know agent context; aggregation across
//! agents is performed inside the query (`SUM(event_count)`,
//! `MAX(last_seen_at)`). The populator writes per-`(tenant, agent)`.
//!
//! Migration: `migrations/101_scope_index.sql` (original),
//! `migrations/134_rename_tenant_schemas_to_agent_schemas.sql` (per-agent split).
//!
//! ## House style (matches [`crate::tenant_schema::store::PgAgentSchemaStore`])
//!
//! - Constructor returns [`Arc<Self>`].
//! - Borrows an existing `sqlx::AnyPool`.
//! - Raw `sqlx::query(...).bind(...)` — no compile-time macros.
//! - Crate-local [`ScopeIndexStoreError`] (`thiserror`) wraps `sqlx::Error`;
//!   `From<ScopeIndexStoreError> for AgentumError` lets handlers `?`-propagate.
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

use crate::tenant_schema::store::AgentSchemaStoreError;

/// Errors returned by [`PgScopeIndexStore`].
#[derive(Debug, thiserror::Error)]
pub enum ScopeIndexStoreError {
    #[error("db: {0}")]
    Db(#[from] sqlx::Error),
    #[error("json decode: {0}")]
    Json(#[from] serde_json::Error),
    #[error("uuid parse: {0}")]
    Uuid(#[from] uuid::Error),
    #[error("timestamp parse: {0}")]
    Timestamp(String),
    /// Opaque error from the audit-side `ScopeAuditQuery` impl. The
    /// populator tick calls `distinct_scope_values` and surfaces the
    /// backend's error string here so the `agentum-identity` crate does
    /// not need a hard dep on `agentum-audit` (the trait lives here to
    /// break the cycle).
    #[error("audit: {0}")]
    Audit(String),
    /// Schema-store errors lifted into the populator's error type, so
    /// `tick()` can call `self.schema_store.list_all_live().await?`.
    #[error("schema: {0}")]
    Schema(String),
}

impl From<AgentSchemaStoreError> for ScopeIndexStoreError {
    fn from(err: AgentSchemaStoreError) -> Self {
        ScopeIndexStoreError::Schema(err.to_string())
    }
}

impl From<ScopeIndexStoreError> for AgentumError {
    fn from(err: ScopeIndexStoreError) -> Self {
        match err {
            ScopeIndexStoreError::Db(e) => AgentumError::Database(e),
            ScopeIndexStoreError::Json(e) => AgentumError::Serialization(e),
            ScopeIndexStoreError::Uuid(e) => AgentumError::Uuid(e),
            ScopeIndexStoreError::Timestamp(msg) => {
                AgentumError::Config(format!("scope_index timestamp: {msg}"))
            }
            ScopeIndexStoreError::Audit(msg) => {
                AgentumError::AuditQuery(format!("scope_index audit: {msg}"))
            }
            ScopeIndexStoreError::Schema(msg) => {
                AgentumError::Config(format!("scope_index schema: {msg}"))
            }
        }
    }
}

/// A row of `scope_index` as surfaced by the tenant-aggregate `list()`
/// API. `event_count` and `last_seen_at` are aggregated across all agents
/// in the tenant that have observed the same `(scope_dimension,
/// scope_value)` pair; `metadata` is the JSONB from any row (operator
/// metadata is set per-(tenant, dim, value), so it's consistent across
/// agents).
#[derive(Debug, Clone)]
pub struct ScopeRow {
    pub tenant_id: Uuid,
    pub scope_dimension: String,
    pub scope_value: String,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub event_count: i64,
    pub metadata: serde_json::Value,
    pub archived_at: Option<DateTime<Utc>>,
}

/// Payload for [`PgScopeIndexStore::upsert_batch`]. Carries `agent_id`
/// because the underlying PK is `(tenant_id, agent_id, scope_dimension,
/// scope_value)`. `event_count_delta` accumulates
/// (`scope_index.event_count + EXCLUDED.event_count`); `last_seen_at`
/// overwrites.
#[derive(Debug, Clone)]
pub struct UpsertScope {
    pub tenant_id: Uuid,
    /// Per-agent key.
    pub agent_id: Uuid,
    pub scope_dimension: String,
    pub scope_value: String,
    pub last_seen_at: DateTime<Utc>,
    pub event_count_delta: i64,
}

/// Postgres-backed `scope_index` DAO. Construct via [`Self::new`]; the
/// returned `Arc` is cheap to clone and is stored on `AppState`.
pub struct PgScopeIndexStore {
    pool: AnyPool,
}

impl PgScopeIndexStore {
    /// Wrap an existing [`AnyPool`]. The store does not own the pool —
    /// matches the [`crate::tenant_schema::store::PgAgentSchemaStore::new`]
    /// precedent.
    pub fn new(pool: AnyPool) -> Arc<Self> {
        Arc::new(Self { pool })
    }

    /// Paginated list of scope values for `(tenant, dim)`, newest-first by
    /// `last_seen_at`. Aggregates across all agents in the tenant — sums
    /// `event_count`, takes the latest `last_seen_at` and earliest
    /// `first_seen_at`. `search` is a case-insensitive prefix match on
    /// `scope_value` (`ILIKE $N || '%'`). `after` is a keyset cursor of
    /// `(scope_value, last_seen_at)` from the previous page; pass `None`
    /// for the first page. Archived rows are excluded — a row is
    /// considered archived only if *every* agent's row for that
    /// `(scope_dimension, scope_value)` is archived (`BOOL_AND(archived_at
    /// IS NOT NULL)`); a live row in any one agent keeps the value
    /// visible.
    pub async fn list(
        &self,
        tenant: Uuid,
        dim: &str,
        search: Option<&str>,
        limit: i64,
        after: Option<(String, DateTime<Utc>)>,
    ) -> Result<Vec<ScopeRow>, ScopeIndexStoreError> {
        // Build the query dynamically so the bind count matches the
        // optional cursor / search filters.
        let mut sql = String::from(
            "SELECT tenant_id::text AS tenant_id, scope_dimension, scope_value, \
                    MIN(first_seen_at)::text AS first_seen_at, \
                    MAX(last_seen_at)::text AS last_seen_at, \
                    SUM(event_count)::bigint AS event_count, \
                    -- Pick any metadata (operator sets per-(tenant,dim,value); we
                    -- mirror that in the metadata-write methods below).
                    (ARRAY_AGG(metadata::text))[1] AS metadata, \
                    '' AS archived_at \
             FROM scope_index \
             WHERE tenant_id = $1::uuid \
               AND scope_dimension = $2 \
               AND archived_at IS NULL",
        );

        let mut next_param: usize = 3;
        let search_param: Option<usize> = if search.is_some() {
            let p = next_param;
            next_param += 1;
            sql.push_str(&format!(" AND scope_value ILIKE ${p} || '%'"));
            Some(p)
        } else {
            None
        };

        sql.push_str(" GROUP BY tenant_id, scope_dimension, scope_value");

        // Keyset cursor uses the aggregated MAX(last_seen_at). The HAVING
        // clause filters the aggregated rows by the cursor; ordering is
        // identical to the non-aggregated form: `last_seen_at DESC,
        // scope_value ASC`.
        let cursor_params: Option<(usize, usize, usize)> = if after.is_some() {
            let p_lsa1 = next_param;
            let p_lsa2 = next_param + 1;
            let p_sv = next_param + 2;
            next_param += 3;
            sql.push_str(&format!(
                " HAVING (MAX(last_seen_at) < ${p_lsa1} \
                          OR (MAX(last_seen_at) = ${p_lsa2} AND scope_value > ${p_sv}))"
            ));
            Some((p_lsa1, p_lsa2, p_sv))
        } else {
            None
        };

        let p_limit = next_param;
        sql.push_str(&format!(
            " ORDER BY MAX(last_seen_at) DESC, scope_value ASC LIMIT ${p_limit}"
        ));

        let mut q = sqlx::query(&sql)
            .bind(tenant.to_string())
            .bind(dim.to_string());
        if search_param.is_some() {
            q = q.bind(search.unwrap_or("").to_string());
        }
        if cursor_params.is_some() {
            let (sv_cur, lsa_cur) = after
                .as_ref()
                .map(|(sv, lsa)| (sv.clone(), lsa.to_rfc3339()))
                .unwrap_or_default();
            q = q.bind(lsa_cur.clone()).bind(lsa_cur).bind(sv_cur);
        }
        q = q.bind(limit);

        let rows = q.fetch_all(&self.pool).await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            out.push(row_to_scope_aggregated(r)?);
        }
        Ok(out)
    }

    /// Per-agent variant of [`Self::list`].
    /// Returns scope values for a single `(tenant, agent, dim)` triple;
    /// no aggregation. Newest-first by `last_seen_at`. `search` is a
    /// case-insensitive prefix match (matches the tenant variant). The
    /// per-agent PK lets us read the row directly without `GROUP BY`,
    /// and `archived_at` is surfaced verbatim (the populator only ever
    /// sets it on the per-agent row, so the tenant variant's
    /// `BOOL_AND(archived IS NOT NULL)` aggregation does not apply).
    pub async fn list_for_agent(
        &self,
        tenant: Uuid,
        agent: Uuid,
        dim: &str,
        search: Option<&str>,
        limit: i64,
    ) -> Result<Vec<ScopeRow>, ScopeIndexStoreError> {
        let mut sql = String::from(
            "SELECT tenant_id::text AS tenant_id, scope_dimension, scope_value, \
                    first_seen_at::text AS first_seen_at, \
                    last_seen_at::text  AS last_seen_at, \
                    event_count, \
                    metadata::text AS metadata, \
                    '' AS archived_at \
             FROM scope_index \
             WHERE tenant_id = $1::uuid \
               AND agent_id  = $2::uuid \
               AND scope_dimension = $3 \
               AND archived_at IS NULL",
        );

        let has_search = search.is_some();
        if has_search {
            sql.push_str(" AND scope_value ILIKE $4 || '%'");
        }
        let limit_param = if has_search { 5 } else { 4 };
        sql.push_str(&format!(
            " ORDER BY last_seen_at DESC, scope_value ASC LIMIT ${limit_param}"
        ));

        let mut q = sqlx::query(&sql)
            .bind(tenant.to_string())
            .bind(agent.to_string())
            .bind(dim.to_string());
        if has_search {
            q = q.bind(search.unwrap_or("").to_string());
        }
        q = q.bind(limit);

        let rows = q.fetch_all(&self.pool).await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            out.push(row_to_scope_aggregated(r)?);
        }
        Ok(out)
    }

    /// Upsert one row per [`UpsertScope`]. `last_seen_at` overwrites;
    /// `event_count` accumulates via `+ EXCLUDED.event_count`. The PK is
    /// `(tenant_id, agent_id, scope_dimension, scope_value)` per migration
    /// 134.
    ///
    /// Per-row loop wrapped in a single `pool.begin()` … `commit()`
    /// transaction so the populator never leaves a partial batch on
    /// process death (open question #5, resolved yes).
    ///
    /// Returns the number of rows touched.
    pub async fn upsert_batch(
        &self,
        rows: Vec<UpsertScope>,
    ) -> Result<usize, ScopeIndexStoreError> {
        if rows.is_empty() {
            return Ok(0);
        }
        let mut tx = self.pool.begin().await?;
        let mut touched = 0usize;
        for r in &rows {
            sqlx::query(
                "INSERT INTO scope_index \
                     (tenant_id, agent_id, scope_dimension, scope_value, last_seen_at, event_count) \
                 VALUES ($1::uuid, $2::uuid, $3, $4, $5::timestamptz, $6) \
                 ON CONFLICT (tenant_id, agent_id, scope_dimension, scope_value) \
                 DO UPDATE SET \
                   last_seen_at = EXCLUDED.last_seen_at, \
                   event_count  = scope_index.event_count + EXCLUDED.event_count",
            )
            .bind(r.tenant_id.to_string())
            .bind(r.agent_id.to_string())
            .bind(r.scope_dimension.clone())
            .bind(r.scope_value.clone())
            .bind(r.last_seen_at.to_rfc3339())
            .bind(r.event_count_delta)
            .execute(&mut *tx)
            .await?;
            touched += 1;
        }
        tx.commit().await?;
        Ok(touched)
    }

    /// Replace the JSONB `metadata` column for every agent's row at
    /// `(tenant, dim, value)`. Customer-attached fields (display_name,
    /// owner_email, etc.) are per-`(tenant, dim, value)` semantically;
    /// the per-agent PK is an implementation detail of the populator. If
    /// no rows exist yet for any agent, we insert a placeholder row keyed
    /// by the nil UUID so operators can attach metadata before any agent
    /// has observed events for the value.
    pub async fn set_metadata(
        &self,
        tenant: Uuid,
        dim: &str,
        value: &str,
        metadata: serde_json::Value,
    ) -> Result<(), ScopeIndexStoreError> {
        let metadata_text = serde_json::to_string(&metadata)?;
        let updated = sqlx::query(
            "UPDATE scope_index \
             SET metadata = $4::jsonb \
             WHERE tenant_id = $1::uuid \
               AND scope_dimension = $2 \
               AND scope_value = $3",
        )
        .bind(tenant.to_string())
        .bind(dim.to_string())
        .bind(value.to_string())
        .bind(&metadata_text)
        .execute(&self.pool)
        .await?;
        if updated.rows_affected() == 0 {
            // No agent has seen this value yet — insert a placeholder
            // keyed by the nil UUID so the operator's metadata sticks.
            sqlx::query(
                "INSERT INTO scope_index \
                     (tenant_id, agent_id, scope_dimension, scope_value, metadata) \
                 VALUES ($1::uuid, $2::uuid, $3, $4, $5::jsonb) \
                 ON CONFLICT (tenant_id, agent_id, scope_dimension, scope_value) \
                 DO UPDATE SET metadata = EXCLUDED.metadata",
            )
            .bind(tenant.to_string())
            .bind(Uuid::nil().to_string())
            .bind(dim.to_string())
            .bind(value.to_string())
            .bind(metadata_text)
            .execute(&self.pool)
            .await?;
        }
        Ok(())
    }

    /// Partial-update JSONB `metadata` — top-level keys in `patch`
    /// overwrite, keys absent from `patch` are preserved (Postgres `||`
    /// JSONB operator, shallow merge, right-hand wins). Inserts a
    /// placeholder row keyed by the nil UUID if `(tenant, dim, value)`
    /// does not exist for any agent.
    pub async fn merge_metadata(
        &self,
        tenant: Uuid,
        dim: &str,
        value: &str,
        patch: serde_json::Value,
    ) -> Result<(), ScopeIndexStoreError> {
        let patch_text = serde_json::to_string(&patch)?;
        let updated = sqlx::query(
            "UPDATE scope_index \
             SET metadata = metadata || $4::jsonb \
             WHERE tenant_id = $1::uuid \
               AND scope_dimension = $2 \
               AND scope_value = $3",
        )
        .bind(tenant.to_string())
        .bind(dim.to_string())
        .bind(value.to_string())
        .bind(&patch_text)
        .execute(&self.pool)
        .await?;
        if updated.rows_affected() == 0 {
            sqlx::query(
                "INSERT INTO scope_index \
                     (tenant_id, agent_id, scope_dimension, scope_value, metadata) \
                 VALUES ($1::uuid, $2::uuid, $3, $4, $5::jsonb) \
                 ON CONFLICT (tenant_id, agent_id, scope_dimension, scope_value) \
                 DO UPDATE SET metadata = scope_index.metadata || EXCLUDED.metadata",
            )
            .bind(tenant.to_string())
            .bind(Uuid::nil().to_string())
            .bind(dim.to_string())
            .bind(value.to_string())
            .bind(patch_text)
            .execute(&self.pool)
            .await?;
        }
        Ok(())
    }

    /// Set `archived_at = NOW()` for every agent's row at `(tenant, dim,
    /// value)`. List/search results exclude rows where `archived_at IS
    /// NOT NULL` (the tenant-aggregate `list()` short-circuits on the
    /// row-level `WHERE archived_at IS NULL`). Idempotent — archiving an
    /// already-archived row leaves `archived_at` unchanged (the partial
    /// UPDATE `WHERE archived_at IS NULL` short-circuits).
    pub async fn archive(
        &self,
        tenant: Uuid,
        dim: &str,
        value: &str,
    ) -> Result<(), ScopeIndexStoreError> {
        sqlx::query(
            "UPDATE scope_index \
             SET archived_at = NOW() \
             WHERE tenant_id = $1::uuid \
               AND scope_dimension = $2 \
               AND scope_value = $3 \
               AND archived_at IS NULL",
        )
        .bind(tenant.to_string())
        .bind(dim.to_string())
        .bind(value.to_string())
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

/// Map an aggregated row (output of `GROUP BY tenant_id, scope_dimension,
/// scope_value`) to [`ScopeRow`]. Under `sqlx::Any`, UUID / JSONB /
/// TIMESTAMPTZ all decode as `String`; we parse here.
fn row_to_scope_aggregated(row: &sqlx::any::AnyRow) -> Result<ScopeRow, ScopeIndexStoreError> {
    let tenant_id_s: String = row.try_get("tenant_id")?;
    let tenant_id = Uuid::parse_str(&tenant_id_s)?;
    let scope_dimension: String = row.try_get("scope_dimension")?;
    let scope_value: String = row.try_get("scope_value")?;
    let first_seen_at = parse_dt_required(row, "first_seen_at")?;
    let last_seen_at = parse_dt_required(row, "last_seen_at")?;
    let event_count: i64 = row.try_get("event_count")?;
    let metadata_text: String = row.try_get("metadata")?;
    let metadata: serde_json::Value = if metadata_text.is_empty() {
        serde_json::json!({})
    } else {
        serde_json::from_str(&metadata_text)?
    };
    // Aggregated `list()` only returns live rows; archived_at is always
    // NULL in the result (the WHERE filter excludes archived rows).
    let archived_at = None;
    Ok(ScopeRow {
        tenant_id,
        scope_dimension,
        scope_value,
        first_seen_at,
        last_seen_at,
        event_count,
        metadata,
        archived_at,
    })
}

/// Parse a required `TIMESTAMPTZ` column (typed as `String` under
/// `AnyPool`). Postgres native rendering is space-separated
/// `YYYY-MM-DD HH:MM:SS.us+00`; some drivers emit RFC 3339. Try both,
/// mirroring [`crate::tenant_schema::store`] and
/// `agentum-authn::session::parse_dt`.
fn parse_dt_required(
    row: &sqlx::any::AnyRow,
    col: &str,
) -> Result<DateTime<Utc>, ScopeIndexStoreError> {
    let s: String = row.try_get(col)?;
    parse_dt_str(&s)
        .ok_or_else(|| ScopeIndexStoreError::Timestamp(format!("{col}: {s:?} unparseable")))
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

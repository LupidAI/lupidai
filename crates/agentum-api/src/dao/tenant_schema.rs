//! Transactional install DAO for `agent_schemas`.
//!
//! Methods take `&mut sqlx::Transaction<'_, sqlx::Any>` so the handler can
//! sequence the (a) version-allocate, (b) insert-on-conflict, (c)
//! mark-applied, (d) retire-previous steps inside a single Postgres
//! transaction — and crucially run the ClickHouse `ALTER TABLE`
//! between (c) and the tx `commit()`. The ordering is documented at the
//! handler in [`crate::routes::schema`].
//!
//! The PK is `(tenant_id, agent_id, version)` as of
//! `migrations/134_rename_tenant_schemas_to_agent_schemas.sql`; every
//! method here takes both `tenant_id` AND `agent_id`.
//!
//! This DAO is intentionally crate-local (not on [`AppState`] as a trait
//! object). The single-statement reads/writes used by other callers
//! remain on `agentum_identity::PgAgentSchemaStore`.

use chrono::{DateTime, Utc};
use serde_json::Value;
// sha2::Sha256 removed (G14) — Rust-side hashing diverged from Postgres's
// `digest(jsonb::text, 'sha256')` representation. Lookup now defers to PG.
use sqlx::{Any, AnyPool, Row, Transaction};
use std::sync::Arc;
use uuid::Uuid;

/// Row of `agent_schemas` as read or written by this DAO. Mirrors
/// `agentum_identity::StoredAgentSchema` but is kept crate-local so
/// the DAO can evolve without coupling the identity crate's public
/// surface to handler-only fields.
#[derive(Debug, Clone)]
pub struct AgentSchemaRow {
    pub tenant_id: Uuid,
    pub agent_id: Uuid,
    pub version: i32,
    pub definition: Value,
    pub scoping_dimension: Option<String>,
    pub manifest_revision_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub applied_at: Option<DateTime<Utc>>,
    pub retired_at: Option<DateTime<Utc>>,
}

/// Deprecated alias for [`AgentSchemaRow`].
#[deprecated(note = "Renamed per PRE-S2-08; will be removed at S2-LAYER-D2")]
pub type TenantSchemaRow = AgentSchemaRow;

/// Payload for [`PgAgentSchemaDao::insert`]. `applied_at`, `retired_at`,
/// `created_at` are set by Postgres; the dedupe `definition_hash` column
/// is `GENERATED ALWAYS AS (digest(definition::text, 'sha256'))` — see
/// `migrations/102_tenant_schemas_dedupe_idx.sql` (re-keyed on
/// `(tenant_id, agent_id, definition_hash)` by migration 134).
#[derive(Debug, Clone)]
pub struct NewAgentSchemaRow {
    pub tenant_id: Uuid,
    pub agent_id: Uuid,
    pub version: i32,
    pub definition: Value,
    pub scoping_dimension: Option<String>,
    pub manifest_revision_id: Option<Uuid>,
}

/// Deprecated alias for [`NewAgentSchemaRow`].
#[deprecated(note = "Renamed per PRE-S2-08; will be removed at S2-LAYER-D2")]
pub type NewTenantSchemaRow = NewAgentSchemaRow;

/// Result of [`PgAgentSchemaDao::insert`].
///
/// `DuplicateExisting` signals an idempotent re-install — same
/// `(tenant_id, agent_id, definition_hash)` already present. Handler
/// responds with 200 (not 201) and rolls back the surrounding tx.
#[derive(Debug, Clone)]
pub enum InsertOutcome {
    Inserted(AgentSchemaRow),
    DuplicateExisting(AgentSchemaRow),
}

/// Postgres-backed transactional DAO for `agent_schemas`.
///
/// House style mirrors [`agentum_identity::PgAgentSchemaStore`]:
/// constructor returns [`Arc<Self>`]; the pool is borrowed (never
/// owned); raw `sqlx::query(...).bind(...)` is used because the
/// workspace pool is `sqlx::AnyPool` (compile-time macros aren't
/// usable through `Any`).
pub struct PgAgentSchemaDao {
    pool: AnyPool,
}

/// Deprecated alias for [`PgAgentSchemaDao`].
#[deprecated(note = "Renamed per PRE-S2-08; will be removed at S2-LAYER-D2")]
pub type PgTenantSchemaDao = PgAgentSchemaDao;

impl PgAgentSchemaDao {
    /// Wrap an existing [`AnyPool`].
    pub fn new(pool: AnyPool) -> Arc<Self> {
        Arc::new(Self { pool })
    }

    /// Borrow the underlying pool. Handlers use this to `begin()` the
    /// outer transaction the DAO methods then thread through.
    pub fn pool(&self) -> &AnyPool {
        &self.pool
    }

    /// Fetch the currently-live (applied, not retired) schema for a
    /// `(tenant, agent)` pair. Non-transactional read — used by the
    /// install handler before opening the write tx to populate the
    /// response's `previous_version` field.
    pub async fn get_live(
        &self,
        tenant_id: Uuid,
        agent_id: Uuid,
    ) -> Result<Option<AgentSchemaRow>, sqlx::Error> {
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
        row.map(row_to_schema).transpose()
    }

    /// POLR-5 PART B: fetch the schema row stamped with a given
    /// `manifest_revision_id`. The console-edit replay (`replay_console_edit`
    /// for the `IdentitySchema` class) persists the raw definition as an
    /// UNAPPLIED draft row at propose time, stamped with the revision id, and
    /// reads it back here at apply time to install it via the shared path.
    ///
    /// Returns the most recently-created matching row (`ORDER BY version
    /// DESC`) so a re-apply that already promoted the draft to live still
    /// resolves the correct definition. Non-transactional read.
    pub async fn get_by_manifest_revision_id(
        &self,
        tenant_id: Uuid,
        agent_id: Uuid,
        manifest_revision_id: Uuid,
    ) -> Result<Option<AgentSchemaRow>, sqlx::Error> {
        let row = sqlx::query(
            "SELECT tenant_id::text AS tenant_id, agent_id::text AS agent_id, version, definition::text AS definition, \
                    scoping_dimension, COALESCE(manifest_revision_id::text, '') AS manifest_revision_id, \
                    created_at::text AS created_at, COALESCE(applied_at::text, '') AS applied_at, \
                    COALESCE(retired_at::text, '') AS retired_at \
             FROM agent_schemas \
             WHERE tenant_id = $1::uuid \
               AND agent_id = $2::uuid \
               AND manifest_revision_id = $3::uuid \
             ORDER BY version DESC \
             LIMIT 1",
        )
        .bind(tenant_id.to_string())
        .bind(agent_id.to_string())
        .bind(manifest_revision_id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(row_to_schema).transpose()
    }

    /// POLR-5 PART B: persist an UNAPPLIED draft `agent_schemas` row at
    /// propose time so the queued console-edit apply can read the raw
    /// definition back (it is deliberately omitted from the diff envelope for
    /// security). The row is stamped with `manifest_revision_id` and left
    /// with `applied_at IS NULL` so it does NOT enter the live partial index
    /// (`agent_schemas_live_idx WHERE retired_at IS NULL AND applied_at IS NOT
    /// NULL`). The apply-time install path promotes it in place.
    ///
    /// Idempotent on the dedupe index `(tenant_id, agent_id, definition_hash)`:
    /// `ON CONFLICT DO NOTHING` so a re-propose of the same definition does
    /// not error. Returns the version allocated to the draft (or the existing
    /// row's version on conflict).
    pub async fn insert_draft(
        &self,
        tenant_id: Uuid,
        agent_id: Uuid,
        definition: &Value,
        scoping_dimension: Option<&str>,
        manifest_revision_id: Uuid,
    ) -> Result<i32, sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1)::bigint)")
            .bind(agent_id.to_string())
            .execute(&mut *tx)
            .await?;
        let version = self.next_version(tenant_id, agent_id, &mut tx).await?;
        let new_row = NewAgentSchemaRow {
            tenant_id,
            agent_id,
            version,
            definition: definition.clone(),
            scoping_dimension: scoping_dimension.map(str::to_string),
            manifest_revision_id: Some(manifest_revision_id),
        };
        let outcome = self.insert(new_row, &mut tx).await?;
        tx.commit().await?;
        Ok(match outcome {
            InsertOutcome::Inserted(r) | InsertOutcome::DuplicateExisting(r) => r.version,
        })
    }

    /// Allocate the next monotonic version for an `(tenant, agent)` pair.
    /// Serialisation across concurrent installers is provided by the
    /// `(tenant_id, agent_id)`-scoped advisory lock taken at the top of
    /// `install_schema` — this method runs inside that lock window, so a
    /// plain aggregate read suffices.
    pub async fn next_version(
        &self,
        tenant_id: Uuid,
        agent_id: Uuid,
        tx: &mut Transaction<'_, Any>,
    ) -> Result<i32, sqlx::Error> {
        let next: i32 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(version), 0) + 1 \
             FROM agent_schemas \
             WHERE tenant_id = $1::uuid AND agent_id = $2::uuid",
        )
        .bind(tenant_id.to_string())
        .bind(agent_id.to_string())
        .fetch_one(&mut **tx)
        .await?;
        Ok(next)
    }

    /// Insert a candidate row with `ON CONFLICT (tenant_id, agent_id,
    /// definition_hash) DO NOTHING RETURNING *`. The dedupe column is a
    /// STORED generated `digest(definition::text, 'sha256')` — see the
    /// migration.
    pub async fn insert(
        &self,
        row: NewAgentSchemaRow,
        tx: &mut Transaction<'_, Any>,
    ) -> Result<InsertOutcome, sqlx::Error> {
        let tenant_str = row.tenant_id.to_string();
        let agent_str = row.agent_id.to_string();
        let definition_text =
            serde_json::to_string(&row.definition).map_err(|e| sqlx::Error::Decode(Box::new(e)))?;
        let scoping = row.scoping_dimension.clone();
        let manifest_rev_str = row.manifest_revision_id.map(|u| u.to_string());

        // `manifest_revision_id` is nullable. Under sqlx::Any 0.7, binding a
        // bare `Option<&str>::None` to a parameter that the SQL casts to
        // `uuid` triggers "cannot cast type integer to uuid" because Any
        // resolves the None branch's inferred type to INTEGER. Workaround:
        // always bind a `&str` (`""` for absent) and use `NULLIF($N, '')::uuid`
        // in SQL so the cast happens on a known TEXT path and resolves to
        // `NULL` cleanly when the value is empty.
        let manifest_rev_param: &str = manifest_rev_str.as_deref().unwrap_or("");
        let inserted = sqlx::query(
            "INSERT INTO agent_schemas \
                 (tenant_id, agent_id, version, definition, scoping_dimension, manifest_revision_id) \
             VALUES ($1::uuid, $2::uuid, $3, $4::jsonb, NULLIF($5, '')::text, NULLIF($6, '')::uuid) \
             ON CONFLICT (tenant_id, agent_id, definition_hash) DO NOTHING \
             RETURNING tenant_id::text AS tenant_id, agent_id::text AS agent_id, version, definition::text AS definition, \
                       scoping_dimension, COALESCE(manifest_revision_id::text, '') AS manifest_revision_id, \
                       created_at::text AS created_at, COALESCE(applied_at::text, '') AS applied_at, \
                       COALESCE(retired_at::text, '') AS retired_at",
        )
        .bind(&tenant_str)
        .bind(&agent_str)
        .bind(row.version)
        .bind(&definition_text)
        .bind(scoping.as_deref().unwrap_or(""))
        .bind(manifest_rev_param)
        .fetch_optional(&mut **tx)
        .await?;

        if let Some(r) = inserted {
            return Ok(InsertOutcome::Inserted(row_to_schema(r)?));
        }

        // Conflict path (G14 / R47 fix) — the candidate INSERT collided
        // on the `(tenant_id, agent_id, definition_hash)` unique index, so
        // an identical-definition row already exists. We must fetch THAT
        // row to report the idempotent 200.
        //
        // We look it up by JSONB content equality (`definition = $3::jsonb`)
        // rather than by the candidate version: `row.version` is the
        // freshly-allocated MAX+1 from `next_version()`, NOT the existing
        // duplicate's version, so a `version`-keyed lookup would miss every
        // real re-install. JSONB `=` is canonical and key-order
        // independent in Postgres (jsonb normalizes on ingest), so it is
        // immune to the JSON-key-ordering risk that the prior
        // `digest(($3::jsonb)::text, 'sha256')` recomputation carried, and
        // it matches the same set of rows the generated `definition_hash`
        // column dedupes on (both derive from the canonical jsonb form).
        let existing = sqlx::query(
            "SELECT tenant_id::text AS tenant_id, agent_id::text AS agent_id, version, definition::text AS definition, \
                    scoping_dimension, COALESCE(manifest_revision_id::text, '') AS manifest_revision_id, \
                    created_at::text AS created_at, COALESCE(applied_at::text, '') AS applied_at, \
                    COALESCE(retired_at::text, '') AS retired_at \
             FROM agent_schemas \
             WHERE tenant_id = $1::uuid AND agent_id = $2::uuid \
               AND definition = $3::jsonb \
             ORDER BY version DESC \
             LIMIT 1",
        )
        .bind(&tenant_str)
        .bind(&agent_str)
        .bind(&definition_text)
        .fetch_optional(&mut **tx)
        .await?;

        match existing {
            Some(r) => Ok(InsertOutcome::DuplicateExisting(row_to_schema(r)?)),
            None => Err(sqlx::Error::RowNotFound),
        }
    }

    /// Stamp `applied_at = NOW()` on the target version. Idempotent —
    /// re-running on an already-applied row is a harmless UPDATE that
    /// touches no rows.
    pub async fn mark_applied(
        &self,
        tenant_id: Uuid,
        agent_id: Uuid,
        version: i32,
        tx: &mut Transaction<'_, Any>,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "UPDATE agent_schemas \
             SET applied_at = NOW() \
             WHERE tenant_id = $1::uuid AND agent_id = $2::uuid AND version = $3 AND applied_at IS NULL",
        )
        .bind(tenant_id.to_string())
        .bind(agent_id.to_string())
        .bind(version)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    /// Retire every row for the `(tenant, agent)` pair whose `version <
    /// new_version` and is still live. The at-most-one-live invariant is
    /// upheld by running `mark_applied` and `retire_previous` inside the
    /// same transaction in `install_schema`.
    pub async fn retire_previous(
        &self,
        tenant_id: Uuid,
        agent_id: Uuid,
        new_version: i32,
        tx: &mut Transaction<'_, Any>,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "UPDATE agent_schemas \
             SET retired_at = NOW() \
             WHERE tenant_id = $1::uuid \
               AND agent_id = $2::uuid \
               AND version < $3 \
               AND retired_at IS NULL",
        )
        .bind(tenant_id.to_string())
        .bind(agent_id.to_string())
        .bind(new_version)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    /// OPEN-17: stamp the currently-live schema row for `(tenant_id, agent_id)`
    /// with the revision that just became live. Called from the
    /// `apply_revision` handler after `apply_revision_step` succeeds and the
    /// revision's advisory-lock transaction has committed — so this fires on
    /// the pool directly (no `tx` parameter), matching the post-commit
    /// `invalidate_agent_cache` / `live_revision_cache.invalidate` patterns.
    ///
    /// Non-fatal on zero rows updated: an agent may have no live schema row
    /// (valid), in which case the column simply stays NULL as before. The
    /// `manifest_revision_id` bind uses the same `NULLIF($1,'')::uuid` TEXT-path
    /// cast as [`Self::insert`] to keep `sqlx::Any` from inferring an INTEGER
    /// branch on the UUID parameter.
    pub async fn stamp_manifest_revision_id(
        &self,
        tenant_id: Uuid,
        agent_id: Uuid,
        revision_id: Uuid,
    ) -> Result<(), sqlx::Error> {
        let rev_str = revision_id.to_string();
        let tenant_str = tenant_id.to_string();
        let agent_str = agent_id.to_string();
        sqlx::query(
            "UPDATE agent_schemas \
             SET manifest_revision_id = NULLIF($1, '')::uuid \
             WHERE tenant_id = $2::uuid AND agent_id = $3::uuid \
               AND retired_at IS NULL AND applied_at IS NOT NULL",
        )
        .bind(&rev_str)
        .bind(&tenant_str)
        .bind(&agent_str)
        .execute(self.pool())
        .await
        .map(|_| ())
    }
}

/// Decode an `AnyRow` into [`AgentSchemaRow`]. UUID / JSONB / TIMESTAMPTZ
/// all surface as `String` under `sqlx::Any`; we parse here. Mirrors
/// `agentum_identity::tenant_schema::store::row_to_stored`.
fn row_to_schema(row: sqlx::any::AnyRow) -> Result<AgentSchemaRow, sqlx::Error> {
    let tenant_id_s: String = row.try_get("tenant_id")?;
    let tenant_id = Uuid::parse_str(&tenant_id_s).map_err(|e| sqlx::Error::Decode(Box::new(e)))?;
    let agent_id_s: String = row.try_get("agent_id")?;
    let agent_id = Uuid::parse_str(&agent_id_s).map_err(|e| sqlx::Error::Decode(Box::new(e)))?;
    let version: i32 = row.try_get("version")?;
    let definition_text: String = row.try_get("definition")?;
    let definition: Value =
        serde_json::from_str(&definition_text).map_err(|e| sqlx::Error::Decode(Box::new(e)))?;
    let scoping_dimension: Option<String> = row.try_get("scoping_dimension").ok();
    let manifest_revision_id = match row.try_get::<String, _>("manifest_revision_id") {
        Ok(s) if s.is_empty() => None,
        Ok(s) => Some(Uuid::parse_str(&s).map_err(|e| sqlx::Error::Decode(Box::new(e)))?),
        Err(_) => None,
    };
    let created_at = parse_dt_required(&row, "created_at")?;
    let applied_at = parse_dt_optional(&row, "applied_at")?;
    let retired_at = parse_dt_optional(&row, "retired_at")?;
    Ok(AgentSchemaRow {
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

fn parse_dt_required(row: &sqlx::any::AnyRow, col: &str) -> Result<DateTime<Utc>, sqlx::Error> {
    let s: String = row.try_get(col)?;
    parse_dt_str(&s)
        .ok_or_else(|| sqlx::Error::Decode(format!("{col}: {s:?} unparseable as timestamp").into()))
}

fn parse_dt_optional(
    row: &sqlx::any::AnyRow,
    col: &str,
) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    let s: String = row.try_get(col)?;
    if s.is_empty() {
        return Ok(None);
    }
    Ok(Some(parse_dt_str(&s).ok_or_else(|| {
        sqlx::Error::Decode(format!("{col}: {s:?} unparseable as timestamp").into())
    })?))
}

fn parse_dt_str(s: &str) -> Option<DateTime<Utc>> {
    if let Ok(d) = DateTime::parse_from_rfc3339(s) {
        return Some(d.with_timezone(&Utc));
    }
    for fmt in &["%Y-%m-%d %H:%M:%S%.f%#z", "%Y-%m-%d %H:%M:%S%#z"] {
        if let Ok(d) = DateTime::parse_from_str(s, fmt) {
            return Some(d.with_timezone(&Utc));
        }
    }
    None
}

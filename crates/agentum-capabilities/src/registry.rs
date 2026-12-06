//! Capability registry — CRUD over the `capabilities` table per revision.
//!
//! Hosts the typed DAO that revision-apply uses to write the capability rows
//! declared in `spec.capabilities:` (after manifest compile resolves them),
//! and the read paths that the API + PDP use to enumerate the catalog for a
//! given `(tenant_id, project_id, revision_id)`.
//!
//! ## Surface
//!
//! Five public functions plus the typed [`Capability`] row:
//!
//! | function | call site |
//! |----------|-----------|
//! | [`insert_revision_capabilities`] | S3-19 revision-apply (in-tx bulk insert) |
//! | [`list_by_revision`]             | S3-08 closure build, S3-12 read API |
//! | [`get_by_id`]                    | toggle write path (S3-11) for validation |
//! | [`list_by_tool`]                 | S3-18 Cedar emitter reverse-lookup |
//! | [`list_live`]                    | hot-path read for "what does the live revision allow?" |
//!
//! ## Live-revision resolution (`list_live`)
//!
//! `capabilities.revision_id` is opaque — there is no FK to
//! `agent_revisions(revision_id)` (per S3-03's migration 164). The live
//! revision is owned by `agent_revisions.is_live` (migration 137, S2-A01).
//! Both tables carry `tenant_id UUID` + `revision_id UUID` so the join can
//! key off those two columns without going through `projects` (whose
//! `tenant_id` / `agent_id` are `TEXT`, not `UUID` — see migration 108 +
//! 132). The join shape is therefore:
//!
//! ```sql
//! SELECT c.*
//!   FROM capabilities c
//!   INNER JOIN agent_revisions r
//!     ON r.revision_id = c.revision_id
//!    AND r.tenant_id   = c.tenant_id
//!  WHERE c.tenant_id = $1
//!    AND c.project_id = $2
//!    AND r.is_live = TRUE
//! ```
//!
//! The `agent_revisions_live_unique` partial index (`migrations/137:80`)
//! guarantees at most one matching revision per `(tenant, agent)`; with the
//! WS-13 1:1 project↔agent invariant that means at most one matching
//! revision per `(tenant, project)`. When no revision is live (brand-new
//! project mid-onboarding), the join returns an empty set — not an error.
//!
//! Implementation in **S3-07** (see `.claude/plan/issues/S3-07-*.md`).

use crate::error::{CapabilityError, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

/// Postgres `SQLSTATE` for `unique_violation`. Used to map the
/// `capabilities_pkey` collision into [`CapabilityError::AlreadyExists`]
/// rather than a generic [`CapabilityError::Database`].
///
/// Matches the precedent in `agentum-revisions::dao::agent_revisions`
/// (constant `PG_UNIQUE_VIOLATION` there). `sqlx::Error::Database::code()`
/// returns this string for any unique-index collision; the only collision
/// shape on this table is the four-column primary key, so we don't need to
/// disambiguate by constraint name.
const PG_UNIQUE_VIOLATION: &str = "23505";

/// In-memory mirror of one `capabilities` row.
///
/// Field order matches the column order in `migrations/164_capabilities.sql`
/// (S3-03). New columns get appended both there and here so `sqlx::FromRow`
/// derive stays trivially consistent with `SELECT *`.
///
/// The `risk` field is `String` (not an enum) because the SQL `CHECK
/// (risk IN ('low','medium','high'))` is the source of truth. A typed
/// `RiskLevel` enum with `#[serde(rename_all = "lowercase")]` is a future
/// refinement noted in the S3-07 spec §Risk.
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct Capability {
    pub tenant_id: Uuid,
    pub project_id: Uuid,
    pub agent_name: String,
    pub revision_id: Uuid,
    pub capability_id: String,
    pub parent_id: Option<String>,
    pub display: Option<String>,
    pub description: Option<String>,
    pub customer_visible: bool,
    pub default_enabled: bool,
    /// `'low' | 'medium' | 'high'` — CHECK enforced server-side.
    pub risk: String,
    pub irreversible_when_disabled: bool,
    pub tools: Vec<String>,
    pub requires_caps: Vec<String>,
    pub display_order: i32,
    pub declared_at: DateTime<Utc>,
}

/// Bulk INSERT a set of capability rows under the caller's transaction.
///
/// Designed to be called from inside the S3-19 revision-apply transaction so
/// the capability writes are atomic with the rest of the apply unit (Cedar
/// emission, `agent_revisions` state flip, closure-table build). The caller
/// MUST commit or rollback the transaction; this function never owns the
/// commit lifecycle.
///
/// A primary-key collision (same `(tenant_id, project_id, revision_id,
/// capability_id)` already present) returns [`CapabilityError::AlreadyExists`]
/// carrying the offending `capability_id`. Any other `sqlx::Error` surfaces
/// as [`CapabilityError::Database`].
///
/// O(N) round trips today. At ~200 caps/revision that's acceptable;
/// switching to an UNNEST-array INSERT or COPY is a v1.1 follow-up if
/// revision-apply latency becomes a problem (see S3-07 spec §Risk).
pub async fn insert_revision_capabilities(
    tx: &mut Transaction<'_, Postgres>,
    rows: &[Capability],
) -> Result<()> {
    for cap in rows {
        let result = sqlx::query(
            "INSERT INTO capabilities ( \
                 tenant_id, project_id, agent_name, revision_id, capability_id, \
                 parent_id, display, description, customer_visible, default_enabled, \
                 risk, irreversible_when_disabled, tools, requires_caps, \
                 display_order, declared_at \
             ) VALUES ( \
                 $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, \
                 $11, $12, $13, $14, $15, $16 \
             )",
        )
        .bind(cap.tenant_id)
        .bind(cap.project_id)
        .bind(&cap.agent_name)
        .bind(cap.revision_id)
        .bind(&cap.capability_id)
        .bind(&cap.parent_id)
        .bind(&cap.display)
        .bind(&cap.description)
        .bind(cap.customer_visible)
        .bind(cap.default_enabled)
        .bind(&cap.risk)
        .bind(cap.irreversible_when_disabled)
        .bind(&cap.tools)
        .bind(&cap.requires_caps)
        .bind(cap.display_order)
        .bind(cap.declared_at)
        .execute(&mut **tx)
        .await;

        if let Err(err) = result {
            return Err(classify_insert_error(err, &cap.capability_id));
        }
    }
    Ok(())
}

/// Return every capability row pinned to `(tenant_id, project_id,
/// revision_id)`, ordered by `display_order` (ascending, with
/// `capability_id` as the deterministic tie-breaker).
///
/// Used by S3-08 (closure build, which needs every row to walk the parent
/// chain) and S3-12 (read API, which serves the catalog UI). Returns an
/// empty `Vec` when the revision has no capabilities — never an error.
pub async fn list_by_revision(
    pool: &PgPool,
    tenant_id: Uuid,
    project_id: Uuid,
    revision_id: Uuid,
) -> Result<Vec<Capability>> {
    sqlx::query_as::<_, Capability>(
        "SELECT tenant_id, project_id, agent_name, revision_id, capability_id, \
                parent_id, display, description, customer_visible, default_enabled, \
                risk, irreversible_when_disabled, tools, requires_caps, \
                display_order, declared_at \
         FROM capabilities \
         WHERE tenant_id = $1 AND project_id = $2 AND revision_id = $3 \
         ORDER BY display_order ASC, capability_id ASC",
    )
    .bind(tenant_id)
    .bind(project_id)
    .bind(revision_id)
    .fetch_all(pool)
    .await
    .map_err(CapabilityError::Database)
}

/// Fetch a single capability row by full PK. Returns `Ok(None)` when no row
/// matches; that is *not* an error path — callers map to `NotFound` only
/// when their domain semantics require existence (e.g. the toggle write
/// path in S3-11).
pub async fn get_by_id(
    pool: &PgPool,
    tenant_id: Uuid,
    project_id: Uuid,
    revision_id: Uuid,
    capability_id: &str,
) -> Result<Option<Capability>> {
    sqlx::query_as::<_, Capability>(
        "SELECT tenant_id, project_id, agent_name, revision_id, capability_id, \
                parent_id, display, description, customer_visible, default_enabled, \
                risk, irreversible_when_disabled, tools, requires_caps, \
                display_order, declared_at \
         FROM capabilities \
         WHERE tenant_id = $1 AND project_id = $2 AND revision_id = $3 \
            AND capability_id = $4",
    )
    .bind(tenant_id)
    .bind(project_id)
    .bind(revision_id)
    .bind(capability_id)
    .fetch_optional(pool)
    .await
    .map_err(CapabilityError::Database)
}

/// Reverse lookup: every capability whose `tools` array contains
/// `tool_name`, pinned to `(tenant_id, project_id, revision_id)`.
///
/// Uses the GIN index `capabilities_tools_gin` from migration 164 via the
/// `tools && ARRAY[$4]::TEXT[]` overlap operator. At reference scale (~200
/// caps with ~3-5 tools each) the index is overkill but correct; at 10k+
/// caps the GIN becomes load-bearing.
///
/// Per the master design's 1:1 tool↔capability binding invariant
/// (`.claude/rules/capabilities.md` §Invariants 2), this should return at
/// most one row in well-formed manifests. The query returns a `Vec` anyway
/// so a runtime drift (e.g. a manifest that slipped past validation)
/// surfaces as multiple rows rather than a silent single-row truncation.
pub async fn list_by_tool(
    pool: &PgPool,
    tenant_id: Uuid,
    project_id: Uuid,
    revision_id: Uuid,
    tool_name: &str,
) -> Result<Vec<Capability>> {
    sqlx::query_as::<_, Capability>(
        "SELECT tenant_id, project_id, agent_name, revision_id, capability_id, \
                parent_id, display, description, customer_visible, default_enabled, \
                risk, irreversible_when_disabled, tools, requires_caps, \
                display_order, declared_at \
         FROM capabilities \
         WHERE tenant_id = $1 AND project_id = $2 AND revision_id = $3 \
            AND tools && ARRAY[$4]::TEXT[] \
         ORDER BY display_order ASC, capability_id ASC",
    )
    .bind(tenant_id)
    .bind(project_id)
    .bind(revision_id)
    .bind(tool_name)
    .fetch_all(pool)
    .await
    .map_err(CapabilityError::Database)
}

/// Resolve the live revision for `(tenant_id, project_id)` via the
/// `agent_revisions.is_live` partial unique index, then return its
/// capability set ordered by `display_order`.
///
/// **Most-called read path.** PDP / Cedar emitter / read API all funnel
/// through here on cache miss. The join keys off `(tenant_id, revision_id)`
/// — both `UUID` on both tables — and avoids any cast through
/// `projects.{tenant_id,agent_id}` (which are `TEXT`).
///
/// Returns an empty `Vec` when no revision is live (brand-new project
/// mid-onboarding) or when the live revision genuinely has zero
/// capabilities. Either is a valid runtime state, not an error.
pub async fn list_live(
    pool: &PgPool,
    tenant_id: Uuid,
    project_id: Uuid,
) -> Result<Vec<Capability>> {
    sqlx::query_as::<_, Capability>(
        "SELECT c.tenant_id, c.project_id, c.agent_name, c.revision_id, c.capability_id, \
                c.parent_id, c.display, c.description, c.customer_visible, c.default_enabled, \
                c.risk, c.irreversible_when_disabled, c.tools, c.requires_caps, \
                c.display_order, c.declared_at \
         FROM capabilities c \
         INNER JOIN agent_revisions r \
             ON r.revision_id = c.revision_id \
            AND r.tenant_id   = c.tenant_id \
         WHERE c.tenant_id = $1 \
            AND c.project_id = $2 \
            AND r.is_live = TRUE \
         ORDER BY c.display_order ASC, c.capability_id ASC",
    )
    .bind(tenant_id)
    .bind(project_id)
    .fetch_all(pool)
    .await
    .map_err(CapabilityError::Database)
}

/// Map an `sqlx::Error` from a bulk insert into the typed
/// [`CapabilityError`]. PK collisions on `capabilities_pkey` become
/// [`CapabilityError::AlreadyExists(capability_id)`]; everything else falls
/// through as [`CapabilityError::Database`].
fn classify_insert_error(err: sqlx::Error, capability_id: &str) -> CapabilityError {
    if let Some(db_err) = err.as_database_error() {
        if db_err.code().as_deref() == Some(PG_UNIQUE_VIOLATION) {
            return CapabilityError::AlreadyExists(capability_id.to_string());
        }
    }
    CapabilityError::Database(err)
}

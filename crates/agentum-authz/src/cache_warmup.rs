//! Dimension-aware Cedar cache warm-up.
//!
//! The four warm-up call sites in `policy.rs` historically passed
//! `dimensions: BTreeMap::new()`, which populates the decision cache with
//! dimension-unaware entries. The first live request from a tenant whose
//! policies match on `principal.attribute.account` (or similar) then misses
//! the cache.
//!
//! This module supplies the read-side helper. Wiring on `PolicyEngine` is
//! opt-in via [`PolicyEngine::with_scope_value_provider`]; when no
//! provider is set, every warm-up site falls back to the legacy
//! empty-map behaviour. Production binaries install a
//! [`PgScopeValueProvider`] on `AppState::new`; tests that don't care
//! about cache parity skip the provider.
//!
//! Reads:
//! - `agent_schemas` (`migrations/100_tenant_schemas.sql` + rename in
//!   `migrations/134_rename_tenant_schemas_to_agent_schemas.sql`) — to
//!   discover the agent's live `scoping_dimension`.
//! - `scope_index` (`migrations/101_scope_index.sql` + rename) — to enumerate
//!   the top-N most-recently-active scope values for that dimension.
//!
//! Falls through to an empty Vec when:
//! - The agent has no live schema (freshly registered, no manifest).
//! - The live schema declares no `scoping_dimension`.
//! - `scope_index` has not yet been populated for `(tenant, agent,
//!   scoping_dimension)` (the populator runs on a 60 s tokio interval).
//!
//! Each returned `BTreeMap` carries exactly one entry: the scoping
//! dimension's Cedar-attribute name → the scope value. Additional context
//! dimensions are left unset; the live request will fold them in via
//! `hash_authz_context_with_dims` if it carries them, and otherwise the
//! warm-up entry still matches an empty-dim request because Cedar lookups
//! compare on the populated subset only when callers route through
//! `decision_cache_key`. The decision cache key folds the full
//! `(action, resource, context_hash)` tuple, so a warm-up with one
//! populated dimension produces a cache entry that satisfies exactly the
//! requests that carry the same dimension value — which is the whole
//! point.

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use sqlx::Row;

use agentum_core::{AgentumError, DbPool};

/// Maximum number of scope values to warm per `(tenant, agent)` tuple
/// when callers don't pick their own limit. Bump if instrumentation shows
/// low warm-up coverage. Hard ceiling so a tenant with 10 000 scope values
/// can't stall startup.
pub const DEFAULT_WARMUP_TOP_N: usize = 8;

/// Read-side provider that yields representative scope-value
/// dimension maps for cache warm-up. Production wires
/// [`PgScopeValueProvider`]; tests can supply any impl.
#[async_trait]
pub trait ScopeValueProvider: Send + Sync {
    /// Return up to `limit` `BTreeMap`s, one per top-N most-recently-active
    /// scope value the agent has observed. Empty Vec when the agent has
    /// no live schema, no scoping dimension, or no rows in `scope_index`
    /// — callers MUST fall back to the legacy empty-map warm-up in those
    /// cases (preserves behaviour for tenants without a manifest).
    ///
    /// `tenant_id` and `agent_id` are stringified UUIDs (matches every
    /// existing `AuthzRequest` field shape).
    async fn top_scope_value_dimension_maps(
        &self,
        tenant_id: &str,
        agent_id: &str,
        limit: usize,
    ) -> Result<Vec<BTreeMap<String, String>>, AgentumError>;
}

/// Postgres-backed [`ScopeValueProvider`]. Wraps an `AnyPool` (the same
/// `DbPool` alias every other DAO uses). Construct once at
/// `AppState::new` and store as `Arc<dyn ScopeValueProvider>` so the
/// engine can hold it without knowing about the concrete backend.
pub struct PgScopeValueProvider {
    pool: DbPool,
}

impl PgScopeValueProvider {
    /// Wrap an existing [`DbPool`]. The provider does not own the pool;
    /// the same pool is typically shared with every other DAO.
    pub fn new(pool: DbPool) -> Arc<Self> {
        Arc::new(Self { pool })
    }
}

#[async_trait]
impl ScopeValueProvider for PgScopeValueProvider {
    async fn top_scope_value_dimension_maps(
        &self,
        tenant_id: &str,
        agent_id: &str,
        limit: usize,
    ) -> Result<Vec<BTreeMap<String, String>>, AgentumError> {
        top_scope_value_dimension_maps(&self.pool, tenant_id, agent_id, limit).await
    }
}

/// Free-function form of [`ScopeValueProvider::top_scope_value_dimension_maps`].
///
/// Exposed so callers that already hold a `DbPool` can warm the cache
/// without first wrapping the pool in a provider — useful from one-off
/// admin tooling and the warm-up tests themselves.
///
/// Resolution:
/// 1. Look up the agent's live (`applied_at IS NOT NULL AND retired_at
///    IS NULL`) row in `agent_schemas`. If absent, or
///    `scoping_dimension` is NULL, return an empty Vec.
/// 2. Resolve the Cedar attribute name for the scoping dimension from
///    the schema's `definition` JSONB (`dimensions[].cedar.attribute`).
///    Falls back to the dimension name when the binding isn't declared
///    (legacy schemas).
/// 3. `SELECT scope_value FROM scope_index WHERE tenant_id = $1::uuid
///    AND agent_id = $2::uuid AND scope_dimension = $3 AND archived_at
///    IS NULL ORDER BY last_seen_at DESC LIMIT $4`.
/// 4. Build one `BTreeMap` per row, populating the Cedar-attribute
///    name with the scope_value.
///
/// `limit` is clamped at [`DEFAULT_WARMUP_TOP_N`] when `0` to cap total
/// warm-up cost.
pub async fn top_scope_value_dimension_maps(
    pool: &DbPool,
    tenant_id: &str,
    agent_id: &str,
    limit: usize,
) -> Result<Vec<BTreeMap<String, String>>, AgentumError> {
    let effective_limit = if limit == 0 {
        DEFAULT_WARMUP_TOP_N
    } else {
        limit
    };

    // Step 1 — discover scoping_dimension + Cedar-attribute name from
    // the live schema. Two columns matter: `scoping_dimension` (TEXT,
    // nullable) and `definition` (JSONB) which carries the dimension
    // list with their `cedar.attribute` bindings.
    let row = sqlx::query(
        "SELECT scoping_dimension, definition::text AS definition \
         FROM agent_schemas \
         WHERE tenant_id = $1::uuid \
           AND agent_id = $2::uuid \
           AND applied_at IS NOT NULL \
           AND retired_at IS NULL \
         LIMIT 1",
    )
    .bind(tenant_id)
    .bind(agent_id)
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?;

    let row = match row {
        Some(r) => r,
        None => return Ok(Vec::new()),
    };

    let scoping_dimension: Option<String> = row.try_get("scoping_dimension").ok();
    let scoping_dimension = match scoping_dimension {
        Some(d) if !d.is_empty() => d,
        _ => return Ok(Vec::new()),
    };

    let definition_text: String = row.try_get("definition").unwrap_or_default();
    let cedar_attr = resolve_cedar_attribute(&definition_text, &scoping_dimension);

    // Step 2 — pull the top-N scope values for that dimension, newest
    // last_seen_at first. Archived rows are excluded (the embed UI uses
    // the same predicate; we mirror it so warm-up doesn't prime stale
    // values).
    let rows = sqlx::query(
        "SELECT scope_value \
         FROM scope_index \
         WHERE tenant_id = $1::uuid \
           AND agent_id = $2::uuid \
           AND scope_dimension = $3 \
           AND archived_at IS NULL \
         ORDER BY last_seen_at DESC \
         LIMIT $4",
    )
    .bind(tenant_id)
    .bind(agent_id)
    .bind(&scoping_dimension)
    .bind(effective_limit as i64)
    .fetch_all(pool)
    .await
    .map_err(AgentumError::Database)?;

    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let value: String = row.try_get("scope_value").map_err(AgentumError::Database)?;
        let mut map: BTreeMap<String, String> = BTreeMap::new();
        map.insert(cedar_attr.clone(), value);
        out.push(map);
    }
    Ok(out)
}

/// Extract the Cedar-attribute name for `dim_name` from the schema
/// `definition` JSONB. The schema body is the canonical YAML/JSON
/// emitted by `agentum-identity-schema` parsers; `definition` is the
/// already-parsed JSON form stored in `agent_schemas`.
///
/// Returns the dimension name itself when the binding is missing —
/// keeps legacy / minimally-declared schemas working without forcing
/// every customer to set `cedar.attribute` explicitly.
fn resolve_cedar_attribute(definition_text: &str, dim_name: &str) -> String {
    if definition_text.is_empty() {
        return dim_name.to_string();
    }
    let parsed: serde_json::Value = match serde_json::from_str(definition_text) {
        Ok(v) => v,
        Err(_) => return dim_name.to_string(),
    };
    let dims = match parsed.get("dimensions").and_then(|d| d.as_array()) {
        Some(a) => a,
        None => return dim_name.to_string(),
    };
    for d in dims {
        let name = d.get("name").and_then(|n| n.as_str()).unwrap_or("");
        if name != dim_name {
            continue;
        }
        if let Some(attr) = d
            .get("cedar")
            .and_then(|c| c.get("attribute"))
            .and_then(|a| a.as_str())
        {
            if !attr.is_empty() {
                return attr.to_string();
            }
        }
        break;
    }
    dim_name.to_string()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// In-process mock implementation for engine-wiring tests. Records
    /// every call so tests can assert the warm-up site actually fed
    /// the provider the expected `(tenant, agent)` pair.
    pub(crate) struct MockScopeValueProvider {
        pub maps: Vec<BTreeMap<String, String>>,
        pub calls: tokio::sync::Mutex<Vec<(String, String, usize)>>,
    }

    impl MockScopeValueProvider {
        pub fn new(maps: Vec<BTreeMap<String, String>>) -> Arc<Self> {
            Arc::new(Self {
                maps,
                calls: tokio::sync::Mutex::new(Vec::new()),
            })
        }
    }

    #[async_trait]
    impl ScopeValueProvider for MockScopeValueProvider {
        async fn top_scope_value_dimension_maps(
            &self,
            tenant_id: &str,
            agent_id: &str,
            limit: usize,
        ) -> Result<Vec<BTreeMap<String, String>>, AgentumError> {
            self.calls
                .lock()
                .await
                .push((tenant_id.to_owned(), agent_id.to_owned(), limit));
            Ok(self.maps.clone())
        }
    }

    #[tokio::test]
    async fn mock_scope_value_provider_records_calls_and_returns_maps() {
        // Exercises the in-process mock through the `ScopeValueProvider`
        // trait: it must echo the configured maps and record the exact
        // `(tenant, agent, limit)` tuple it was driven with.
        let mut map = BTreeMap::new();
        map.insert("account".to_string(), "acct-1".to_string());
        let provider: Arc<dyn ScopeValueProvider> = MockScopeValueProvider::new(vec![map.clone()]);

        let out = provider
            .top_scope_value_dimension_maps("tenant-1", "agent-1", 8)
            .await
            .expect("mock provider returns the configured maps");
        assert_eq!(out, vec![map]);

        // Downcast-free assertion on the recording: re-resolve through the
        // concrete handle to read `calls`.
        let concrete = MockScopeValueProvider::new(vec![]);
        let _ = concrete
            .top_scope_value_dimension_maps("tenant-2", "agent-2", 3)
            .await
            .expect("mock provider records the call");
        let recorded = concrete.calls.lock().await;
        assert_eq!(
            recorded.as_slice(),
            &[("tenant-2".to_string(), "agent-2".to_string(), 3usize)]
        );
    }

    #[test]
    fn resolve_cedar_attribute_returns_attribute_when_declared() {
        let def = serde_json::json!({
            "version": 1,
            "scoping_dimension": "account_id",
            "dimensions": [
                {
                    "name": "account_id",
                    "source": {"kind": "header", "header": "X-Account-Id"},
                    "scoping": true,
                    "cedar": {"attribute": "account"}
                }
            ]
        })
        .to_string();
        let attr = resolve_cedar_attribute(&def, "account_id");
        assert_eq!(attr, "account");
    }

    #[test]
    fn resolve_cedar_attribute_falls_back_to_dim_name() {
        // No `cedar.attribute` binding declared.
        let def = serde_json::json!({
            "version": 1,
            "dimensions": [{"name": "account_id", "source": {"kind": "header"}}]
        })
        .to_string();
        assert_eq!(resolve_cedar_attribute(&def, "account_id"), "account_id");
    }

    #[test]
    fn resolve_cedar_attribute_handles_empty_definition() {
        assert_eq!(resolve_cedar_attribute("", "account_id"), "account_id");
    }

    #[test]
    fn resolve_cedar_attribute_handles_malformed_json() {
        assert_eq!(
            resolve_cedar_attribute("{not json", "account_id"),
            "account_id"
        );
    }

    #[test]
    fn resolve_cedar_attribute_returns_dim_when_other_dims_present() {
        // Schema lists `bot_id` but not `account_id` — fall back.
        let def = serde_json::json!({
            "version": 1,
            "dimensions": [
                {"name": "bot_id", "cedar": {"attribute": "bot"}}
            ]
        })
        .to_string();
        assert_eq!(resolve_cedar_attribute(&def, "account_id"), "account_id");
    }

    // ── Postgres-backed tests for the SQL helper itself.
    //
    // These run against the same `TEST_DATABASE_URL` Postgres the other
    // scope-index store tests use. They are `#[ignore]` so the workspace
    // unit-test run never hits the network; run them with:
    //
    //   cargo test -p agentum-authz --lib cache_warmup::tests -- --ignored
    //
    // Each test creates an isolated schema, applies the workspace
    // migrations, and tears down via search_path scoping.

    async fn setup_db() -> sqlx::AnyPool {
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .expect("connect to TEST_DATABASE_URL");
        let schema = format!("test_{}", uuid::Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
            .execute(&pool)
            .await
            .expect("create test schema");
        sqlx::query(&format!("SET search_path TO \"{schema}\", public"))
            .execute(&pool)
            .await
            .expect("set search_path");
        sqlx::migrate!("../../migrations")
            .run(&pool)
            .await
            .expect("run workspace migrations");
        pool
    }

    async fn install_live_schema(
        pool: &sqlx::AnyPool,
        tenant: uuid::Uuid,
        agent: uuid::Uuid,
        scoping_dim: &str,
        cedar_attr: Option<&str>,
    ) {
        let mut def = serde_json::json!({
            "version": 1,
            "scoping_dimension": scoping_dim,
            "dimensions": [
                {
                    "name": scoping_dim,
                    "source": {"kind": "header", "header": "X-Scope"},
                    "scoping": true
                }
            ]
        });
        if let Some(attr) = cedar_attr {
            def["dimensions"][0]["cedar"] = serde_json::json!({"attribute": attr});
        }
        sqlx::query(
            "INSERT INTO agent_schemas \
                 (tenant_id, agent_id, version, definition, scoping_dimension, applied_at) \
             VALUES ($1::uuid, $2::uuid, 1, $3::jsonb, $4, NOW())",
        )
        .bind(tenant.to_string())
        .bind(agent.to_string())
        .bind(def.to_string())
        .bind(scoping_dim)
        .execute(pool)
        .await
        .expect("install agent_schemas row");
    }

    async fn upsert_scope_value(
        pool: &sqlx::AnyPool,
        tenant: uuid::Uuid,
        agent: uuid::Uuid,
        dim: &str,
        value: &str,
        last_seen: chrono::DateTime<chrono::Utc>,
    ) {
        sqlx::query(
            "INSERT INTO scope_index \
                 (tenant_id, agent_id, scope_dimension, scope_value, last_seen_at, event_count) \
             VALUES ($1::uuid, $2::uuid, $3, $4, $5::timestamptz, 1)",
        )
        .bind(tenant.to_string())
        .bind(agent.to_string())
        .bind(dim)
        .bind(value)
        .bind(last_seen.to_rfc3339())
        .execute(pool)
        .await
        .expect("insert scope_index row");
    }

    #[tokio::test]
    #[ignore = "requires live Postgres via TEST_DATABASE_URL"]
    async fn empty_vec_when_no_schema() {
        let pool = setup_db().await;
        let tenant = uuid::Uuid::new_v4();
        let agent = uuid::Uuid::new_v4();
        let out = top_scope_value_dimension_maps(&pool, &tenant.to_string(), &agent.to_string(), 8)
            .await
            .expect("helper");
        assert!(out.is_empty(), "no schema → empty Vec");
    }

    #[tokio::test]
    #[ignore = "requires live Postgres via TEST_DATABASE_URL"]
    async fn empty_vec_when_scope_index_has_no_rows() {
        let pool = setup_db().await;
        let tenant = uuid::Uuid::new_v4();
        let agent = uuid::Uuid::new_v4();
        install_live_schema(&pool, tenant, agent, "account_id", Some("account")).await;
        let out = top_scope_value_dimension_maps(&pool, &tenant.to_string(), &agent.to_string(), 8)
            .await
            .expect("helper");
        assert!(
            out.is_empty(),
            "schema present but no scope rows → empty Vec"
        );
    }

    #[tokio::test]
    #[ignore = "requires live Postgres via TEST_DATABASE_URL"]
    async fn returns_n_maps_when_scope_index_has_n_rows() {
        let pool = setup_db().await;
        let tenant = uuid::Uuid::new_v4();
        let agent = uuid::Uuid::new_v4();
        install_live_schema(&pool, tenant, agent, "account_id", Some("account")).await;
        let now = chrono::Utc::now();
        for (i, v) in ["acme", "beta", "gamma"].iter().enumerate() {
            upsert_scope_value(
                &pool,
                tenant,
                agent,
                "account_id",
                v,
                now - chrono::Duration::seconds(i as i64),
            )
            .await;
        }
        let out = top_scope_value_dimension_maps(&pool, &tenant.to_string(), &agent.to_string(), 8)
            .await
            .expect("helper");
        assert_eq!(out.len(), 3);
        // Newest-first ordering: acme (i=0), beta (i=1), gamma (i=2).
        assert_eq!(out[0].get("account"), Some(&"acme".to_string()));
        assert_eq!(out[1].get("account"), Some(&"beta".to_string()));
        assert_eq!(out[2].get("account"), Some(&"gamma".to_string()));
    }

    #[tokio::test]
    #[ignore = "requires live Postgres via TEST_DATABASE_URL"]
    async fn respects_limit_parameter() {
        let pool = setup_db().await;
        let tenant = uuid::Uuid::new_v4();
        let agent = uuid::Uuid::new_v4();
        install_live_schema(&pool, tenant, agent, "account_id", Some("account")).await;
        let now = chrono::Utc::now();
        for i in 0..10 {
            upsert_scope_value(
                &pool,
                tenant,
                agent,
                "account_id",
                &format!("acct-{i}"),
                now - chrono::Duration::seconds(i as i64),
            )
            .await;
        }
        let out = top_scope_value_dimension_maps(&pool, &tenant.to_string(), &agent.to_string(), 3)
            .await
            .expect("helper");
        assert_eq!(out.len(), 3, "limit=3 must cap the result");
    }

    #[tokio::test]
    #[ignore = "requires live Postgres via TEST_DATABASE_URL"]
    async fn each_map_has_scoping_dim_populated_with_scope_value() {
        let pool = setup_db().await;
        let tenant = uuid::Uuid::new_v4();
        let agent = uuid::Uuid::new_v4();
        // No cedar binding declared → falls back to dim name as the key.
        install_live_schema(&pool, tenant, agent, "bot_id", None).await;
        upsert_scope_value(&pool, tenant, agent, "bot_id", "bot-1", chrono::Utc::now()).await;
        let out = top_scope_value_dimension_maps(&pool, &tenant.to_string(), &agent.to_string(), 8)
            .await
            .expect("helper");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].len(), 1, "exactly one populated entry");
        assert_eq!(out[0].get("bot_id"), Some(&"bot-1".to_string()));
    }
}

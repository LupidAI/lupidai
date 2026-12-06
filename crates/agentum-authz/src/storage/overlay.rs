//! Where the policy engine gets an agent's schema overlay and a tenant's
//! validation mode from (R23 §6.4).
//!
//! [`PolicyEngine::reload_tenant`](crate::PolicyEngine::reload_tenant)
//! validates every stored policy row against the policy schema. Two things
//! about that validation are per agent or per tenant and live in the
//! database:
//!
//! - the **overlay** of the agent: its identity dimensions (the live row
//!   of `agent_schemas`) and its tool descriptors (`tool_descriptors`,
//!   agent > project > tenant; the built-ins are always there);
//! - the **mode** of the tenant (`off` | `warn` | `enforce`), from
//!   `tenant_settings.policy_validation_mode`, overridable for a
//!   single-tenant install with `AGENTUM_POLICY_VALIDATION_MODE`.
//!
//! [`SchemaOverlayProvider`] is the seam (it mirrors
//! `PolicyEngine::with_scope_value_provider`): the API, gateway and MCP
//! processes install [`PgSchemaOverlayProvider`] where they build the
//! engine; tests install their own.
//!
//! # Before the R23 migrations
//!
//! `tool_descriptors` and `tenant_settings.policy_validation_mode` are
//! created by R23's migrations. An engine that runs against a database
//! without them (a rolling upgrade, a test database) must behave as if
//! there were no descriptors and the mode were `warn`: a missing table or
//! column is not an error here.

use std::sync::Arc;

use agentum_authz_core::schema::{OverlayDim, OverlayType, SchemaOverlay, ValidationMode};
use agentum_core::DbPool;
use agentum_identity_schema::AgentSchema;
use agentum_policy_model::descriptor::ToolDescriptor;
use async_trait::async_trait;
use sqlx::Row;

use super::{is_valid_uuid, PolicyStoreError};
use crate::policy_validator::overlay_from_agent_schema;

/// Environment variable that sets the validation mode for every tenant of
/// this process (`off` | `warn` | `enforce`). It wins over the tenant
/// setting; an unrecognised value is ignored.
pub const POLICY_VALIDATION_MODE_ENV: &str = "AGENTUM_POLICY_VALIDATION_MODE";

/// The source of schema overlays and validation modes for the engine.
// `async_trait` marks the boxed future it returns `#[must_use]`, which
// newer clippy reports as a double `must_use` on every method.
#[async_trait]
#[allow(clippy::double_must_use)]
pub trait SchemaOverlayProvider: Send + Sync {
    /// The overlay of one agent: its identity dimensions and its
    /// descriptors that are not built in. An agent with neither has the
    /// empty overlay. `Err` = it could not be read; the engine then
    /// validates against the base schema, leniently.
    async fn overlay(
        &self,
        tenant_id: &str,
        agent_id: &str,
    ) -> Result<SchemaOverlay, PolicyStoreError>;

    /// How a row of this tenant that fails validation is treated. Never
    /// fails: when the setting can not be read the answer is
    /// [`ValidationMode::Warn`].
    async fn mode(&self, tenant_id: &str) -> ValidationMode;
}

/// The validation mode [`POLICY_VALIDATION_MODE_ENV`] asks for, if any.
pub fn validation_mode_from_env() -> Option<ValidationMode> {
    std::env::var(POLICY_VALIDATION_MODE_ENV)
        .ok()
        .as_deref()
        .and_then(ValidationMode::parse)
}

/// The identity dimensions in the `definition` JSON of an `agent_schemas`
/// row. The typed [`AgentSchema`] is tried first; a definition it does not
/// accept (an older or hand-written row) is read field by field, so one
/// odd dimension does not hide the others.
pub fn dimensions_from_schema_definition(definition_json: &str) -> Vec<OverlayDim> {
    if definition_json.trim().is_empty() {
        return Vec::new();
    }
    if let Ok(schema) = serde_json::from_str::<AgentSchema>(definition_json) {
        return overlay_from_agent_schema(&schema).dimensions;
    }
    let Ok(parsed) = serde_json::from_str::<serde_json::Value>(definition_json) else {
        return Vec::new();
    };
    let Some(dimensions) = parsed.get("dimensions").and_then(|d| d.as_array()) else {
        return Vec::new();
    };
    dimensions
        .iter()
        .filter_map(|dim| {
            let cedar = dim.get("cedar")?;
            let attribute = cedar.get("attribute")?.as_str()?;
            if attribute.is_empty() {
                return None;
            }
            let ty = cedar
                .get("cedar_type")
                .or_else(|| cedar.get("type"))
                .and_then(|t| t.as_str())
                .map_or(OverlayType::String, |t| match t {
                    "Long" => OverlayType::Long,
                    "Boolean" | "Bool" => OverlayType::Bool,
                    _ => OverlayType::String,
                });
            let enum_values = cedar
                .get("enum_values")
                .or_else(|| cedar.get("enum"))
                .and_then(|e| e.as_array())
                .map(|values| {
                    values
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                });
            Some(OverlayDim {
                attribute: attribute.to_string(),
                ty,
                enum_values,
            })
        })
        .collect()
}

/// Precedence of a descriptor scope: a later one wins over an earlier one
/// for the same tool (`DescriptorSet::with_overrides` keeps the last).
fn scope_rank(scope_kind: &str) -> u8 {
    match scope_kind {
        "tenant" => 0,
        "project" => 1,
        "agent" => 2,
        // An unknown scope never overrides a known one.
        _ => 0,
    }
}

/// The descriptors of one agent from its `tool_descriptors` rows
/// (`(scope_kind, body)`), ordered so that agent > project > tenant when
/// the result is given to `DescriptorSet::with_overrides`. A body that is
/// not a valid descriptor is left out and logged: one bad row never
/// removes the others (and a descriptor that fails its own validation
/// must not type anything).
pub fn descriptors_from_rows(tenant_id: &str, rows: Vec<(String, String)>) -> Vec<ToolDescriptor> {
    let mut ranked: Vec<(u8, ToolDescriptor)> = rows
        .into_iter()
        .filter_map(|(scope_kind, body)| {
            let descriptor = match serde_json::from_str::<ToolDescriptor>(&body) {
                Ok(d) => d,
                Err(e) => {
                    tracing::warn!(
                        tenant_id, scope_kind = %scope_kind, error = %e,
                        "policy schema: a stored tool descriptor does not parse — ignored"
                    );
                    return None;
                }
            };
            if let Some(problem) = descriptor.validate().first() {
                tracing::warn!(
                    tenant_id, descriptor_id = %descriptor.id, problem = %problem,
                    "policy schema: a stored tool descriptor is not valid — ignored"
                );
                return None;
            }
            Some((scope_rank(&scope_kind), descriptor))
        })
        .collect();
    // Stable: rows of one scope keep their query order.
    ranked.sort_by_key(|(rank, _)| *rank);
    ranked.into_iter().map(|(_, d)| d).collect()
}

/// Is `error` "this table or column does not exist yet" (the database is
/// older than R23's migrations)? Postgres: SQLSTATE 42P01 / 42703; SQLite
/// says so in the message.
fn is_missing_relation(error: &sqlx::Error) -> bool {
    let Some(db) = error.as_database_error() else {
        return false;
    };
    if matches!(db.code().as_deref(), Some("42P01" | "42703")) {
        return true;
    }
    let message = db.message();
    message.contains("no such table") || message.contains("no such column")
}

/// The identity dimensions of an agent: the live row of `agent_schemas`.
/// Empty when the agent has no live schema (or its id is not a UUID, so
/// it can not have one).
pub async fn agent_dimensions(
    pool: &DbPool,
    tenant_id: &str,
    agent_id: &str,
) -> Result<Vec<OverlayDim>, PolicyStoreError> {
    if !is_valid_uuid(tenant_id) || !is_valid_uuid(agent_id) {
        return Ok(Vec::new());
    }
    let row = sqlx::query(
        "SELECT definition::text AS definition \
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
    .await;
    match row {
        Ok(Some(row)) => {
            let definition: String = row.try_get("definition").unwrap_or_default();
            Ok(dimensions_from_schema_definition(&definition))
        }
        Ok(None) => Ok(Vec::new()),
        Err(e) if is_missing_relation(&e) => Ok(Vec::new()),
        Err(e) => Err(PolicyStoreError::Database(e)),
    }
}

/// The descriptors in force for an agent that are not built in: the
/// enabled `tool_descriptors` rows of its tenant, of its project and of
/// the agent itself, in that order of precedence.
pub async fn agent_descriptors(
    pool: &DbPool,
    tenant_id: &str,
    agent_id: &str,
) -> Result<Vec<ToolDescriptor>, PolicyStoreError> {
    let rows = sqlx::query(
        "SELECT scope_kind, body \
         FROM tool_descriptors \
         WHERE tenant_id = $1 \
           AND enabled = 1 \
           AND (scope_kind = 'tenant' \
                OR (scope_kind = 'agent' AND scope_id = $2) \
                OR (scope_kind = 'project' AND scope_id = \
                    (SELECT CAST(project_id AS TEXT) FROM agents WHERE agent_id = $2))) \
         ORDER BY descriptor_id",
    )
    .bind(tenant_id)
    .bind(agent_id)
    .fetch_all(pool)
    .await;
    let rows = match rows {
        Ok(rows) => rows,
        Err(e) if is_missing_relation(&e) => return Ok(Vec::new()),
        Err(e) => return Err(PolicyStoreError::Database(e)),
    };
    let pairs = rows
        .iter()
        .filter_map(|row| {
            let scope_kind: String = row.try_get("scope_kind").ok()?;
            let body: String = row.try_get("body").ok()?;
            Some((scope_kind, body))
        })
        .collect();
    Ok(descriptors_from_rows(tenant_id, pairs))
}

/// The validation mode stored for a tenant
/// (`tenant_settings.policy_validation_mode`). `None` when the tenant has
/// no setting, the value is not a mode, or it can not be read.
pub async fn tenant_validation_mode(pool: &DbPool, tenant_id: &str) -> Option<ValidationMode> {
    read_tenant_validation_mode(pool, tenant_id)
        .await
        .ok()
        .flatten()
}

/// [`tenant_validation_mode`], telling a setting that is not there
/// (`Ok(None)`: no row, no value, or the table / column does not exist yet)
/// from a read that failed (`Err`).
async fn read_tenant_validation_mode(
    pool: &DbPool,
    tenant_id: &str,
) -> Result<Option<ValidationMode>, sqlx::Error> {
    let row =
        sqlx::query("SELECT policy_validation_mode FROM tenant_settings WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_optional(pool)
            .await;
    match row {
        Ok(Some(row)) => Ok(row
            .try_get::<Option<String>, _>("policy_validation_mode")
            .ok()
            .flatten()
            .as_deref()
            .and_then(ValidationMode::parse)),
        Ok(None) => Ok(None),
        Err(e) if is_missing_relation(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Database-backed [`SchemaOverlayProvider`]. Wraps the `DbPool` every
/// other DAO uses; construct once where the engine is built.
pub struct PgSchemaOverlayProvider {
    pool: DbPool,
    /// A mode for every tenant ([`POLICY_VALIDATION_MODE_ENV`]).
    mode_override: Option<ValidationMode>,
    /// The mode last read for each tenant: what a failed read falls back
    /// to, so a database error during a reload does not turn an `enforce`
    /// tenant into a `warn` one.
    last_mode: dashmap::DashMap<String, ValidationMode>,
}

impl PgSchemaOverlayProvider {
    /// Wrap a pool. [`POLICY_VALIDATION_MODE_ENV`] is read once, here.
    pub fn new(pool: DbPool) -> Arc<Self> {
        Self::with_mode_override(pool, validation_mode_from_env())
    }

    /// Wrap a pool with an explicit mode for every tenant (`None` = each
    /// tenant's own setting).
    pub fn with_mode_override(pool: DbPool, mode_override: Option<ValidationMode>) -> Arc<Self> {
        Arc::new(Self {
            pool,
            mode_override,
            last_mode: dashmap::DashMap::new(),
        })
    }
}

#[async_trait]
impl SchemaOverlayProvider for PgSchemaOverlayProvider {
    async fn overlay(
        &self,
        tenant_id: &str,
        agent_id: &str,
    ) -> Result<SchemaOverlay, PolicyStoreError> {
        Ok(SchemaOverlay {
            dimensions: agent_dimensions(&self.pool, tenant_id, agent_id).await?,
            descriptors: agent_descriptors(&self.pool, tenant_id, agent_id).await?,
        })
    }

    async fn mode(&self, tenant_id: &str) -> ValidationMode {
        if let Some(mode) = self.mode_override {
            return mode;
        }
        match read_tenant_validation_mode(&self.pool, tenant_id).await {
            Ok(mode) => {
                let mode = mode.unwrap_or_default();
                self.last_mode.insert(tenant_id.to_string(), mode);
                mode
            }
            Err(e) => {
                let last = self.last_mode.get(tenant_id).map(|m| *m);
                tracing::warn!(
                    tenant_id, error = %e, last_known = ?last,
                    "policy schema: the tenant's validation mode could not be read — using the last mode read (warn when none was)"
                );
                last.unwrap_or_default()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dimensions_from_a_typed_definition() {
        let definition = serde_json::json!({
            "version": 1,
            "dimensions": [
                { "name": "account_id", "source": { "kind": "header", "header": "X-Account" },
                  "cedar": { "attribute": "account" } },
                { "name": "seats", "source": { "kind": "header", "header": "X-Seats" },
                  "cedar": { "attribute": "seats", "type": "Long" } },
                { "name": "env", "source": { "kind": "header", "header": "X-Env" },
                  "cedar": { "attribute": "environment", "type": "String", "enum": ["prod", "dev"] } },
                { "name": "unbound", "source": { "kind": "header", "header": "X-U" } }
            ]
        })
        .to_string();
        let dims = dimensions_from_schema_definition(&definition);
        let names: Vec<&str> = dims.iter().map(|d| d.attribute.as_str()).collect();
        assert_eq!(names, ["account", "seats", "environment"]);
        assert_eq!(dims[0].ty, OverlayType::String);
        assert_eq!(dims[1].ty, OverlayType::Long);
        assert_eq!(
            dims[2].enum_values.as_deref(),
            Some(&["prod".to_string(), "dev".to_string()][..])
        );
    }

    #[test]
    fn dimensions_from_a_definition_the_typed_schema_refuses() {
        // No `source` (the typed schema requires one) and no `version`.
        let definition = serde_json::json!({
            "dimensions": [
                { "name": "bot_id", "cedar": { "attribute": "bot" } },
                { "name": "beta", "cedar": { "attribute": "beta", "cedar_type": "Boolean" } },
                { "name": "nameless", "cedar": { "attribute": "" } },
                { "name": "plain" }
            ]
        })
        .to_string();
        let dims = dimensions_from_schema_definition(&definition);
        assert_eq!(dims.len(), 2, "{dims:?}");
        assert_eq!(
            (dims[0].attribute.as_str(), dims[0].ty),
            ("bot", OverlayType::String)
        );
        assert_eq!(
            (dims[1].attribute.as_str(), dims[1].ty),
            ("beta", OverlayType::Bool)
        );
        for garbage in ["", "   ", "not json", "[]", "{\"dimensions\": 3}"] {
            assert!(
                dimensions_from_schema_definition(garbage).is_empty(),
                "{garbage:?}"
            );
        }
    }

    fn descriptor_body(id: &str, name: &str, arg: &str) -> String {
        serde_json::json!({
            "id": id, "source": "operator", "kind": "tool",
            "match": { "names": [name] },
            "args": { arg: { "type": "string" } }
        })
        .to_string()
    }

    #[test]
    fn descriptor_rows_are_ordered_agent_over_project_over_tenant() {
        let rows = vec![
            (
                "agent".to_string(),
                descriptor_body("a", "deploy", "from_agent"),
            ),
            (
                "tenant".to_string(),
                descriptor_body("t", "deploy", "from_tenant"),
            ),
            (
                "project".to_string(),
                descriptor_body("p", "deploy", "from_project"),
            ),
            ("tenant".to_string(), descriptor_body("t2", "other", "x")),
            ("tenant".to_string(), "{ not a descriptor".to_string()),
            // Parses, but is not a valid descriptor (it matches nothing).
            (
                "agent".to_string(),
                serde_json::json!({ "id": "bad", "kind": "tool", "match": {} }).to_string(),
            ),
        ];
        let descriptors = descriptors_from_rows("t", rows);
        let ids: Vec<&str> = descriptors.iter().map(|d| d.id.as_str()).collect();
        assert_eq!(ids, ["t", "t2", "p", "a"]);
        // The last one for a tool wins in the set the validator builds.
        let set = agentum_policy_model::descriptor::DescriptorSet::with_overrides(&descriptors);
        let resolved = set
            .resolve("deploy", None)
            .expect("deploy has a descriptor");
        assert_eq!(resolved.id, "a");
        assert!(resolved.args.contains_key("from_agent"));
    }

    #[test]
    fn env_mode_is_parsed_and_garbage_is_ignored() {
        // One test owns the variable (tests of a binary run in threads).
        std::env::set_var(POLICY_VALIDATION_MODE_ENV, "enforce");
        assert_eq!(validation_mode_from_env(), Some(ValidationMode::Enforce));
        std::env::set_var(POLICY_VALIDATION_MODE_ENV, " OFF ");
        assert_eq!(validation_mode_from_env(), Some(ValidationMode::Off));
        std::env::set_var(POLICY_VALIDATION_MODE_ENV, "strict");
        assert_eq!(validation_mode_from_env(), None);
        std::env::remove_var(POLICY_VALIDATION_MODE_ENV);
        assert_eq!(validation_mode_from_env(), None);
    }

    // ── Database-backed tests.
    //
    // `#[ignore]`d like the other SQL tests of this crate (the unit-test
    // run never needs a database). Run them with:
    //
    //   cargo test -p agentum-authz --lib storage::overlay -- --ignored
    //
    // Each test works in a schema of its own that holds only the tables
    // the provider reads, with the column types the workspace migrations
    // give them (`001`/`113` agents, `020` tenants, `040` tenant_settings,
    // `100`/`134` agent_schemas). The whole migration chain is not run: it
    // can not be applied to an empty schema (`116` alters a table that
    // `120` creates), and R23's own table and column come from another
    // work package, so the tests that need them create them from the
    // spec's DDL. The schema is dropped when the test passes.

    async fn setup_db() -> (sqlx::AnyPool, String) {
        sqlx::any::install_default_drivers();
        let db_url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| {
            "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string()
        });
        // One connection, so the `search_path` below holds for every query.
        let pool = sqlx::any::AnyPoolOptions::new()
            .max_connections(1)
            .connect(&db_url)
            .await
            .expect("connect to TEST_DATABASE_URL");
        let schema = format!("test_{}", uuid::Uuid::new_v4().simple());
        for statement in [
            format!("CREATE SCHEMA \"{schema}\""),
            // Only this schema: nothing in `public` is read or changed.
            format!("SET search_path TO \"{schema}\""),
            "CREATE TABLE tenants (tenant_id TEXT NOT NULL PRIMARY KEY, name TEXT NOT NULL)"
                .to_string(),
            "CREATE TABLE tenant_settings ( \
                 tenant_id TEXT PRIMARY KEY REFERENCES tenants(tenant_id) ON DELETE CASCADE, \
                 allow_scoped_admin SMALLINT)"
                .to_string(),
            "CREATE TABLE agents ( \
                 agent_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id UUID)"
                .to_string(),
            "CREATE TABLE agent_schemas ( \
                 tenant_id UUID NOT NULL, agent_id UUID NOT NULL, version INTEGER NOT NULL, \
                 definition JSONB NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), \
                 applied_at TIMESTAMPTZ, retired_at TIMESTAMPTZ, \
                 PRIMARY KEY (tenant_id, agent_id, version))"
                .to_string(),
        ] {
            sqlx::query(&statement)
                .execute(&pool)
                .await
                .unwrap_or_else(|e| panic!("test schema setup `{statement}`: {e}"));
        }
        (pool, schema)
    }

    async fn drop_schema(pool: &sqlx::AnyPool, schema: &str) {
        sqlx::query(&format!("DROP SCHEMA \"{schema}\" CASCADE"))
            .execute(pool)
            .await
            .expect("drop the test schema");
    }

    async fn install_live_schema(pool: &sqlx::AnyPool, tenant: uuid::Uuid, agent: uuid::Uuid) {
        let definition = serde_json::json!({
            "version": 1,
            "dimensions": [
                { "name": "account_id", "source": { "kind": "header", "header": "X-Account" },
                  "cedar": { "attribute": "account" } }
            ]
        });
        sqlx::query(
            "INSERT INTO agent_schemas (tenant_id, agent_id, version, definition, applied_at) \
             VALUES ($1::uuid, $2::uuid, 1, $3::jsonb, NOW())",
        )
        .bind(tenant.to_string())
        .bind(agent.to_string())
        .bind(definition.to_string())
        .execute(pool)
        .await
        .expect("install agent_schemas row");
    }

    /// A database older than R23's migrations: no `tool_descriptors`, no
    /// `policy_validation_mode`. The overlay is the identity dimensions
    /// and the mode is `warn`; nothing errors.
    #[tokio::test]
    #[ignore = "requires live Postgres via TEST_DATABASE_URL"]
    async fn overlay_and_mode_without_the_r23_tables() {
        // The test schema has no `tool_descriptors` table and no
        // `policy_validation_mode` column: the pre-R23 state.
        let (pool, schema) = setup_db().await;
        let (tenant, agent) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        install_live_schema(&pool, tenant, agent).await;

        let provider = PgSchemaOverlayProvider::with_mode_override(pool.clone(), None);
        let overlay = provider
            .overlay(&tenant.to_string(), &agent.to_string())
            .await
            .expect("overlay");
        assert_eq!(overlay.dimensions.len(), 1);
        assert_eq!(overlay.dimensions[0].attribute, "account");
        assert!(overlay.descriptors.is_empty());
        assert_eq!(
            provider.mode(&tenant.to_string()).await,
            ValidationMode::Warn
        );

        // An agent with no schema, and ids that are not UUIDs.
        let other = uuid::Uuid::new_v4().to_string();
        let empty = provider
            .overlay(&tenant.to_string(), &other)
            .await
            .expect("overlay");
        assert_eq!(empty, SchemaOverlay::default());
        let empty = provider
            .overlay("not-a-uuid", "agent-1")
            .await
            .expect("overlay");
        assert_eq!(empty, SchemaOverlay::default());
        drop_schema(&pool, &schema).await;
    }

    /// With the R23 table and column (created here from the spec's DDL, in
    /// this test's own schema): descriptors by scope, and the stored mode.
    #[tokio::test]
    #[ignore = "requires live Postgres via TEST_DATABASE_URL"]
    async fn overlay_reads_descriptors_and_mode() {
        let (pool, schema) = setup_db().await;
        let tenant = uuid::Uuid::new_v4().to_string();
        let agent = uuid::Uuid::new_v4().to_string();
        let project = uuid::Uuid::new_v4().to_string();
        let other_project = uuid::Uuid::new_v4().to_string();
        let other_tenant = uuid::Uuid::new_v4().to_string();
        // The agent belongs to `project`.
        sqlx::query(
            "INSERT INTO agents (agent_id, tenant_id, project_id) VALUES ($1, $2, $3::uuid)",
        )
        .bind(agent.as_str())
        .bind(tenant.as_str())
        .bind(project.as_str())
        .execute(&pool)
        .await
        .expect("insert agent");
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS tool_descriptors ( \
                 descriptor_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, \
                 scope_kind TEXT NOT NULL DEFAULT 'tenant', scope_id TEXT NOT NULL DEFAULT '', \
                 match_name TEXT, mcp_server TEXT, mcp_tool TEXT, kind TEXT NOT NULL, \
                 body TEXT NOT NULL, source TEXT NOT NULL, \
                 roles_confirmed INTEGER NOT NULL DEFAULT 0, enabled INTEGER NOT NULL DEFAULT 1, \
                 created_by TEXT NOT NULL DEFAULT '', \
                 created_at TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP), \
                 updated_at TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP))",
        )
        .execute(&pool)
        .await
        .expect("create tool_descriptors");
        sqlx::query(
            "ALTER TABLE tenant_settings ADD COLUMN IF NOT EXISTS policy_validation_mode TEXT",
        )
        .execute(&pool)
        .await
        .expect("add the mode column");

        for (id, t, scope_kind, scope_id, enabled, arg) in [
            ("d-tenant", &tenant, "tenant", "", 1, "from_tenant"),
            ("d-agent", &tenant, "agent", agent.as_str(), 1, "from_agent"),
            (
                "d-project",
                &tenant,
                "project",
                project.as_str(),
                1,
                "from_project",
            ),
            (
                "d-other-project",
                &tenant,
                "project",
                other_project.as_str(),
                1,
                "from_other_project",
            ),
            (
                "d-other-agent",
                &tenant,
                "agent",
                "someone-else",
                1,
                "from_other_agent",
            ),
            (
                "d-disabled",
                &tenant,
                "agent",
                agent.as_str(),
                0,
                "from_disabled",
            ),
            (
                "d-other-tenant",
                &other_tenant,
                "tenant",
                "",
                1,
                "from_other_tenant",
            ),
        ] {
            sqlx::query(
                "INSERT INTO tool_descriptors \
                     (descriptor_id, tenant_id, scope_kind, scope_id, match_name, kind, body, source, enabled) \
                 VALUES ($1, $2, $3, $4, 'deploy', 'tool', $5, 'operator', $6)",
            )
            .bind(id)
            .bind(t.as_str())
            .bind(scope_kind)
            .bind(scope_id)
            .bind(descriptor_body(id, "deploy", arg))
            .bind(enabled)
            .execute(&pool)
            .await
            .expect("insert descriptor");
        }

        let provider = PgSchemaOverlayProvider::with_mode_override(pool.clone(), None);
        let overlay = provider.overlay(&tenant, &agent).await.expect("overlay");
        let ids: Vec<&str> = overlay.descriptors.iter().map(|d| d.id.as_str()).collect();
        // Tenant first, then the agent's project, the agent's own last
        // (it wins); never another agent's or project's, a disabled one,
        // or another tenant's.
        assert_eq!(ids, ["d-tenant", "d-project", "d-agent"]);
        // An agent the database does not know has no project: tenant
        // descriptors only.
        let stranger = uuid::Uuid::new_v4().to_string();
        let overlay = provider.overlay(&tenant, &stranger).await.expect("overlay");
        let ids: Vec<&str> = overlay.descriptors.iter().map(|d| d.id.as_str()).collect();
        assert_eq!(ids, ["d-tenant"]);

        // The mode: unset → warn; stored → that; the override wins.
        assert_eq!(provider.mode(&tenant).await, ValidationMode::Warn);
        sqlx::query("INSERT INTO tenants (tenant_id, name) VALUES ($1, $2)")
            .bind(tenant.as_str())
            .bind(format!("r23-{tenant}"))
            .execute(&pool)
            .await
            .expect("insert tenant");
        sqlx::query(
            "INSERT INTO tenant_settings (tenant_id, policy_validation_mode) VALUES ($1, 'enforce')",
        )
        .bind(tenant.as_str())
        .execute(&pool)
        .await
        .expect("insert tenant_settings");
        assert_eq!(provider.mode(&tenant).await, ValidationMode::Enforce);
        assert_eq!(provider.mode(&other_tenant).await, ValidationMode::Warn);
        let forced =
            PgSchemaOverlayProvider::with_mode_override(pool.clone(), Some(ValidationMode::Off));
        assert_eq!(forced.mode(&tenant).await, ValidationMode::Off);
        drop_schema(&pool, &schema).await;
    }

    /// A read of the mode that fails (the database is unreachable during a
    /// reload) keeps the mode last read: an `enforce` tenant does not
    /// become a `warn` one for that reload.
    #[tokio::test]
    #[ignore = "requires live Postgres via TEST_DATABASE_URL"]
    async fn mode_read_error_keeps_the_last_mode() {
        let (pool, schema) = setup_db().await;
        let tenant = uuid::Uuid::new_v4().to_string();
        sqlx::query(
            "ALTER TABLE tenant_settings ADD COLUMN IF NOT EXISTS policy_validation_mode TEXT",
        )
        .execute(&pool)
        .await
        .expect("add the mode column");
        sqlx::query("INSERT INTO tenants (tenant_id, name) VALUES ($1, $2)")
            .bind(tenant.as_str())
            .bind(format!("r23-{tenant}"))
            .execute(&pool)
            .await
            .expect("insert tenant");
        sqlx::query(
            "INSERT INTO tenant_settings (tenant_id, policy_validation_mode) VALUES ($1, 'enforce')",
        )
        .bind(tenant.as_str())
        .execute(&pool)
        .await
        .expect("insert tenant_settings");

        let provider = PgSchemaOverlayProvider::with_mode_override(pool.clone(), None);
        assert_eq!(provider.mode(&tenant).await, ValidationMode::Enforce);
        // The database goes away.
        pool.close().await;
        assert!(read_tenant_validation_mode(&pool, &tenant).await.is_err());
        assert_eq!(provider.mode(&tenant).await, ValidationMode::Enforce);
        // A tenant never read before: the default.
        let other = uuid::Uuid::new_v4().to_string();
        assert_eq!(provider.mode(&other).await, ValidationMode::Warn);

        // Clean up through a pool of its own (and its own schema).
        let (cleanup, cleanup_schema) = setup_db().await;
        drop_schema(&cleanup, &schema).await;
        drop_schema(&cleanup, &cleanup_schema).await;
    }
}

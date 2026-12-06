//! WS-14a/E — DB-backed tests for `allowed_project_ids_for_audit`.
//!
//! Mirrors the pattern in `ws_role_grants_check.rs` — per-test schema
//! over a live Postgres, gated on `AGENTUM_PG_TEST_URL` /
//! `TEST_DATABASE_URL`. All cases are `#[ignore]` so they only run
//! under the integration tier (`make test-integration` with the env
//! vars set).
//!
//! The unit-side coverage for the env-var parser lives inline in
//! `crates/agentum-api/src/middleware/scope_access.rs`
//! (`allowed_project_ids_for_audit_tests`). This file exercises the
//! branches that need rows in `role_grants` / `group_memberships`.

use agentum_api::middleware::auth::{OperatorRole, PlatformRole};
use agentum_api::middleware::scope_access::allowed_project_ids_for_audit;
use uuid::Uuid;

const DEFAULT_DB_URL: &str = "postgres://agentum:agentum_secret@localhost:5432/agentum";

/// Build a per-test schema + AnyPool, mirroring `ws_role_grants_check.rs`.
async fn pg_pool_from_env() -> (sqlx::AnyPool, String) {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("error")),
        )
        .with_test_writer()
        .try_init();
    sqlx::any::install_default_drivers();
    let db_url = std::env::var("AGENTUM_PG_TEST_URL")
        .or_else(|_| std::env::var("TEST_DATABASE_URL"))
        .unwrap_or_else(|_| DEFAULT_DB_URL.to_string());
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect(&db_url)
        .await
        .expect("connect AGENTUM_PG_TEST_URL/TEST_DATABASE_URL");
    let schema = format!("test_{}", Uuid::new_v4().simple());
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
        .expect("run workspace migrations against test schema");
    (pool, schema)
}

async fn seed_tenant(pool: &sqlx::AnyPool) -> String {
    let tenant_id = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
        .bind(&tenant_id)
        .bind(format!("ws-14a-{}", &tenant_id[..8]))
        .execute(pool)
        .await
        .expect("insert tenant");
    tenant_id
}

/// Insert a direct (operator) project-plane grant of `role` on
/// `project_id`. Sufficient for the helper's "rows present" branch.
async fn grant_project_role(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    operator_email: &str,
    project_id: &str,
    role: &str,
) {
    sqlx::query(
        "INSERT INTO role_grants \
         (grant_id, tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id, granted_by_email) \
         VALUES ($1::uuid, $2, 'operator', $3, $4, 'project', $5, 'ws-14a-test@example.com')",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(tenant_id)
    .bind(operator_email)
    .bind(role)
    .bind(project_id)
    .execute(pool)
    .await
    .expect("insert role_grants");
}

// ─── Cases ─────────────────────────────────────────────────────────────

#[tokio::test]
#[ignore = "requires live Postgres (AGENTUM_PG_TEST_URL or TEST_DATABASE_URL)"]
async fn legacy_admin_returns_none() {
    // `OperatorRole::Admin` (legacy HMAC header path) ≥ Admin →
    // pre-WS-06 unrestricted audit visibility. Helper short-circuits
    // before touching role_grants.
    let (pool, _schema) = pg_pool_from_env().await;
    let tenant_id = seed_tenant(&pool).await;

    let result = allowed_project_ids_for_audit(
        &pool,
        "legacy-admin@example.com",
        &tenant_id,
        &OperatorRole::Admin,
        PlatformRole::None,
    )
    .await
    .expect("call helper");
    assert!(
        result.is_none(),
        "legacy Admin must return None (tenant-wide visibility); got {:?}",
        result
    );
}

#[tokio::test]
#[ignore = "requires live Postgres (AGENTUM_PG_TEST_URL or TEST_DATABASE_URL)"]
async fn project_scoped_returns_set() {
    // Direct project-plane grant of ProjectViewer on P → Ok(Some({P})).
    // ProjectViewer's static action set includes ProjectAuditRead, so
    // the helper's plane-gate keeps the row.
    let (pool, _schema) = pg_pool_from_env().await;
    let tenant_id = seed_tenant(&pool).await;

    let project_id = Uuid::new_v4().to_string();
    let operator = "viewer@example.com";
    grant_project_role(&pool, &tenant_id, operator, &project_id, "ProjectViewer").await;

    let result = allowed_project_ids_for_audit(
        &pool,
        operator,
        &tenant_id,
        &OperatorRole::Viewer,
        PlatformRole::None,
    )
    .await
    .expect("call helper");
    match result {
        Some(set) => {
            assert!(
                set.contains(&project_id),
                "expected allowed set to contain {project_id}; got {set:?}"
            );
            assert_eq!(set.len(), 1, "unexpected extra entries: {set:?}");
        }
        None => panic!("expected Some({{P}}); got None (would over-permit)"),
    }
}

#[tokio::test]
#[ignore = "requires live Postgres (AGENTUM_PG_TEST_URL or TEST_DATABASE_URL)"]
async fn empty_grants_strict_returns_empty_set() {
    // Greenfield Viewer with zero project-plane grants →
    // Ok(Some(empty)) so apply_scope_filter drops every row. Strict
    // deny-all is now the only behaviour; tenant-wide visibility
    // requires an explicit tenant-plane grant (e.g. TenantAuditor).
    let (pool, _schema) = pg_pool_from_env().await;
    let tenant_id = seed_tenant(&pool).await;

    let result = allowed_project_ids_for_audit(
        &pool,
        "fresh-viewer@example.com",
        &tenant_id,
        &OperatorRole::Viewer,
        PlatformRole::None,
    )
    .await
    .expect("call helper");

    match result {
        Some(set) => assert!(set.is_empty(), "expected empty set; got {set:?}"),
        None => panic!("strict default must return Some(empty); got None"),
    }
}

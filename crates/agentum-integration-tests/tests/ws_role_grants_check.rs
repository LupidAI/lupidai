//! WS-CLEANUP §A — Database-level CHECK for §5.6 forbidden-role-on-group.
//!
//! Migration `migrations/124_role_grants_forbidden_for_groups.sql` installs a
//! `CHECK` constraint refusing any `role_grants` row where
//! `grantee_kind = 'group' AND role IN ('TenantSuperAdmin','TenantAuditor')`.
//! The application layer at `crates/agentum-api/src/routes/groups.rs:1435`
//! already returns 422 for the same invariant; this is the defense-in-depth
//! layer that closes the raw-SQL bypass path. These tests exercise the
//! constraint directly via `sqlx::AnyPool` (the same pool the API uses).
//!
//! All three tests are `#[ignore]` so they only run under the
//! `AGENTUM_PG_TEST_URL` (or `TEST_DATABASE_URL`) live-Postgres harness.

use uuid::Uuid;

const DEFAULT_DB_URL: &str = "postgres://agentum:agentum_secret@localhost:5432/agentum";

/// Build a per-test schema + AnyPool, mirroring `ws11_addon_management_http.rs`.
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

/// Seed a minimal tenant row. The `role_grants` rows we insert below carry
/// `tenant_id` as TEXT, so the value just needs to exist + be referentially
/// valid for `groups.tenant_id` (FK -> `tenants.tenant_id`).
async fn seed_tenant(pool: &sqlx::AnyPool) -> String {
    let tenant_id = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
        .bind(&tenant_id)
        .bind(format!("ws-cleanup-{}", &tenant_id[..8]))
        .execute(pool)
        .await
        .expect("insert tenant");
    tenant_id
}

/// Seed a minimal group row under `tenant_id`. Returns the UUID as a string
/// (the `role_grants.grantee_id` column is TEXT).
async fn seed_group(pool: &sqlx::AnyPool, tenant_id: &str) -> String {
    let group_id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO groups (group_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1::uuid, $2, $3, $4, 'ws-cleanup@example.com')",
    )
    .bind(&group_id)
    .bind(tenant_id)
    .bind(format!("group-{}", &group_id[..8]))
    .bind(format!("group-{}", &group_id[..8]))
    .execute(pool)
    .await
    .expect("insert group");
    group_id
}

/// Assert that the captured sqlx error is a CHECK-constraint violation
/// (SQLSTATE 23514) carrying our constraint name in the message.
fn assert_is_check_violation(err: &sqlx::Error) {
    let db_err = err.as_database_error().expect("database error");
    assert_eq!(
        db_err.code().as_deref(),
        Some("23514"),
        "expected SQLSTATE 23514 (check_violation); got code={:?} message={}",
        db_err.code(),
        db_err.message()
    );
    assert!(
        db_err
            .message()
            .contains("role_grants_no_forbidden_group_roles"),
        "expected error to name the CHECK constraint; got: {}",
        db_err.message()
    );
}

#[tokio::test]
#[ignore = "requires live Postgres; AGENTUM_PG_TEST_URL"]
async fn raw_insert_tenant_auditor_on_group_rejected_by_check() {
    let (pool, _schema) = pg_pool_from_env().await;
    let tenant_id = seed_tenant(&pool).await;
    let group_id = seed_group(&pool, &tenant_id).await;
    let err = sqlx::query(
        "INSERT INTO role_grants \
            (grant_id, tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id, granted_by_email, granted_at) \
         VALUES ($1::uuid, $2, 'group', $3, 'TenantAuditor', 'tenant', $2, 'ws-cleanup@example.com', NOW())",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&tenant_id)
    .bind(&group_id)
    .execute(&pool)
    .await
    .expect_err("CHECK must reject this INSERT");
    assert_is_check_violation(&err);
}

#[tokio::test]
#[ignore = "requires live Postgres; AGENTUM_PG_TEST_URL"]
async fn raw_insert_tenant_super_admin_on_group_rejected_by_check() {
    let (pool, _schema) = pg_pool_from_env().await;
    let tenant_id = seed_tenant(&pool).await;
    let group_id = seed_group(&pool, &tenant_id).await;
    let err = sqlx::query(
        "INSERT INTO role_grants \
            (grant_id, tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id, granted_by_email, granted_at) \
         VALUES ($1::uuid, $2, 'group', $3, 'TenantSuperAdmin', 'tenant', $2, 'ws-cleanup@example.com', NOW())",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&tenant_id)
    .bind(&group_id)
    .execute(&pool)
    .await
    .expect_err("CHECK must reject this INSERT");
    assert_is_check_violation(&err);
}

/// Regression: the constraint must NOT affect operator grantees. The
/// canonical compliance-officer flow grants `TenantAuditor` to a named
/// human (grantee_kind='operator'); that path must still succeed.
#[tokio::test]
#[ignore = "requires live Postgres; AGENTUM_PG_TEST_URL"]
async fn raw_insert_tenant_auditor_on_operator_grantee_allowed() {
    let (pool, _schema) = pg_pool_from_env().await;
    let tenant_id = seed_tenant(&pool).await;
    let operator_email = "compliance.officer@ws-cleanup.example";
    sqlx::query(
        "INSERT INTO role_grants \
            (grant_id, tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id, granted_by_email, granted_at) \
         VALUES ($1::uuid, $2, 'operator', $3, 'TenantAuditor', 'tenant', $2, 'ws-cleanup@example.com', NOW())",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&tenant_id)
    .bind(operator_email)
    .execute(&pool)
    .await
    .expect("operator-grantee TenantAuditor INSERT must succeed");
}

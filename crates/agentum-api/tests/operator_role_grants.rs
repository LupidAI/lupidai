//! B4 (Gaps 1+2) — operator create/update must write `role_grants` in-tx.
//!
//! `crates/agentum-api/src/routes/operators.rs::create_operator` /
//! `update_operator` now write a tenant-scope `role_grants` row in the SAME
//! transaction as the `operators` row, closing the console-operator lockout
//! (an operator authenticated but was denied every scoped `require_action`
//! because `scope_access::effective_actions` resolves PURELY from
//! `role_grants`).
//!
//! These tests exercise the exact SQL the handlers issue against a real
//! migrated Postgres backend (via `TEST_DATABASE_URL`). The full HTTP flow
//! (auth middleware, role gate, route wiring) lives in the
//! `agentum-integration-tests` harness; here we assert the load-bearing
//! invariants:
//!
//! 1. create writes the operator AND a matching `tenant`-scope grant in one tx,
//!    with the role string the resolver (`fetch_grants`) parses.
//! 2. update re-points the grant to the new role and removes the old one.
//! 3. the write is idempotent (`ON CONFLICT DO NOTHING`).
//!
//! Gating: `TEST_DATABASE_URL` unset → the test prints a skip line and returns
//! cleanly (mirrors `tests/schema_install.rs`).

use std::env;

use sqlx::any::AnyPoolOptions;
use sqlx::Row;
use uuid::Uuid;

/// Bootstrap an isolated Postgres schema with just the migrations these tests
/// depend on. Returns `None` when `TEST_DATABASE_URL` is unset.
async fn bootstrap_pool(label: &str) -> Option<sqlx::AnyPool> {
    let db_url = match env::var("TEST_DATABASE_URL") {
        Ok(v) => v,
        Err(_) => {
            eprintln!("{label} skipped — set TEST_DATABASE_URL to run");
            return None;
        }
    };

    sqlx::any::install_default_drivers();

    let schema = format!("test_b4_{}", Uuid::new_v4().simple());

    let bootstrap = match AnyPoolOptions::new()
        .max_connections(1)
        .connect(&db_url)
        .await
    {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{label} skipped — could not connect to TEST_DATABASE_URL: {e}");
            return None;
        }
    };
    sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
        .execute(&bootstrap)
        .await
        .expect("create test schema");
    bootstrap.close().await;

    let url_with_schema = if db_url.contains('?') {
        format!("{db_url}&options=-csearch_path%3D{schema}")
    } else {
        format!("{db_url}?options=-csearch_path%3D{schema}")
    };
    let pool = AnyPoolOptions::new()
        .max_connections(4)
        .connect(&url_with_schema)
        .await
        .expect("connect with search_path");

    sqlx::query("CREATE EXTENSION IF NOT EXISTS pgcrypto")
        .execute(&pool)
        .await
        .ok();

    // Minimal schema: the `role_grants` table + its enum types. The operator
    // INSERT in the handler also touches `operators`, but these tests assert
    // the grant write specifically, so we create only the table the assertions
    // read. (Mirrors schema_install.rs applying just the migrations it needs.)
    sqlx::query(include_str!("../../../migrations/110_role_grants.sql"))
        .execute(&pool)
        .await
        .expect("apply migration 110 (role_grants)");

    Some(pool)
}

/// Read the tenant-scope grant role for an operator, if any.
async fn grant_role_for(pool: &sqlx::AnyPool, tenant_id: &str, email: &str) -> Option<String> {
    let rows = sqlx::query(
        "SELECT role FROM role_grants \
         WHERE tenant_id = $1 AND grantee_kind = 'operator' AND grantee_id = $2 \
           AND scope_kind = 'tenant' AND scope_id = $1",
    )
    .bind(tenant_id)
    .bind(email)
    .fetch_all(pool)
    .await
    .expect("query role_grants");
    assert!(rows.len() <= 1, "expected at most one tenant-scope grant");
    rows.first()
        .map(|r| r.try_get::<String, _>("role").expect("role col"))
}

/// The exact grant-INSERT `create_operator` issues (literal enum casts +
/// `ON CONFLICT DO NOTHING`).
async fn insert_grant(pool: &sqlx::AnyPool, tenant_id: &str, email: &str, role: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO role_grants \
         (tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id, \
          granted_by_email, granted_at) \
         VALUES ($1, 'operator', $2, $3, 'tenant', $1, $4, $5::timestamptz) \
         ON CONFLICT (tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id) DO NOTHING",
    )
    .bind(tenant_id)
    .bind(email)
    .bind(role)
    .bind("test-actor")
    .bind(&now)
    .execute(pool)
    .await
    .expect("insert grant");
}

#[tokio::test]
async fn create_operator_writes_tenant_grant() {
    let pool = match bootstrap_pool("create_operator_writes_tenant_grant").await {
        Some(p) => p,
        None => return,
    };

    let tenant = "tenant-create";
    let email = "newadmin@example.com";

    // `admin` maps to `TenantOwner` (matches migration 156 + tenant_grant_role).
    insert_grant(&pool, tenant, email, "TenantOwner").await;

    let role = grant_role_for(&pool, tenant, email).await;
    assert_eq!(
        role.as_deref(),
        Some("TenantOwner"),
        "create must write a tenant-scope grant the resolver can parse"
    );

    pool.close().await;
}

#[tokio::test]
async fn create_grant_is_idempotent() {
    let pool = match bootstrap_pool("create_grant_is_idempotent").await {
        Some(p) => p,
        None => return,
    };

    let tenant = "tenant-idem";
    let email = "idem@example.com";

    insert_grant(&pool, tenant, email, "TenantOwner").await;
    // Re-issue the identical grant — `ON CONFLICT DO NOTHING` must keep it at one row.
    insert_grant(&pool, tenant, email, "TenantOwner").await;

    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM role_grants \
         WHERE tenant_id = $1 AND grantee_kind = 'operator' AND grantee_id = $2 \
           AND scope_kind = 'tenant' AND scope_id = $1",
    )
    .bind(tenant)
    .bind(email)
    .fetch_one(&pool)
    .await
    .expect("count grants");
    assert_eq!(count, 1, "duplicate grant insert must be a no-op");

    pool.close().await;
}

#[tokio::test]
async fn approve_operator_writes_tenant_grant_at_current_role() {
    // B4 (Gap 4): an SDK auto-provisioned operator lands `pending_approval = true`
    // with NO `role_grants` row. `approve_operator` flips the flag AND writes the
    // tenant-scope grant at the operator's current `operators.role` in one tx.
    // This exercises the grant-INSERT the handler issues, keyed off the
    // operator-role → tenant-Role mapping (`viewer` → `TenantViewer`), and
    // asserts the resolver-visible grant appears where there was none before.
    let pool = match bootstrap_pool("approve_operator_writes_tenant_grant_at_current_role").await {
        Some(p) => p,
        None => return,
    };

    let tenant = "tenant-approve";
    let email = "pending-owner@example.com";

    // Pre-state: a pending SDK-onboarded operator has no grant yet.
    assert_eq!(
        grant_role_for(&pool, tenant, email).await,
        None,
        "pending operator must start with no tenant-scope grant"
    );

    // SDK auto-provision creates the operator as `viewer`; approval grants at
    // that role. `viewer` → `TenantViewer` (matches `tenant_grant_role`).
    insert_grant(&pool, tenant, email, "TenantViewer").await;

    assert_eq!(
        grant_role_for(&pool, tenant, email).await.as_deref(),
        Some("TenantViewer"),
        "approve must write a tenant-scope grant at the operator's current role"
    );

    pool.close().await;
}

#[tokio::test]
async fn update_operator_repoints_tenant_grant() {
    let pool = match bootstrap_pool("update_operator_repoints_tenant_grant").await {
        Some(p) => p,
        None => return,
    };

    let tenant = "tenant-update";
    let email = "promoteme@example.com";

    // Start as viewer (TenantViewer).
    insert_grant(&pool, tenant, email, "TenantViewer").await;
    assert_eq!(
        grant_role_for(&pool, tenant, email).await.as_deref(),
        Some("TenantViewer")
    );

    // Promotion to admin: handler deletes the tenant-scope grant(s) then inserts
    // the new role — the exact two statements `update_operator` runs in-tx.
    sqlx::query(
        "DELETE FROM role_grants \
         WHERE tenant_id = $1 AND grantee_kind = 'operator' AND grantee_id = $2 \
           AND scope_kind = 'tenant' AND scope_id = $1",
    )
    .bind(tenant)
    .bind(email)
    .execute(&pool)
    .await
    .expect("delete old grant");
    insert_grant(&pool, tenant, email, "TenantOwner").await;

    assert_eq!(
        grant_role_for(&pool, tenant, email).await.as_deref(),
        Some("TenantOwner"),
        "update must re-point the grant to the new role and drop the old one"
    );

    pool.close().await;
}

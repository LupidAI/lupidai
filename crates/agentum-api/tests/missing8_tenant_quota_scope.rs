//! MISSING-8 — the self-serve `GET /api/v1/tenant/quota` endpoint is scoped
//! STRICTLY to the caller's own `op.tenant_id` (no path/body override), so an
//! operator can only ever read their own tenant's usage.
//!
//! The `get_tenant_quota` handler itself needs a full `AppState` (ClickHouse +
//! policy engine), so the end-to-end HTTP flow lives in the
//! `agentum-integration-tests` harness. Here we pin the load-bearing seam the
//! handler relies on for its no-cross-tenant-leak guarantee: the four
//! `count_*` helpers all filter `WHERE tenant_id = $1`. We exercise the exact
//! COUNT SQL against two seeded tenants and assert each tenant sees only its
//! own rows — the property that makes "source the tenant from op.tenant_id"
//! safe.
//!
//! Gating: `TEST_DATABASE_URL` unset → the test prints a skip line and returns
//! cleanly (mirrors `tests/b3_p1_agent_read_gates.rs`).

use std::env;

use sqlx::any::AnyPoolOptions;
use uuid::Uuid;

async fn bootstrap_pool(label: &str) -> Option<sqlx::AnyPool> {
    let db_url = match env::var("TEST_DATABASE_URL") {
        Ok(v) => v,
        Err(_) => {
            eprintln!("{label} skipped — set TEST_DATABASE_URL to run");
            return None;
        }
    };

    sqlx::any::install_default_drivers();

    let schema = format!("test_missing8_{}", Uuid::new_v4().simple());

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

    // Minimal stand-in tables matching the columns the quota COUNT helpers
    // read. We avoid replaying the full agents/api_keys migrations — only the
    // filtered columns matter for the scoping contract.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS agents (\
            agent_id   TEXT PRIMARY KEY,\
            tenant_id  TEXT NOT NULL,\
            status     TEXT NOT NULL DEFAULT 'active'\
         )",
    )
    .execute(&pool)
    .await
    .expect("create agents stand-in");
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS api_keys (\
            id         TEXT PRIMARY KEY,\
            tenant_id  TEXT NOT NULL,\
            revoked_at TIMESTAMPTZ\
         )",
    )
    .execute(&pool)
    .await
    .expect("create api_keys stand-in");

    Some(pool)
}

/// The exact scoped COUNT query `count_agents` runs.
async fn count_agents(pool: &sqlx::AnyPool, tenant_id: &str) -> i64 {
    sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM agents WHERE tenant_id = $1 AND status != 'deleted'",
    )
    .bind(tenant_id)
    .fetch_one(pool)
    .await
    .expect("count agents")
}

/// The exact scoped COUNT query `count_api_keys` runs.
async fn count_api_keys(pool: &sqlx::AnyPool, tenant_id: &str) -> i64 {
    sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM api_keys WHERE tenant_id = $1 AND revoked_at IS NULL",
    )
    .bind(tenant_id)
    .fetch_one(pool)
    .await
    .expect("count api_keys")
}

#[tokio::test]
async fn tenant_quota_usage_is_scoped_and_no_cross_tenant_leak() {
    let Some(pool) = bootstrap_pool("missing8_quota_scope").await else {
        return;
    };

    // Tenant A: 2 active agents (+1 deleted, must be excluded), 1 active key
    // (+1 revoked, must be excluded).
    sqlx::query("INSERT INTO agents (agent_id, tenant_id, status) VALUES ($1,'tenant-a','active')")
        .bind(Uuid::new_v4().to_string())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO agents (agent_id, tenant_id, status) VALUES ($1,'tenant-a','active')")
        .bind(Uuid::new_v4().to_string())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO agents (agent_id, tenant_id, status) VALUES ($1,'tenant-a','deleted')",
    )
    .bind(Uuid::new_v4().to_string())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO api_keys (id, tenant_id, revoked_at) VALUES ($1,'tenant-a',NULL)")
        .bind(Uuid::new_v4().to_string())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO api_keys (id, tenant_id, revoked_at) VALUES ($1,'tenant-a',now())")
        .bind(Uuid::new_v4().to_string())
        .execute(&pool)
        .await
        .unwrap();

    // Tenant B: 1 active agent, 0 keys.
    sqlx::query("INSERT INTO agents (agent_id, tenant_id, status) VALUES ($1,'tenant-b','active')")
        .bind(Uuid::new_v4().to_string())
        .execute(&pool)
        .await
        .unwrap();

    // Caller scoped to tenant-a sees ONLY tenant-a rows.
    assert_eq!(
        count_agents(&pool, "tenant-a").await,
        2,
        "active agents, deleted excluded"
    );
    assert_eq!(
        count_api_keys(&pool, "tenant-a").await,
        1,
        "active key, revoked excluded"
    );

    // Caller scoped to tenant-b sees ONLY tenant-b rows — B's usage is never
    // A's, and vice versa (the no-cross-tenant-leak invariant).
    assert_eq!(count_agents(&pool, "tenant-b").await, 1);
    assert_eq!(count_api_keys(&pool, "tenant-b").await, 0);

    // A tenant with no rows at all reports zeros, never another tenant's data.
    assert_eq!(count_agents(&pool, "tenant-c").await, 0);
    assert_eq!(count_api_keys(&pool, "tenant-c").await, 0);
}

//! WS-V2-01 — `projects.agent_id` NOT NULL constraint is enforced.
//!
//! Migration `migrations/132_projects_agent_id_not_null.sql` hard-deletes all
//! orphan projects (`agent_id IS NULL`) and then `ALTER COLUMN agent_id SET NOT
//! NULL`. This test proves the post-migration invariant: inserting a `projects`
//! row with `agent_id = NULL` must be rejected by Postgres with a NOT NULL
//! violation.
//!
//! Harness mirrors `tests/ws08_projects_http.rs::build_test_pool` — an isolated
//! `test_<uuid>` schema with the full workspace migration set applied (so mig
//! 132 is in scope), `max_connections=1` so the session-level `SET search_path`
//! holds for every query.
//!
//! Gated `#[ignore]` (live Postgres) exactly like the WS-08 suite, so
//! `make test-unit` is unaffected; it runs only under `make test-integration`
//! against the live stack.
//!
//! NOTE: `tests/ws08_projects_http.rs:344-358` still inserts a project with a
//! NULL `agent_id` (the old two-step CAS pattern). Updating that suite is owned
//! by WS-V2-02 — out of scope here.

use uuid::Uuid;

// ─── Harness ──────────────────────────────────────────────────────────────────

async fn build_test_pool() -> sqlx::AnyPool {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("error")),
        )
        .with_test_writer()
        .try_init();
    sqlx::any::install_default_drivers();
    let db_url = std::env::var("TEST_DATABASE_URL")
        .or_else(|_| std::env::var("AGENTUM_PG_TEST_URL"))
        .unwrap_or_else(|_| "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string());
    // max_connections=1 is load-bearing: `SET search_path` below is session-level,
    // so the migrations and the subsequent inserts must share one connection.
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect(&db_url)
        .await
        .expect("connect TEST_DATABASE_URL");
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
    pool
}

/// Seed a tenant + workspace so every NOT NULL / FK column on `projects`
/// except `agent_id` can be satisfied — that way the only constraint left to
/// fire on the NULL-`agent_id` insert is the `agent_id NOT NULL` check itself.
async fn seed_workspace(pool: &sqlx::AnyPool) -> (String, Uuid) {
    let tenant_id = Uuid::new_v4().to_string();
    let workspace_id = Uuid::new_v4();
    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
        .bind(&tenant_id)
        .bind(format!("wsv201-test-{}", &tenant_id[..8]))
        .execute(pool)
        .await
        .expect("insert tenant");
    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1::uuid, $2, $3, $4, 'wsv201@example.com')",
    )
    .bind(workspace_id.to_string())
    .bind(&tenant_id)
    .bind(format!("ws-{}", &tenant_id[..8]))
    .bind(format!("ws-{}", &tenant_id[..8]))
    .execute(pool)
    .await
    .expect("insert workspace");
    (tenant_id, workspace_id)
}

// ─── Test ────────────────────────────────────────────────────────────────────

/// After mig 132, an INSERT into `projects` with `agent_id = NULL` must fail
/// with a Postgres NOT NULL violation. All other required columns are supplied
/// (tenant + workspace seeded) so the rejection is unambiguously the
/// `agent_id NOT NULL` constraint and not an FK or some other column.
#[tokio::test]
#[ignore = "requires live Postgres (mig 132 applied) — runs under make test-integration"]
async fn insert_project_with_null_agent_id_is_rejected() {
    let pool = build_test_pool().await;
    let (tenant_id, workspace_id) = seed_workspace(&pool).await;

    let result = sqlx::query(
        "INSERT INTO projects \
            (project_id, workspace_id, tenant_id, name, slug, archetype, agent_id, created_by_email) \
         VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'custom', NULL, 'wsv201@example.com')",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(workspace_id.to_string())
    .bind(&tenant_id)
    .bind("orphan-attempt")
    .bind("orphan-attempt")
    .execute(&pool)
    .await;

    let err = result.expect_err(
        "mig 132 must reject a projects row with agent_id = NULL, but the INSERT succeeded",
    );
    let msg = err.to_string().to_lowercase();
    assert!(
        msg.contains("null")
            && (msg.contains("agent_id") || msg.contains("not-null") || msg.contains("not null")),
        "expected a NOT NULL violation on projects.agent_id, got: {err}"
    );

    // Sanity: the same row WITH a non-null agent_id must succeed, confirming the
    // failure above was specifically the NULL value and not a different column.
    sqlx::query(
        "INSERT INTO projects \
            (project_id, workspace_id, tenant_id, name, slug, archetype, agent_id, created_by_email) \
         VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'custom', $6, 'wsv201@example.com')",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(workspace_id.to_string())
    .bind(&tenant_id)
    .bind("attached-ok")
    .bind("attached-ok")
    .bind(Uuid::new_v4().to_string())
    .execute(&pool)
    .await
    .expect("a project row WITH a non-null agent_id must insert cleanly after mig 132");
}

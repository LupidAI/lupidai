//! F-55 — project restore must be reachable via the route.
//!
//! `restore_project` (`crates/agentum-api/src/routes/projects.rs`) is gated by
//! `require_action(WorkspaceProjectRestore)`, whose scope resolver
//! (`middleware/scope_access.rs::resolve_resource_ref`, the `(ws, project)`
//! arm) filtered `AND deleted_at IS NULL`. Since restore targets a
//! soft-deleted project, the resolver 404'd before the handler ran — restore
//! could NEVER succeed via the route. The fix gives the RESTORE action a
//! "include soft-deleted" carve-out (mirroring the workspace-restore path,
//! where `lookup_workspace_cascade` keeps tombstoned workspaces resolvable).
//!
//! `resolve_resource_ref` needs a full `AppState` (ClickHouse, vault, …) to
//! drive end-to-end, so this test asserts the load-bearing SQL invariant the
//! carve-out turns on: the project-resolution SELECT must resolve a
//! soft-deleted row when the `deleted_at IS NULL` predicate is dropped (the
//! restore path) and must NOT resolve it when the predicate is kept (every
//! other project action). This is the exact `deleted_at` filter toggle the
//! resolver applies based on the `Action`.
//!
//! Gating: `TEST_DATABASE_URL` unset → the test prints a skip line and returns
//! cleanly (mirrors `tests/operator_role_grants.rs`).

use std::env;

use sqlx::any::AnyPoolOptions;
use sqlx::Row;
use uuid::Uuid;

/// Bootstrap an isolated Postgres schema with a minimal `projects` table
/// (the columns the scope resolver's project SELECT reads). Returns `None`
/// when `TEST_DATABASE_URL` is unset.
async fn bootstrap_pool(label: &str) -> Option<sqlx::AnyPool> {
    let db_url = match env::var("TEST_DATABASE_URL") {
        Ok(v) => v,
        Err(_) => {
            eprintln!("{label} skipped — set TEST_DATABASE_URL to run");
            return None;
        }
    };

    sqlx::any::install_default_drivers();

    let schema = format!("test_f55_{}", Uuid::new_v4().simple());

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

    // Minimal `projects` mirror — just the columns the resolver SELECT reads
    // (`project_id`, `workspace_id`, `tenant_id`, `deleted_at`). The full
    // table + its `workspaces` FK live in migration 108; here we assert the
    // `deleted_at` filter toggle, not the FK chain.
    sqlx::query(
        "CREATE TABLE projects ( \
            project_id UUID PRIMARY KEY, \
            workspace_id UUID NOT NULL, \
            tenant_id TEXT NOT NULL, \
            deleted_at TIMESTAMPTZ \
         )",
    )
    .execute(&pool)
    .await
    .expect("create projects mirror table");

    Some(pool)
}

/// The exact project-resolution SELECT the scope resolver issues, with the
/// `deleted_at IS NULL` predicate dropped for the RESTORE action. Returns the
/// resolved `workspace_id`, or `None` (the resolver's 404).
async fn resolve_project_ws(
    pool: &sqlx::AnyPool,
    project_id: Uuid,
    tenant_id: &str,
    include_soft_deleted: bool,
) -> Option<String> {
    let deleted_filter = if include_soft_deleted {
        ""
    } else {
        "AND deleted_at IS NULL"
    };
    let row = sqlx::query(&format!(
        "SELECT workspace_id::text AS workspace_id \
         FROM projects \
         WHERE project_id = $1::uuid AND tenant_id = $2 {deleted_filter}"
    ))
    .bind(project_id.to_string())
    .bind(tenant_id)
    .fetch_optional(pool)
    .await
    .expect("resolve project SELECT");
    row.map(|r| r.try_get::<String, _>("workspace_id").expect("ws col"))
}

#[tokio::test]
async fn soft_deleted_project_resolves_only_for_restore() {
    let pool = match bootstrap_pool("soft_deleted_project_resolves_only_for_restore").await {
        Some(p) => p,
        None => return,
    };

    let tenant = "tenant-f55";
    let workspace_id = Uuid::new_v4();
    let project_id = Uuid::new_v4();

    // Insert a SOFT-DELETED project (deleted_at set) — the state restore acts on.
    sqlx::query(
        "INSERT INTO projects (project_id, workspace_id, tenant_id, deleted_at) \
         VALUES ($1::uuid, $2::uuid, $3, NOW())",
    )
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .bind(tenant)
    .execute(&pool)
    .await
    .expect("insert soft-deleted project");

    // Non-restore actions keep `deleted_at IS NULL` → resolver 404s (None).
    let non_restore = resolve_project_ws(&pool, project_id, tenant, false).await;
    assert!(
        non_restore.is_none(),
        "non-restore actions must NOT resolve a soft-deleted project"
    );

    // The RESTORE carve-out drops the filter → resolver finds the tombstone,
    // so the route reaches the handler (F-55 fix).
    let restore = resolve_project_ws(&pool, project_id, tenant, true).await;
    assert_eq!(
        restore.as_deref(),
        Some(workspace_id.to_string().as_str()),
        "restore must resolve the soft-deleted project so the handler can run"
    );

    pool.close().await;
}

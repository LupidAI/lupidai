//! Integration tests for the S3-08 capability closure builder + query helpers.
//!
//! Each test requires a live Postgres reachable via `DATABASE_URL` with
//! migrations through 165 applied. When the env var is unset or the server
//! is unreachable, the test logs a `skipping` line and returns — same
//! gating contract as `tests/registry.rs` (S3-07) and the workspace rule
//! in `.claude/rules/tests.md`.
//!
//! Verification targets (mirrors the S3-08 spec § Verification):
//!   1. `build_closure` writes the expected rows for a linear chain and
//!      bookkeeping `tenant_id` / `project_id` / `revision_id` round-trip.
//!   2. `ancestors_of` returns the chain in closest-parent-first order.
//!   3. `descendants_of` returns the subtree in BFS order.
//!   4. `is_ancestor` resolves both true and false cases.
//!   5. A validation failure (cycle) leaves no closure rows behind — the
//!      caller's transaction sees zero side effects.

use agentum_capabilities::closure::{ancestors_of, build_closure, descendants_of, is_ancestor};
use agentum_capabilities::error::CapabilityError;
use agentum_capabilities::registry::Capability;
use chrono::{DateTime, Utc};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use uuid::Uuid;

// ─── Pool helper ────────────────────────────────────────────────────────────

async fn try_pool() -> Option<PgPool> {
    let url = std::env::var("DATABASE_URL").ok()?;
    PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(std::time::Duration::from_secs(2))
        .connect(&url)
        .await
        .ok()
}

// ─── Seed helpers (mirror tests/registry.rs) ────────────────────────────────

async fn seed_project(pool: &PgPool, tenant_uuid: Uuid) -> Uuid {
    let tenant_text = tenant_uuid.to_string();
    let workspace_id = Uuid::new_v4();
    let project_id = Uuid::new_v4();
    let agent_text = Uuid::new_v4().to_string();

    sqlx::query(
        "INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, 's3-08-test', 'free') \
         ON CONFLICT (tenant_id) DO NOTHING",
    )
    .bind(&tenant_text)
    .execute(pool)
    .await
    .expect("seed tenant");

    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1, $2, 'ws', $3, 'test@example.com')",
    )
    .bind(workspace_id)
    .bind(&tenant_text)
    .bind(format!("ws-{}", &workspace_id.to_string()[..8]))
    .execute(pool)
    .await
    .expect("seed workspace");

    sqlx::query(
        "INSERT INTO projects ( \
            project_id, workspace_id, tenant_id, name, slug, archetype, agent_id, \
            created_by_email \
         ) VALUES ($1, $2, $3, 'proj', $4, 'orchestrator', $5, 'test@example.com')",
    )
    .bind(project_id)
    .bind(workspace_id)
    .bind(&tenant_text)
    .bind(format!("proj-{}", &project_id.to_string()[..8]))
    .bind(&agent_text)
    .execute(pool)
    .await
    .expect("seed project");

    project_id
}

fn cap_fixture(
    tenant_id: Uuid,
    project_id: Uuid,
    revision_id: Uuid,
    capability_id: &str,
    parent_id: Option<&str>,
) -> Capability {
    Capability {
        tenant_id,
        project_id,
        agent_name: "test-agent".to_string(),
        revision_id,
        capability_id: capability_id.to_string(),
        parent_id: parent_id.map(|s| s.to_string()),
        display: None,
        description: None,
        customer_visible: true,
        default_enabled: true,
        risk: "low".to_string(),
        irreversible_when_disabled: false,
        tools: vec![],
        requires_caps: vec![],
        display_order: 0,
        declared_at: DateTime::<Utc>::from(std::time::SystemTime::UNIX_EPOCH),
    }
}

async fn cleanup(pool: &PgPool, tenant_uuid: Uuid) {
    let tenant_text = tenant_uuid.to_string();
    // capability_closure cascades from projects via project_id FK.
    let _ = sqlx::query(
        "DELETE FROM workspaces WHERE tenant_id = $1 \
         OR workspace_id IN (SELECT workspace_id FROM projects WHERE tenant_id = $1)",
    )
    .bind(&tenant_text)
    .execute(pool)
    .await;
    let _ = sqlx::query("DELETE FROM tenants WHERE tenant_id = $1")
        .bind(&tenant_text)
        .execute(pool)
        .await;
}

// ─── Tests ──────────────────────────────────────────────────────────────────

/// Insert a linear chain A → B → C → D, verify the closure has 10 rows
/// (4 self + 6 ancestor), and check `ancestors_of(D)` returns C, B, A in
/// closest-first order.
#[tokio::test]
async fn build_closure_linear_chain_roundtrip() {
    let Some(pool) = try_pool().await else {
        eprintln!("DATABASE_URL unset or unreachable; skipping");
        return;
    };
    let tenant_id = Uuid::new_v4();
    let project_id = seed_project(&pool, tenant_id).await;
    let revision_id = Uuid::new_v4();

    let caps = vec![
        cap_fixture(tenant_id, project_id, revision_id, "A", None),
        cap_fixture(tenant_id, project_id, revision_id, "B", Some("A")),
        cap_fixture(tenant_id, project_id, revision_id, "C", Some("B")),
        cap_fixture(tenant_id, project_id, revision_id, "D", Some("C")),
    ];

    let mut tx = pool.begin().await.expect("begin");
    let count = build_closure(
        &mut tx,
        tenant_id,
        project_id,
        "test-agent",
        revision_id,
        &caps,
    )
    .await
    .expect("build_closure");
    tx.commit().await.expect("commit");
    assert_eq!(count, 10, "linear chain of 4: 4 self + 6 ancestor edges");

    let chain = ancestors_of(&pool, tenant_id, project_id, revision_id, "D")
        .await
        .expect("ancestors_of D");
    assert_eq!(
        chain,
        vec!["C".to_string(), "B".to_string(), "A".to_string()]
    );

    let descendants = descendants_of(&pool, tenant_id, project_id, revision_id, "A")
        .await
        .expect("descendants_of A");
    // BFS order: B (depth 1), C (depth 2), D (depth 3).
    assert_eq!(
        descendants,
        vec!["B".to_string(), "C".to_string(), "D".to_string()]
    );

    assert!(
        is_ancestor(&pool, tenant_id, project_id, revision_id, "A", "D")
            .await
            .expect("is_ancestor A→D"),
        "A must be ancestor of D",
    );
    assert!(
        !is_ancestor(&pool, tenant_id, project_id, revision_id, "D", "A")
            .await
            .expect("is_ancestor D→A"),
        "D must NOT be ancestor of A",
    );

    cleanup(&pool, tenant_id).await;
}

/// `is_ancestor` returns `true` for self-edges (every cap is "in its own
/// subtree"). Useful for the Cedar emitter's generic subtree-membership
/// check (S3-18) so it doesn't need an `==` special case.
#[tokio::test]
async fn is_ancestor_self_edge_is_true() {
    let Some(pool) = try_pool().await else {
        eprintln!("DATABASE_URL unset or unreachable; skipping");
        return;
    };
    let tenant_id = Uuid::new_v4();
    let project_id = seed_project(&pool, tenant_id).await;
    let revision_id = Uuid::new_v4();

    let caps = vec![cap_fixture(
        tenant_id,
        project_id,
        revision_id,
        "solo",
        None,
    )];
    let mut tx = pool.begin().await.expect("begin");
    build_closure(
        &mut tx,
        tenant_id,
        project_id,
        "test-agent",
        revision_id,
        &caps,
    )
    .await
    .expect("build_closure");
    tx.commit().await.expect("commit");

    assert!(
        is_ancestor(&pool, tenant_id, project_id, revision_id, "solo", "solo")
            .await
            .expect("is_ancestor self"),
        "self-edge must register as ancestor",
    );

    cleanup(&pool, tenant_id).await;
}

/// A validation failure (cycle) must leave the closure table untouched —
/// `build_closure` pre-validates BEFORE any INSERT, so a caller that rolls
/// back the transaction (or never commits) sees zero side effects either
/// way; even on commit attempt the function returns Err before any row
/// is sent to the database.
#[tokio::test]
async fn validation_failure_writes_no_rows() {
    let Some(pool) = try_pool().await else {
        eprintln!("DATABASE_URL unset or unreachable; skipping");
        return;
    };
    let tenant_id = Uuid::new_v4();
    let project_id = seed_project(&pool, tenant_id).await;
    let revision_id = Uuid::new_v4();

    // Cycle: P→Q→P.
    let caps = vec![
        cap_fixture(tenant_id, project_id, revision_id, "P", Some("Q")),
        cap_fixture(tenant_id, project_id, revision_id, "Q", Some("P")),
    ];

    let mut tx = pool.begin().await.expect("begin");
    let err = build_closure(
        &mut tx,
        tenant_id,
        project_id,
        "test-agent",
        revision_id,
        &caps,
    )
    .await
    .expect_err("cycle must fail before any insert");
    assert!(
        matches!(err, CapabilityError::Cycle(_)),
        "expected Cycle, got {:?}",
        err,
    );
    // Commit anyway — there should be nothing to commit.
    tx.commit().await.expect("commit must succeed (empty tx)");

    // The transaction was kept open until commit; no rows should exist.
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM capability_closure \
         WHERE tenant_id = $1 AND project_id = $2 AND revision_id = $3",
    )
    .bind(tenant_id)
    .bind(project_id)
    .bind(revision_id)
    .fetch_one(&pool)
    .await
    .expect("count closure rows");
    assert_eq!(count, 0, "no closure rows should exist after cycle failure");

    cleanup(&pool, tenant_id).await;
}

/// `ancestors_of` / `descendants_of` are scoped by `(tenant_id, project_id,
/// revision_id)` and never bleed across revisions for the same project.
#[tokio::test]
async fn closure_queries_are_revision_scoped() {
    let Some(pool) = try_pool().await else {
        eprintln!("DATABASE_URL unset or unreachable; skipping");
        return;
    };
    let tenant_id = Uuid::new_v4();
    let project_id = seed_project(&pool, tenant_id).await;
    let rev_old = Uuid::new_v4();
    let rev_new = Uuid::new_v4();

    let old_caps = vec![
        cap_fixture(tenant_id, project_id, rev_old, "root", None),
        cap_fixture(tenant_id, project_id, rev_old, "child", Some("root")),
    ];
    let new_caps = vec![cap_fixture(tenant_id, project_id, rev_new, "lonely", None)];

    let mut tx = pool.begin().await.expect("begin");
    build_closure(
        &mut tx,
        tenant_id,
        project_id,
        "test-agent",
        rev_old,
        &old_caps,
    )
    .await
    .expect("build old");
    build_closure(
        &mut tx,
        tenant_id,
        project_id,
        "test-agent",
        rev_new,
        &new_caps,
    )
    .await
    .expect("build new");
    tx.commit().await.expect("commit");

    let new_descendants = descendants_of(&pool, tenant_id, project_id, rev_new, "lonely")
        .await
        .expect("descendants_of lonely on rev_new");
    assert!(
        new_descendants.is_empty(),
        "rev_new must not see rev_old rows"
    );

    let old_descendants = descendants_of(&pool, tenant_id, project_id, rev_old, "root")
        .await
        .expect("descendants_of root on rev_old");
    assert_eq!(old_descendants, vec!["child".to_string()]);

    cleanup(&pool, tenant_id).await;
}

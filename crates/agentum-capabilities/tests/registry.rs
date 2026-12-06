//! Integration tests for the S3-07 capability registry DAO.
//!
//! Each test requires a live Postgres reachable via `DATABASE_URL` with
//! migrations through 165 applied. When the env var is unset or the server
//! is unreachable, the test logs a `skipping` line and returns. Convention
//! mirrors `crates/agentum-revisions/tests/approval_integration.rs` and the
//! workspace rule in `.claude/rules/tests.md` ("surface unavailability
//! instead of silently skipping" — we surface via the printed line).
//!
//! Verification targets (mirrors the S3-07 spec § Verification):
//!   1. Insert + list roundtrip — 5 rows in, 5 rows out, ordered by `display_order`.
//!   2. Insert collision — duplicate PK returns `CapabilityError::AlreadyExists`.
//!   3. `get_by_id` returns `Some` for a present row and `None` for an absent one.
//!   4. `list_by_tool` finds the right row via the GIN overlap (and returns empty for a miss).
//!   5. `list_live` returns the live revision's caps and skips a non-live revision.
//!   6. `list_live` returns an empty `Vec` when no revision is live (not an error).
//!   7. `list_live` is project-scoped — project A's live caps do not leak into project B's list.

use agentum_capabilities::error::CapabilityError;
use agentum_capabilities::registry::{
    get_by_id, insert_revision_capabilities, list_by_revision, list_by_tool, list_live, Capability,
};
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

// ─── Seed helpers ───────────────────────────────────────────────────────────
//
// Seeding has to thread through tenants → workspaces → projects (FK cascade
// from `capabilities`) and, for `list_live`, additionally `agent_revisions`
// (the JOIN target). Each test allocates a fresh tenant UUID + project UUID
// so suites can run concurrently without conflict; `cleanup` is keyed on
// the tenant for the same reason.

/// Insert a tenant + workspace + project triple and return the project_id.
/// The tenant_id_text is the text projection of the UUID (since `tenants`,
/// `workspaces`, and `projects` all carry `tenant_id TEXT`, while the
/// capabilities + agent_revisions tables carry `tenant_id UUID`).
async fn seed_project(pool: &PgPool, tenant_uuid: Uuid) -> Uuid {
    let tenant_text = tenant_uuid.to_string();
    let workspace_id = Uuid::new_v4();
    let project_id = Uuid::new_v4();
    // text values for the projects table (TEXT-typed agent_id is fine; mig
    // 132 requires NOT NULL but the value content is opaque to S3-07).
    let agent_text = Uuid::new_v4().to_string();

    sqlx::query(
        "INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, 's3-07-test', 'free') \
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

/// Insert a row into `agent_revisions` for `list_live` join coverage.
/// Uses minimum-valid column set; the capability registry only cares about
/// `(tenant_id, revision_id, is_live)` for the join.
async fn seed_agent_revision(
    pool: &PgPool,
    tenant_id: Uuid,
    agent_id: Uuid,
    revision_id: Uuid,
    is_live: bool,
) {
    sqlx::query(
        "INSERT INTO agent_revisions ( \
            revision_id, tenant_id, agent_id, state, manifest_yaml, manifest_hash, \
            printer_version, binding_mode, submitted_by, is_live, proposed_via \
         ) VALUES ($1, $2, $3, 'live', 'apiVersion: lupid.dev/v1\n', $4, 1, \
                   'orchestrator', $5, $6, 'test')",
    )
    .bind(revision_id)
    .bind(tenant_id)
    .bind(agent_id)
    .bind(vec![0u8; 32])
    .bind(Uuid::new_v4())
    .bind(is_live)
    .execute(pool)
    .await
    .expect("seed agent_revision");
}

/// Build a deterministic `Capability` row for a given revision + index.
fn fixture(
    tenant_id: Uuid,
    project_id: Uuid,
    revision_id: Uuid,
    capability_id: &str,
    display_order: i32,
    tools: Vec<String>,
) -> Capability {
    Capability {
        tenant_id,
        project_id,
        agent_name: "test-agent".to_string(),
        revision_id,
        capability_id: capability_id.to_string(),
        parent_id: None,
        display: Some(capability_id.to_string()),
        description: None,
        customer_visible: true,
        default_enabled: true,
        risk: "low".to_string(),
        irreversible_when_disabled: false,
        tools,
        requires_caps: vec![],
        display_order,
        declared_at: DateTime::<Utc>::from(std::time::SystemTime::UNIX_EPOCH),
    }
}

async fn cleanup(pool: &PgPool, tenant_uuid: Uuid) {
    let tenant_text = tenant_uuid.to_string();
    // capabilities cascades from projects; capability rows keyed by tenant
    // UUID are deleted via project cascade. agent_revisions does not cascade
    // from anything we own.
    let _ = sqlx::query("DELETE FROM agent_revisions WHERE tenant_id = $1")
        .bind(tenant_uuid)
        .execute(pool)
        .await;
    let _ = sqlx::query(
        "DELETE FROM workspaces WHERE tenant_id = $1 \
         OR workspace_id IN (SELECT workspace_id FROM projects WHERE tenant_id = $1)",
    )
    .bind(&tenant_text)
    .execute(pool)
    .await;
    // projects cascades capabilities + customer_capability_state via FK.
    let _ = sqlx::query("DELETE FROM tenants WHERE tenant_id = $1")
        .bind(&tenant_text)
        .execute(pool)
        .await;
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[tokio::test]
async fn insert_and_list_roundtrip() {
    let Some(pool) = try_pool().await else {
        eprintln!("DATABASE_URL unset or unreachable; skipping");
        return;
    };
    let tenant_id = Uuid::new_v4();
    let project_id = seed_project(&pool, tenant_id).await;
    let revision_id = Uuid::new_v4();

    let rows: Vec<Capability> = (0..5i32)
        .map(|i| {
            fixture(
                tenant_id,
                project_id,
                revision_id,
                &format!("cap.{}", i),
                // intentionally non-monotonic to prove the ORDER BY:
                5 - i,
                vec![],
            )
        })
        .collect();

    let mut tx = pool.begin().await.expect("begin");
    insert_revision_capabilities(&mut tx, &rows)
        .await
        .expect("bulk insert");
    tx.commit().await.expect("commit");

    let listed = list_by_revision(&pool, tenant_id, project_id, revision_id)
        .await
        .expect("list_by_revision");
    assert_eq!(listed.len(), 5);

    // display_order ASC, then capability_id ASC.
    let ordered: Vec<i32> = listed.iter().map(|c| c.display_order).collect();
    let mut sorted = ordered.clone();
    sorted.sort_unstable();
    assert_eq!(ordered, sorted, "rows must be ordered by display_order ASC");

    cleanup(&pool, tenant_id).await;
}

#[tokio::test]
async fn insert_collision_maps_to_already_exists() {
    let Some(pool) = try_pool().await else {
        eprintln!("DATABASE_URL unset or unreachable; skipping");
        return;
    };
    let tenant_id = Uuid::new_v4();
    let project_id = seed_project(&pool, tenant_id).await;
    let revision_id = Uuid::new_v4();

    let row = fixture(tenant_id, project_id, revision_id, "cap.dup", 0, vec![]);

    let mut tx = pool.begin().await.expect("begin");
    insert_revision_capabilities(&mut tx, std::slice::from_ref(&row))
        .await
        .expect("first insert");
    tx.commit().await.expect("commit");

    let mut tx2 = pool.begin().await.expect("begin");
    let err = insert_revision_capabilities(&mut tx2, std::slice::from_ref(&row))
        .await
        .expect_err("second insert must collide");
    // Roll back the failed-insert transaction.
    let _ = tx2.rollback().await;

    match err {
        CapabilityError::AlreadyExists(cap) => assert_eq!(cap, "cap.dup"),
        other => panic!("expected AlreadyExists, got {:?}", other),
    }

    cleanup(&pool, tenant_id).await;
}

#[tokio::test]
async fn get_by_id_present_and_absent() {
    let Some(pool) = try_pool().await else {
        eprintln!("DATABASE_URL unset or unreachable; skipping");
        return;
    };
    let tenant_id = Uuid::new_v4();
    let project_id = seed_project(&pool, tenant_id).await;
    let revision_id = Uuid::new_v4();

    let row = fixture(tenant_id, project_id, revision_id, "cap.alpha", 0, vec![]);
    let mut tx = pool.begin().await.expect("begin");
    insert_revision_capabilities(&mut tx, std::slice::from_ref(&row))
        .await
        .expect("insert");
    tx.commit().await.expect("commit");

    let present = get_by_id(&pool, tenant_id, project_id, revision_id, "cap.alpha")
        .await
        .expect("get_by_id");
    assert!(present.is_some(), "row must be present");
    assert_eq!(present.unwrap().capability_id, "cap.alpha");

    let absent = get_by_id(&pool, tenant_id, project_id, revision_id, "cap.ghost")
        .await
        .expect("get_by_id");
    assert!(absent.is_none(), "ghost row must be absent");

    cleanup(&pool, tenant_id).await;
}

#[tokio::test]
async fn list_by_tool_hits_and_misses() {
    let Some(pool) = try_pool().await else {
        eprintln!("DATABASE_URL unset or unreachable; skipping");
        return;
    };
    let tenant_id = Uuid::new_v4();
    let project_id = seed_project(&pool, tenant_id).await;
    let revision_id = Uuid::new_v4();

    let row = fixture(
        tenant_id,
        project_id,
        revision_id,
        "cap.flow",
        0,
        vec!["flow.delete".to_string(), "flow.archive".to_string()],
    );
    let mut tx = pool.begin().await.expect("begin");
    insert_revision_capabilities(&mut tx, std::slice::from_ref(&row))
        .await
        .expect("insert");
    tx.commit().await.expect("commit");

    let hits = list_by_tool(&pool, tenant_id, project_id, revision_id, "flow.delete")
        .await
        .expect("list_by_tool");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].capability_id, "cap.flow");

    let misses = list_by_tool(
        &pool,
        tenant_id,
        project_id,
        revision_id,
        "nonexistent.tool",
    )
    .await
    .expect("list_by_tool");
    assert!(misses.is_empty(), "no row should match a nonexistent tool");

    cleanup(&pool, tenant_id).await;
}

#[tokio::test]
async fn list_live_returns_only_live_revision() {
    let Some(pool) = try_pool().await else {
        eprintln!("DATABASE_URL unset or unreachable; skipping");
        return;
    };
    let tenant_id = Uuid::new_v4();
    let project_id = seed_project(&pool, tenant_id).await;
    let live_rev = Uuid::new_v4();
    let stale_rev = Uuid::new_v4();
    // Two different agent UUIDs so the `agent_revisions_live_unique`
    // partial index doesn't reject the second insert; the test cares about
    // is_live filtering, not about model fidelity to apply-step semantics.
    let live_agent = Uuid::new_v4();
    let stale_agent = Uuid::new_v4();

    seed_agent_revision(&pool, tenant_id, live_agent, live_rev, true).await;
    seed_agent_revision(&pool, tenant_id, stale_agent, stale_rev, false).await;

    let live_cap = fixture(tenant_id, project_id, live_rev, "cap.live", 0, vec![]);
    let stale_cap = fixture(tenant_id, project_id, stale_rev, "cap.stale", 0, vec![]);

    let mut tx = pool.begin().await.expect("begin");
    insert_revision_capabilities(&mut tx, &[live_cap, stale_cap])
        .await
        .expect("insert");
    tx.commit().await.expect("commit");

    let live = list_live(&pool, tenant_id, project_id)
        .await
        .expect("list_live");
    assert_eq!(live.len(), 1, "exactly one live cap expected");
    assert_eq!(live[0].capability_id, "cap.live");

    cleanup(&pool, tenant_id).await;
}

#[tokio::test]
async fn list_live_empty_when_no_revision_is_live() {
    let Some(pool) = try_pool().await else {
        eprintln!("DATABASE_URL unset or unreachable; skipping");
        return;
    };
    let tenant_id = Uuid::new_v4();
    let project_id = seed_project(&pool, tenant_id).await;
    let revision_id = Uuid::new_v4();
    let agent_id = Uuid::new_v4();

    // Seed a not-live revision + a capability row pinned to it.
    seed_agent_revision(&pool, tenant_id, agent_id, revision_id, false).await;
    let row = fixture(tenant_id, project_id, revision_id, "cap.draft", 0, vec![]);
    let mut tx = pool.begin().await.expect("begin");
    insert_revision_capabilities(&mut tx, std::slice::from_ref(&row))
        .await
        .expect("insert");
    tx.commit().await.expect("commit");

    let result = list_live(&pool, tenant_id, project_id)
        .await
        .expect("list_live must succeed when no revision is live");
    assert!(
        result.is_empty(),
        "no live revision ⇒ empty Vec, not an error: got {:?}",
        result
    );

    cleanup(&pool, tenant_id).await;
}

#[tokio::test]
async fn list_live_isolates_projects() {
    let Some(pool) = try_pool().await else {
        eprintln!("DATABASE_URL unset or unreachable; skipping");
        return;
    };
    let tenant_id = Uuid::new_v4();
    let project_a = seed_project(&pool, tenant_id).await;
    let project_b = seed_project(&pool, tenant_id).await;

    let rev_a = Uuid::new_v4();
    let rev_b = Uuid::new_v4();
    let agent_a = Uuid::new_v4();
    let agent_b = Uuid::new_v4();

    seed_agent_revision(&pool, tenant_id, agent_a, rev_a, true).await;
    seed_agent_revision(&pool, tenant_id, agent_b, rev_b, true).await;

    let cap_a = fixture(tenant_id, project_a, rev_a, "cap.a", 0, vec![]);
    let cap_b = fixture(tenant_id, project_b, rev_b, "cap.b", 0, vec![]);

    let mut tx = pool.begin().await.expect("begin");
    insert_revision_capabilities(&mut tx, &[cap_a, cap_b])
        .await
        .expect("insert");
    tx.commit().await.expect("commit");

    let only_a = list_live(&pool, tenant_id, project_a)
        .await
        .expect("list_live A");
    assert_eq!(only_a.len(), 1);
    assert_eq!(only_a[0].capability_id, "cap.a");

    let only_b = list_live(&pool, tenant_id, project_b)
        .await
        .expect("list_live B");
    assert_eq!(only_b.len(), 1);
    assert_eq!(only_b[0].capability_id, "cap.b");

    cleanup(&pool, tenant_id).await;
}

//! WS-21 — pg_notify integration test #7 for the agent_id → ProjectScope
//! resolver.
//!
//! Inline tests #1-#6 live next to the resolver itself at
//! `crates/agentum-core/src/agent_resolver.rs#tests`. This file covers the
//! one scenario that requires a live `PgListener` against a real Postgres
//! and is therefore `#[ignore]`-gated:
//!
//!     INSERT/UPDATE on agents.project_id fires
//!     pg_notify('agentum_agent_project_change', '{"agent_id":"..."}')
//!     via migration 125's triggers, and the bridge consumer that's
//!     proxied here (a direct `PgListener.recv()`) observes the same
//!     payload within 2 seconds of the COMMIT.
//!
//! Pattern mirrors `ws11_addon_management_http.rs:1198-1264` byte-for-byte
//! (per-test schema, listener subscribes BEFORE the write, `recv()`
//! wrapped in a 2 s `tokio::time::timeout`). The harness is intentionally
//! copy-pasted from that file because the test crate has no shared
//! fixtures module today; cross-test refactoring is out of scope for WS-21.

use sqlx::postgres::PgListener;
use std::time::Duration;
use uuid::Uuid;

const TEST_DEFAULT_DB_URL: &str = "postgres://agentum:agentum_secret@localhost:5432/agentum";

fn default_db_url() -> String {
    std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| TEST_DEFAULT_DB_URL.to_string())
}

/// Build a per-test schema, run migrations, return a libpq `database_url`
/// that encodes the schema into `options=-c search_path=<schema>,public`
/// so a downstream `PgListener::connect` lands in the same schema. The
/// returned `pool` is `max_connections=1` so the `SET search_path` from
/// the migrator persists for follow-up writes.
async fn build_isolated_pg() -> Option<(sqlx::AnyPool, String)> {
    sqlx::any::install_default_drivers();
    let db_url = default_db_url();
    let pool = match sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(2))
        .connect(&db_url)
        .await
    {
        Ok(p) => p,
        Err(e) => {
            eprintln!("[ws21] Postgres unreachable at {db_url}: {e} — skipping");
            return None;
        }
    };
    let schema = format!("test_ws21_{}", Uuid::new_v4().simple());
    if let Err(e) = sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
        .execute(&pool)
        .await
    {
        eprintln!("[ws21] CREATE SCHEMA failed: {e} — skipping");
        return None;
    }
    if let Err(e) = sqlx::query(&format!("SET search_path TO \"{schema}\", public"))
        .execute(&pool)
        .await
    {
        eprintln!("[ws21] SET search_path failed: {e} — skipping");
        return None;
    }
    if let Err(e) = sqlx::migrate!("../../migrations").run(&pool).await {
        eprintln!("[ws21] run migrations failed: {e} — skipping");
        return None;
    }
    let url_with_schema = format!("{db_url}?options=-c%20search_path%3D{schema}%2Cpublic");
    Some((pool, url_with_schema))
}

/// Seed tenant + workspace + project + unattached agent. Returns the IDs
/// the test uses to drive a project-attach UPDATE.
struct Seeded {
    tenant_id: String,
    project_id: Uuid,
    agent_id: String,
}

async fn seed_unattached(pool: &sqlx::AnyPool) -> Seeded {
    let tenant_id = Uuid::new_v4().to_string();
    let workspace_id = Uuid::new_v4();
    let project_id = Uuid::new_v4();
    let agent_id = format!("ws21-{}", Uuid::new_v4().simple());

    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
        .bind(&tenant_id)
        .bind(format!("ws21-{}", &tenant_id[..8]))
        .execute(pool)
        .await
        .expect("insert tenant");

    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1::uuid, $2, $3, $4, 'ws21@example.com')",
    )
    .bind(workspace_id.to_string())
    .bind(&tenant_id)
    .bind(format!("ws-{}", &tenant_id[..8]))
    .bind(format!("ws-{}", &tenant_id[..8]))
    .execute(pool)
    .await
    .expect("insert workspace");

    // mig 132 (WS-V2-01) made projects.agent_id NOT NULL; it is TEXT with no FK
    // (only uq_projects_agent), so a fresh per-project UUID satisfies the
    // constraint without seeding an agents row.
    sqlx::query(
        "INSERT INTO projects (project_id, workspace_id, tenant_id, name, slug, archetype, \
                               agent_id, created_by_email) \
         VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'custom', $6, 'ws21@example.com')",
    )
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .bind(&tenant_id)
    .bind(format!("proj-{}", &tenant_id[..8]))
    .bind(format!("proj-{}", &tenant_id[..8]))
    .bind(Uuid::new_v4().to_string())
    .execute(pool)
    .await
    .expect("insert project");

    // Agent with NO project — exercises the INSERT trigger (cache may
    // have already seen a `None` from a prior resolve).
    sqlx::query(
        "INSERT INTO agents \
           (agent_id, tenant_id, name, owner_email, public_key_pem, private_key_enc) \
         VALUES ($1, $2, $3, $4, '-----BEGIN PUBLIC KEY-----\nws21-test\n-----END PUBLIC KEY-----', '')",
    )
    .bind(&agent_id)
    .bind(&tenant_id)
    .bind(format!("agent-{}", &agent_id[..12]))
    .bind("ws21@example.com")
    .execute(pool)
    .await
    .expect("insert agent (unattached)");

    Seeded {
        tenant_id,
        project_id,
        agent_id,
    }
}

/// WS-21 test #7 — `pg_notify` fires after migration-125 triggers on:
///   (a) INSERT INTO agents               (already covered by seed_unattached)
///   (b) UPDATE agents SET project_id = ...
///
/// The test subscribes to `agentum_agent_project_change` BEFORE the
/// UPDATE, runs the UPDATE, and asserts the listener receives a JSON
/// payload `{"agent_id":"..."}` within 2 s. Also asserts (a) by binding
/// a second listener BEFORE the seed and checking it caught the agent's
/// own INSERT notification.
#[tokio::test]
#[ignore = "requires live Postgres"]
async fn pg_notify_fires_on_agent_project_change() {
    let Some((pool, database_url)) = build_isolated_pg().await else {
        return;
    };

    // Listener for the UPDATE notification.
    let mut listener = PgListener::connect(&database_url)
        .await
        .expect("PgListener connect against per-test schema URL");
    listener
        .listen("agentum_agent_project_change")
        .await
        .expect("LISTEN agentum_agent_project_change");

    let seeded = seed_unattached(&pool).await;

    // The INSERT trigger should already have fanned out a notify for
    // this agent_id. Drain that one first so the assertion below is
    // unambiguously about the UPDATE.
    let insert_notify = tokio::time::timeout(Duration::from_secs(2), listener.recv())
        .await
        .expect("listener recv (INSERT) timed out")
        .expect("listener recv (INSERT) errored");
    assert!(
        insert_notify.payload().contains(&seeded.agent_id),
        "INSERT NOTIFY payload should mention the new agent_id: payload={}",
        insert_notify.payload()
    );

    // Now attach the agent to the project. Trigger should fire a fresh
    // notify carrying the same agent_id.
    sqlx::query("UPDATE agents SET project_id = $1::uuid WHERE agent_id = $2")
        .bind(seeded.project_id.to_string())
        .bind(&seeded.agent_id)
        .execute(&pool)
        .await
        .expect("UPDATE agents.project_id");

    let update_notify = tokio::time::timeout(Duration::from_secs(2), listener.recv())
        .await
        .expect("listener recv (UPDATE) timed out")
        .expect("listener recv (UPDATE) errored");
    let payload = update_notify.payload().to_string();
    assert!(
        payload.contains(&seeded.agent_id),
        "UPDATE NOTIFY payload should mention the agent_id: payload={payload}"
    );

    // Quick smoke that the resolver itself agrees with the post-UPDATE
    // state, exercised against the same pool (the resolver needs a
    // PgPool, so use the per-test schema URL).
    let pg_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&database_url)
        .await
        .expect("PgPool connect for resolver");
    let resolver = agentum_core::agent_resolver::AgentResolver::new(
        pg_pool.clone(),
        128,
        Duration::from_secs(60),
    );
    let scope = resolver
        .resolve(&seeded.agent_id)
        .await
        .expect("resolve must not error")
        .expect("resolver must observe the freshly-attached agent");
    assert_eq!(scope.tenant_id, seeded.tenant_id);
    assert_eq!(scope.project_id, seeded.project_id);
}

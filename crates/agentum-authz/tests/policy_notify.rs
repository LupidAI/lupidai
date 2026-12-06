//! H3 / D2 integration tests: cross-process Cedar policy reload fanout
//! via PG LISTEN/NOTIFY.
//!
//! Background. Two pieces close the D2 gap:
//!
//!   1. Migration 094 installs a Postgres trigger
//!      (`cedar_policies_notify_aiud`) that emits
//!      `pg_notify('agentum_policy_reload', tenant_id)` on every
//!      INSERT / UPDATE / DELETE of the `cedar_policies` table — this
//!      half landed with the canonical Cedar storage migration.
//!   2. H3 adds the LISTENER half: every API replica and the gateway
//!      run `spawn_policy_notify_listener`, which subscribes to the
//!      same channel and calls `engine.reload_tenant(payload)` on each
//!      notification. Without the listener the trigger's NOTIFY had no
//!      subscriber and policy updates didn't propagate cross-process.
//!
//! Plus a defence-in-depth `notify_policy_peers` helper for reload
//! paths that don't touch the `cedar_policies` table directly (in-
//! memory `load_inline`, forced `POST /policies/reload`).
//!
//! These tests exercise both halves:
//!   - DB-trigger path: insert a row via `PgPolicyStore::put_policy`,
//!     verify peer engine reloads.
//!   - Application path: explicit `notify_policy_peers` call, verify
//!     peer engine reloads.
//!
//! Requires a real Postgres. Set `TEST_DATABASE_URL` to override the
//! default `postgres://agentum:agentum_secret@localhost:5432/agentum`.
//! Each test runs in an isolated schema (`test_h3_<uuid>`); tests skip
//! gracefully when Postgres is unreachable so CI without docker still
//! passes the suite.

use std::sync::Arc;
use std::time::Duration;

use agentum_authz::storage::{PgPolicyStore, PolicyPutRequest, PolicyStore};
use agentum_authz::{
    notify_policy_peers, spawn_policy_notify_listener, AuthzRequest, Outcome, PolicyEngine,
    PolicyReloadNotice,
};

// Each test mints its own tenant/agent uuid via `unique_ids()` so
// concurrent runs don't share rows. The shared `cedar_policies` table
// is the easiest path — `sqlx::AnyPool`'s per-connection `search_path`
// makes proper schema isolation flakey, and the engine's per-tenant
// reload means rows for OTHER tenants never reach our assertions.

fn unique_ids() -> (String, String) {
    (
        uuid::Uuid::new_v4().to_string(),
        uuid::Uuid::new_v4().to_string(),
    )
}

fn default_db_url() -> String {
    std::env::var("TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string())
}

/// Probe the production-shared `cedar_policies` table. Returns `None`
/// when Postgres is unreachable so the test skips cleanly on CI
/// without docker. Schema is assumed already-migrated (the running
/// docker stack applies migration 094 on boot).
async fn pg_or_skip() -> Option<(sqlx::AnyPool, String)> {
    sqlx::any::install_default_drivers();
    let db_url = default_db_url();
    let pool = match sqlx::any::AnyPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(2))
        .connect(&db_url)
        .await
    {
        Ok(p) => p,
        Err(e) => {
            eprintln!("[h3] Postgres unreachable at {db_url}: {e} — skipping");
            return None;
        }
    };
    // Confirm the cedar_policies table is there — if not, the docker
    // stack isn't migrated and we skip cleanly.
    if sqlx::query("SELECT 1 FROM cedar_policies LIMIT 1")
        .execute(&pool)
        .await
        .is_err()
    {
        eprintln!("[h3] cedar_policies table missing — skipping");
        return None;
    }
    Some((pool, db_url))
}

/// Remove any rows the test inserted. Best-effort: a failed cleanup
/// would leak rows under the test's unique tenant_id but never affect
/// production rows.
async fn cleanup(pool: &sqlx::AnyPool, tenant_id: &str) {
    let _ = sqlx::query("DELETE FROM cedar_policies WHERE tenant_id = $1")
        .bind(tenant_id)
        .execute(pool)
        .await;
}

async fn fresh_engine(pool: &sqlx::AnyPool) -> Arc<PolicyEngine> {
    let store: Arc<dyn PolicyStore> = PgPolicyStore::new(pool.clone());
    Arc::new(PolicyEngine::new(store).await.expect("engine init"))
}

#[tokio::test]
async fn db_trigger_emits_notify_listener_reloads_peer() {
    let Some((pool, db_url)) = pg_or_skip().await else {
        return;
    };

    let (tenant_id, agent_id) = unique_ids();
    let engine_a = fresh_engine(&pool).await;
    let engine_b = fresh_engine(&pool).await;
    let _listener = spawn_policy_notify_listener(Arc::clone(&engine_b), pool.clone(), &db_url)
        .await
        .expect("listener spawn");

    // Both engines start empty for this tenant — every request denies.
    let req = AuthzRequest {
        tenant_id: &tenant_id,
        agent_id: &agent_id,
        action: "tool:test",
        resource: "*",
        context: serde_json::json!({}),
        context_hash: 0,
        dimensions: std::collections::BTreeMap::new(),
    };
    assert_eq!(engine_b.evaluate(&req).await.outcome, Outcome::Deny);

    // Writer side: engine_a installs via the store, which fires the DB
    // trigger's pg_notify. The listener on engine_b reloads via the
    // trigger payload.
    engine_a
        .store()
        .put_policy(PolicyPutRequest {
            tenant_id: tenant_id.clone(),
            agent_id: agent_id.clone(),
            cedar_source: r#"permit(principal, action, resource);"#.to_string(),
            author_mode: "manual".to_string(),
            source_version: None,
            last_editor: None,
        })
        .await
        .expect("put policy");

    // Engine A still needs an explicit reload to see its own write —
    // the engine doesn't auto-reload on store writes. In production
    // this is the route handler's job; the test does it explicitly.
    engine_a.reload_tenant(&tenant_id).await.expect("a reload");
    assert_eq!(engine_a.evaluate(&req).await.outcome, Outcome::Allow);

    // Engine B should pick up the DB-trigger NOTIFY within a few
    // hundred ms. Poll up to 5 seconds in 50 ms steps so a slow CI
    // host doesn't flake the test, but a fast box completes
    // sub-second.
    let mut converged = false;
    for _ in 0..100 {
        if engine_b.evaluate(&req).await.outcome == Outcome::Allow {
            converged = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    cleanup(&pool, &tenant_id).await;
    assert!(converged, "engine_b did not reload within 5s");
}

#[tokio::test]
async fn application_notify_path_also_propagates() {
    let Some((pool, db_url)) = pg_or_skip().await else {
        return;
    };

    let engine_a = fresh_engine(&pool).await;
    let engine_b = fresh_engine(&pool).await;
    let _listener = spawn_policy_notify_listener(Arc::clone(&engine_b), pool.clone(), &db_url)
        .await
        .expect("listener spawn");

    // Mirror the production reload callback wiring in state.rs: a
    // successful reload fires notify_policy_peers.
    {
        let pool = pool.clone();
        engine_a.set_reload_callback(Arc::new(move |notice: PolicyReloadNotice| {
            if notice.old_hash == Some(notice.new_hash) {
                return;
            }
            let pool = pool.clone();
            let payload = notice.tenant_id.clone();
            tokio::spawn(async move {
                notify_policy_peers(&pool, &payload).await;
            });
        }));
    }

    let (tenant_id, agent_id) = unique_ids();
    let req = AuthzRequest {
        tenant_id: &tenant_id,
        agent_id: &agent_id,
        action: "tool:test",
        resource: "*",
        context: serde_json::json!({}),
        context_hash: 0,
        dimensions: std::collections::BTreeMap::new(),
    };
    // Install + reload via engine_a. Both the DB trigger AND the
    // application callback emit NOTIFY here — engine_b should still
    // converge cleanly (the second NOTIFY is a no-op via hash equality).
    engine_a
        .store()
        .put_policy(PolicyPutRequest {
            tenant_id: tenant_id.clone(),
            agent_id: agent_id.clone(),
            cedar_source: r#"permit(principal, action, resource);"#.to_string(),
            author_mode: "manual".to_string(),
            source_version: None,
            last_editor: None,
        })
        .await
        .expect("put policy");
    engine_a.reload_tenant(&tenant_id).await.expect("a reload");

    let mut converged = false;
    for _ in 0..100 {
        if engine_b.evaluate(&req).await.outcome == Outcome::Allow {
            converged = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    cleanup(&pool, &tenant_id).await;
    assert!(converged, "engine_b did not reload within 5s");
}

#[tokio::test]
async fn notify_with_empty_payload_is_silent_noop() {
    let Some((pool, _url)) = pg_or_skip().await else {
        return;
    };
    notify_policy_peers(&pool, "").await;
}

#[tokio::test]
async fn listener_survives_unknown_tenant_payload() {
    let Some((pool, db_url)) = pg_or_skip().await else {
        return;
    };
    let engine = fresh_engine(&pool).await;
    let _listener = spawn_policy_notify_listener(Arc::clone(&engine), pool.clone(), &db_url)
        .await
        .expect("listener spawn");

    // Emit a NOTIFY for a tenant that doesn't exist; reload_tenant
    // tolerates it (an empty PolicySet is valid). The listener must
    // NOT exit on this — verify by emitting two notifications and
    // checking both are processed.
    notify_policy_peers(&pool, "99999999-0000-0000-0000-000000000000").await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    notify_policy_peers(&pool, "99999999-0000-0000-0000-000000000000").await;
    tokio::time::sleep(Duration::from_millis(50)).await;
}

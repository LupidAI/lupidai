//! D2 — cross-process Cedar policy reload via Postgres LISTEN/NOTIFY.
//!
//! Stands up a `PolicyEngine` backed by `PgPolicyStore` against a live
//! Postgres, spawns the gateway-side LISTEN loop on it, emits a
//! `pg_notify` to simulate a peer-driven reload, and asserts the engine
//! reloads (generation bumps) within ~1s — well under the 30s poll
//! backstop.
//!
//! Requires a live Postgres reachable at `TEST_DATABASE_URL` (or the
//! default dev URL). Marked `#[ignore]` so the workspace suite doesn't
//! fail on dev machines without Postgres; run with
//! `cargo test -p agentum-integration-tests d2_ -- --ignored`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use agentum_authz::{
    storage::{PgPolicyStore, PolicyPutRequest, PolicyStore},
    PolicyEngine, POLICY_RELOAD_CHANNEL,
};

fn test_database_url() -> String {
    std::env::var("TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string())
}

async fn make_pg_pool() -> sqlx::AnyPool {
    sqlx::any::install_default_drivers();
    sqlx::any::AnyPoolOptions::new()
        .max_connections(4)
        .connect(&test_database_url())
        .await
        .expect("connect to TEST_DATABASE_URL")
}

#[tokio::test]
#[ignore = "requires live Postgres at TEST_DATABASE_URL — run with `--ignored`"]
async fn cross_process_policy_reload_via_listen_notify() {
    let pool = make_pg_pool().await;
    let store: Arc<dyn PolicyStore> = PgPolicyStore::new(pool.clone());
    let engine = Arc::new(
        PolicyEngine::new(store.clone())
            .await
            .expect("engine boots"),
    );
    let gen0 = engine.generation();

    // Spawn the LISTEN loop on the engine.
    let listener_engine = Arc::clone(&engine);
    let listener_url = test_database_url();
    tokio::spawn(async move {
        agentum_gateway::policy_sync::run_policy_listen(listener_url, listener_engine).await;
    });
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Engine A side: write a policy through the store, then NOTIFY
    // (in production the cedar_policies trigger emits this automatically;
    // here we drive it directly to keep the test focused on the listener).
    let tenant_id = "44444444-4444-4444-4444-444444444444";
    let agent_id = "55555555-5555-5555-5555-555555555555";
    store
        .put_policy(PolicyPutRequest {
            tenant_id: tenant_id.to_string(),
            agent_id: agent_id.to_string(),
            cedar_source:
                r#"permit(principal, action == Agentum::Action::"tool:read", resource is Agentum::Resource);"#
                    .to_string(),
            author_mode: "manual".to_string(),
            source_version: None,
            last_editor: Some("d2_test".to_string()),
        })
        .await
        .expect("store put");

    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(POLICY_RELOAD_CHANNEL)
        .bind(tenant_id)
        .execute(&pool)
        .await
        .expect("pg_notify");

    let deadline = Instant::now() + Duration::from_millis(1500);
    let mut observed = false;
    while Instant::now() < deadline {
        if engine.generation() > gen0 {
            observed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        observed,
        "engine did not pick up the cross-process reload within 1500ms"
    );
}

#[tokio::test]
#[ignore = "requires live Postgres at TEST_DATABASE_URL — run with `--ignored`"]
async fn empty_notify_payload_is_logged_not_fatal() {
    // Negative case: an empty NOTIFY payload must not crash the listener.
    // We assert by sending an empty payload, then a valid one, and checking
    // the second one still drives a reload — proving the listener kept running.
    let pool = make_pg_pool().await;
    let store: Arc<dyn PolicyStore> = PgPolicyStore::new(pool.clone());
    let engine = Arc::new(
        PolicyEngine::new(store.clone())
            .await
            .expect("engine boots"),
    );
    let gen0 = engine.generation();

    let listener_engine = Arc::clone(&engine);
    let listener_url = test_database_url();
    tokio::spawn(async move {
        agentum_gateway::policy_sync::run_policy_listen(listener_url, listener_engine).await;
    });
    tokio::time::sleep(Duration::from_millis(150)).await;

    sqlx::query("SELECT pg_notify($1, '')")
        .bind(POLICY_RELOAD_CHANNEL)
        .execute(&pool)
        .await
        .expect("pg_notify empty");
    tokio::time::sleep(Duration::from_millis(150)).await;

    let tenant_id = "66666666-6666-6666-6666-666666666666";
    let agent_id = "77777777-7777-7777-7777-777777777777";
    store
        .put_policy(PolicyPutRequest {
            tenant_id: tenant_id.to_string(),
            agent_id: agent_id.to_string(),
            cedar_source:
                r#"permit(principal, action == Agentum::Action::"tool:read", resource is Agentum::Resource);"#
                    .to_string(),
            author_mode: "manual".to_string(),
            source_version: None,
            last_editor: Some("d2_test".to_string()),
        })
        .await
        .expect("store put");
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(POLICY_RELOAD_CHANNEL)
        .bind(tenant_id)
        .execute(&pool)
        .await
        .expect("pg_notify valid");

    let deadline = Instant::now() + Duration::from_millis(1500);
    let mut observed = false;
    while Instant::now() < deadline {
        if engine.generation() > gen0 {
            observed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        observed,
        "listener crashed after empty payload: never processed the follow-up valid NOTIFY"
    );
}

// ── L13a Phase 1 — JSON envelope tests ────────────────────────────────────
//
// These tests exercise the lenient JSON-or-bare-string parsing in
// `agentum_gateway::policy_sync::run_policy_listen`. The fixture mirrors the
// bare-string tests above: stand up an engine, spawn the listener, write a
// policy via the store, then NOTIFY with the JSON envelope and assert the
// engine generation bumps within ~1.5s.
//
// The contract under test is "B6's JSON envelope no longer silently no-ops"
// (the original bug L13a Phase 1 closes).

/// Helper that boots an engine + listener and returns the generation baseline
/// plus the writable store/pool. Each test reuses this scaffolding.
async fn make_engine_with_listener() -> (Arc<PolicyEngine>, Arc<dyn PolicyStore>, sqlx::AnyPool, u64)
{
    let pool = make_pg_pool().await;
    let store: Arc<dyn PolicyStore> = PgPolicyStore::new(pool.clone());
    let engine = Arc::new(
        PolicyEngine::new(store.clone())
            .await
            .expect("engine boots"),
    );
    let gen0 = engine.generation();
    let listener_engine = Arc::clone(&engine);
    let listener_url = test_database_url();
    tokio::spawn(async move {
        agentum_gateway::policy_sync::run_policy_listen(listener_url, listener_engine).await;
    });
    tokio::time::sleep(Duration::from_millis(150)).await;
    (engine, store, pool, gen0)
}

async fn assert_reload_within(engine: &Arc<PolicyEngine>, gen0: u64, deadline_ms: u64) -> bool {
    let deadline = Instant::now() + Duration::from_millis(deadline_ms);
    while Instant::now() < deadline {
        if engine.generation() > gen0 {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    false
}

async fn seed_policy(store: &Arc<dyn PolicyStore>, tenant_id: &str, agent_id: &str) {
    store
        .put_policy(PolicyPutRequest {
            tenant_id: tenant_id.to_string(),
            agent_id: agent_id.to_string(),
            cedar_source:
                r#"permit(principal, action == Agentum::Action::"tool:read", resource is Agentum::Resource);"#
                    .to_string(),
            author_mode: "manual".to_string(),
            source_version: None,
            last_editor: Some("l13a_test".to_string()),
        })
        .await
        .expect("store put");
}

#[tokio::test]
#[ignore = "requires live Postgres at TEST_DATABASE_URL — run with `--ignored`"]
async fn json_envelope_tenant_policy_update_triggers_reload() {
    let (engine, store, pool, gen0) = make_engine_with_listener().await;
    let tenant_id = "88888888-8888-8888-8888-888888888888";
    let agent_id = "99999999-9999-9999-9999-999999999999";
    seed_policy(&store, tenant_id, agent_id).await;

    let envelope = serde_json::json!({
        "tenant_id": tenant_id,
        "reason": "tenant_policy_update",
    })
    .to_string();
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(POLICY_RELOAD_CHANNEL)
        .bind(&envelope)
        .execute(&pool)
        .await
        .expect("pg_notify json envelope");

    assert!(
        assert_reload_within(&engine, gen0, 1500).await,
        "engine did not reload on JSON envelope (reason=tenant_policy_update)"
    );
}

#[tokio::test]
#[ignore = "requires live Postgres at TEST_DATABASE_URL — run with `--ignored`"]
async fn json_envelope_agent_status_change_triggers_tenant_reload() {
    let (engine, store, pool, gen0) = make_engine_with_listener().await;
    let tenant_id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    let agent_id = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
    seed_policy(&store, tenant_id, agent_id).await;

    let envelope = serde_json::json!({
        "tenant_id": tenant_id,
        "agent_id": agent_id,
        "reason": "agent_status_change",
    })
    .to_string();
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(POLICY_RELOAD_CHANNEL)
        .bind(&envelope)
        .execute(&pool)
        .await
        .expect("pg_notify json envelope (agent_status_change)");

    assert!(
        assert_reload_within(&engine, gen0, 1500).await,
        "engine did not reload on JSON envelope (reason=agent_status_change) — \
         Phase 1 routing is tenant-level even when agent_id is present"
    );
}

#[tokio::test]
#[ignore = "requires live Postgres at TEST_DATABASE_URL — run with `--ignored`"]
async fn json_envelope_unknown_reason_still_triggers_reload() {
    // Fail-safe semantics: unknown `reason` warns then reloads tenant.
    // We assert the reload behaviour; the `warn!` log line is observable via
    // `RUST_LOG=warn` in CI but not asserted here (no `tracing-test` dep).
    let (engine, store, pool, gen0) = make_engine_with_listener().await;
    let tenant_id = "cccccccc-cccc-cccc-cccc-cccccccccccc";
    let agent_id = "dddddddd-dddd-dddd-dddd-dddddddddddd";
    seed_policy(&store, tenant_id, agent_id).await;

    let envelope = serde_json::json!({
        "tenant_id": tenant_id,
        "reason": "unknown_reason_value",
    })
    .to_string();
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(POLICY_RELOAD_CHANNEL)
        .bind(&envelope)
        .execute(&pool)
        .await
        .expect("pg_notify json envelope (unknown reason)");

    assert!(
        assert_reload_within(&engine, gen0, 1500).await,
        "engine did not reload on JSON envelope with unknown reason — \
         consumer must fail-safe and reload anyway"
    );
}

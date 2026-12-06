//! L13a Phase 1 — API-side `PgListener` bridge.
//!
//! Asserts the `policy_reload_bridge` spawned by `spawn_background_tasks`
//! bridges `pg_notify(agentum_policy_reload, ...)` into the process-local
//! `PolicyStore.live` broadcast channel — closing the L04 "shipped but not
//! actually wired" gap where Cedar writes did not wake the PDP's SSE
//! subscriber.
//!
//! Implementation note: rather than reconstruct a full `AppState` (which would
//! require Postgres + ClickHouse + agent registry + vault + blocklist +
//! prometheus + retention scheduler + …), the test invokes the bridge's inner
//! driver `run_policy_reload_bridge_inner(database_url, store)` with a
//! dedicated `PolicyStore::new_for_tests()` instance. The bridge logic under
//! test is identical; only the AppState plumbing is bypassed.
//!
//! Requires a live Postgres reachable at `TEST_DATABASE_URL` (or the default
//! dev URL). Marked `#[ignore]` so the workspace suite doesn't fail on dev
//! machines without Postgres.

use std::sync::Arc;
use std::time::Duration;

use agentum_api::policy_reload_bridge::run_policy_reload_bridge_inner;
use agentum_api::routes::policy_distribution::{PolicyStore, UrgentEvent};
use agentum_authz::POLICY_RELOAD_CHANNEL;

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

/// Subscribe to `store.live` and wait up to `deadline_ms` for an
/// `UrgentEvent::Policy`. Returns `Some(reason)` on success; non-Policy
/// variants (PRE-S2-02 schema/capability events) yield `None`.
async fn await_event(store: &Arc<PolicyStore>, deadline_ms: u64) -> Option<&'static str> {
    let mut rx = store.subscribe_live();
    match tokio::time::timeout(Duration::from_millis(deadline_ms), rx.recv()).await {
        // `subscribe_live` now yields `SeqEvent` (sequenced envelope for
        // `Last-Event-ID` replay); the urgent event is the `.event` field.
        Ok(Ok(seq)) => match seq.event {
            UrgentEvent::Policy { reason, .. } => Some(reason),
            _ => None,
        },
        _ => None,
    }
}

#[tokio::test]
#[ignore = "requires live Postgres at TEST_DATABASE_URL — run with `--ignored`"]
async fn json_envelope_publishes_cedar_reload_event() {
    let pool = make_pg_pool().await;
    let store = PolicyStore::new_for_tests();

    let bridge_url = test_database_url();
    let bridge_store = Arc::clone(&store);
    tokio::spawn(async move {
        run_policy_reload_bridge_inner(bridge_url, bridge_store).await;
    });
    // Give the bridge a window to LISTEN before we NOTIFY.
    tokio::time::sleep(Duration::from_millis(250)).await;

    let envelope = serde_json::json!({
        "tenant_id": "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee",
        "reason": "tenant_policy_update",
        "policy_hash": "deadbeefcafef00d",
    })
    .to_string();
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(POLICY_RELOAD_CHANNEL)
        .bind(&envelope)
        .execute(&pool)
        .await
        .expect("pg_notify json envelope");

    let reason = await_event(&store, 1500).await;
    assert_eq!(
        reason,
        Some("cedar_reload"),
        "bridge did not publish a cedar_reload UrgentEvent within 1.5s — \
         L13a Phase 1 wiring is broken (this closes L04 W2)"
    );
}

#[tokio::test]
#[ignore = "requires live Postgres at TEST_DATABASE_URL — run with `--ignored`"]
async fn bare_string_payload_still_publishes_cedar_reload_event() {
    // Backward-compat path: a legacy producer emitting a bare tenant-id UUID
    // must still wake the SSE channel. The bridge falls back to an empty
    // policy_hash but still emits `reason: "cedar_reload"`.
    let pool = make_pg_pool().await;
    let store = PolicyStore::new_for_tests();

    let bridge_url = test_database_url();
    let bridge_store = Arc::clone(&store);
    tokio::spawn(async move {
        run_policy_reload_bridge_inner(bridge_url, bridge_store).await;
    });
    tokio::time::sleep(Duration::from_millis(250)).await;

    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(POLICY_RELOAD_CHANNEL)
        .bind("ffffffff-ffff-ffff-ffff-ffffffffffff")
        .execute(&pool)
        .await
        .expect("pg_notify bare tenant_id");

    let reason = await_event(&store, 1500).await;
    assert_eq!(
        reason,
        Some("cedar_reload"),
        "bridge did not publish on bare-string fallback within 1.5s — \
         rolling-deploy backward compatibility is broken"
    );
}

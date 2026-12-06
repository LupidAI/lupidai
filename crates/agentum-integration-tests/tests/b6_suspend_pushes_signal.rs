//! B6 — suspend / quarantine / kill must push a signal to the local PDP.
//!
//! The PDP-side unit tests (`crates/agentum-pdp/src/engine.rs::tests`) cover
//! the early-deny short-circuit on a non-`"active"` bundle. The L13a Phase 1
//! integration test (`l13a_phase1_bridge.rs`) covers the `pg_notify` →
//! `PolicyStore.live` bridge wiring. This test stitches the API-side B6
//! contract together end-to-end:
//!
//! 1. Boot the full API in-process (same harness as `l07_scoped_keys.rs`).
//! 2. Register an agent.
//! 3. Fetch `GET /policies/{agent_id}?bundle=true` — assert the bundle
//!    carries `agent_status: "active"`.
//! 4. Subscribe to `PolicyStore.live` (the channel the PDP's SSE subscriber
//!    consumes) and start a stopwatch.
//! 5. POST `/agents/{agent_id}/suspend`.
//! 6. Assert an `UrgentEvent::Policy { reason: "cedar_reload", .. }` lands on
//!    the live broadcast within 5 seconds (polled every 100ms).
//! 7. Fetch the bundle again — assert it now reports `agent_status:
//!    "suspended"`.
//!
//! End-to-end this proves: the suspend handler fires `pg_notify`, the L13a
//! bridge converts it to a `cedar_reload` event, and the bundle endpoint
//! exposes the new status. The PDP's response to that event (refetch +
//! short-circuit) is covered by the unit tests already.
//!
//! Per `.claude/rules/tests.md`, missing infra surfaces rather than silently
//! skipping. Postgres + ClickHouse + Scylla are required.

use std::sync::Arc;
use std::time::{Duration, Instant};

use agentum_api::policy_reload_bridge::run_policy_reload_bridge_inner;
use agentum_api::routes::policy_distribution::{policy_store, UrgentEvent};
use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;

// ─── Shared fixtures (mirror l07_scoped_keys.rs) ─────────────────────────────

const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";
const SYSTEM_TENANT_ID: &str = "00000000-0000-0000-0000-000000000001";

fn make_operator_header(role: &str) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;

    let secret = hex::decode(TEST_OPERATOR_SECRET_HEX).expect("valid hex");
    let window = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 300;
    let payload = format!("test@agentum.dev|{role}|{}|{window}", SYSTEM_TENANT_ID);
    let mut mac = HmacSha256::new_from_slice(&secret).expect("HMAC accepts any key size");
    mac.update(payload.as_bytes());
    let hmac_hex = hex::encode(mac.finalize().into_bytes());
    format!("{payload}.{hmac_hex}")
}

fn admin_client() -> reqwest::Client {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        "X-Agentum-Operator",
        reqwest::header::HeaderValue::from_str(&make_operator_header("admin"))
            .expect("header value is ASCII"),
    );
    reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .expect("client builds")
}

async fn setup_db() -> sqlx::AnyPool {
    sqlx::any::install_default_drivers();
    let db_url = std::env::var("TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string());
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(2)
        .connect(&db_url)
        .await
        .unwrap_or_else(|e| {
            panic!(
                "B6 integration test requires Postgres at TEST_DATABASE_URL ({db_url}); \
                 connect failed: {e}. Set TEST_DATABASE_URL or start the dev docker stack."
            )
        });
    let schema = format!("test_{}", uuid::Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(&format!("SET search_path TO \"{schema}\", public"))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::migrate!("../../migrations")
        .run(&pool)
        .await
        .expect("run workspace migrations against test schema");
    pool
}

async fn build_test_state(pool: sqlx::AnyPool) -> Arc<AppState> {
    let (_, enc_hex) = agentum_identity::CredentialEncryptor::generate();
    let (_, cap_hex) = agentum_identity::CredentialEncryptor::generate();

    let cfg = AgentumConfig {
        encryption_key_hex: enc_hex,
        capability_secret_hex: cap_hex[..64].to_string(),
        operator_secret_hex: TEST_OPERATOR_SECRET_HEX.to_string(),
        hitl_timeout_seconds: 5,
        access_review_days: 90,
        clickhouse_url: Some("http://agentum:agentum_secret@localhost:8123".to_string()),
        scylla_nodes: vec!["127.0.0.1:9042".to_string()],
        ..AgentumConfig::default()
    };

    Arc::new(
        AppState::from_config(&cfg, pool)
            .await
            .expect("B6 integration test requires reachable ClickHouse + Scylla"),
    )
}

async fn start_server(state: Arc<AppState>) -> (String, tokio::sync::oneshot::Sender<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let app = build_router(state);
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await
            .unwrap();
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    (base_url, shutdown_tx)
}

/// WS-FIX-TESTS-ATOMIC-CREATE-MIGRATION — the project-scoped
/// `POST .../agents` was deleted (commit `012455a0`). The canonical
/// creation path is now `POST /workspaces/{ws}/projects` which mints
/// the project AND the agent atomically (cecbc689 feature parity).
/// Returns `(project_id, response_json)` — callers that previously
/// pulled `agent_id` out of the response still get it (the `Project`
/// is flattened at the top level so `body["agent_id"]` works).
async fn register_agent(
    base: &str,
    http: &reqwest::Client,
    name: &str,
    workspace_id: uuid::Uuid,
) -> (uuid::Uuid, serde_json::Value) {
    // WS-FIX-TEST-ARCHETYPE — atomic create enforces the MVP-1 archetype
    // gate at `crates/agentum-api/src/routes/projects.rs:548-555`; only
    // `internal_copilot` and `framework_first` are allowed. The Phase D
    // migration (commit `74ebd1b6`) used the deleted handler's lax
    // `"custom"` default, which now returns 501.
    let body = serde_json::json!({
        "name": format!("proj-{name}"),
        "archetype": "internal_copilot",
        "agent": {
            "name": name,
            "owner_email": "ci@agentum.dev",
            "purpose": "b6-integration",
            "framework": "custom",
            "declared_tools": [],
            "data_classes": [],
        },
    });
    let res = http
        .post(format!("{base}/api/v1/workspaces/{workspace_id}/projects"))
        .json(&body)
        .send()
        .await
        .expect("HTTP atomic create_project");
    let status = res.status();
    let json: serde_json::Value = res.json().await.expect("create_project JSON");
    assert!(
        status.is_success(),
        "atomic create_project → 2xx, got {status} body={json}"
    );
    let project_id = json["project_id"]
        .as_str()
        .and_then(|s| uuid::Uuid::parse_str(s).ok())
        .unwrap_or_else(|| panic!("project_id in response body: {json}"));
    (project_id, json)
}

async fn fetch_bundle(base: &str, http: &reqwest::Client, agent_id: &str) -> serde_json::Value {
    let res = http
        .get(format!("{base}/api/v1/policies/{agent_id}?bundle=true"))
        .send()
        .await
        .expect("HTTP fetch bundle");
    let status = res.status();
    let json: serde_json::Value = res.json().await.expect("bundle JSON");
    assert_eq!(
        status, 200,
        "GET /policies/{agent_id}?bundle=true → 200, got {status} body={json}"
    );
    json
}

// ─── Tests ───────────────────────────────────────────────────────────────────

/// End-to-end: suspend must push `cedar_reload` to the SSE channel within 5s,
/// and the next bundle fetch must report the new `agent_status`.
///
/// Marked `#[ignore]` so the workspace suite stays green on dev machines
/// without all three datastores. Run with `cargo test -p
/// agentum-integration-tests --test b6_suspend_pushes_signal -- --ignored`.
#[tokio::test]
#[ignore = "requires Postgres + ClickHouse + Scylla — run with `--ignored`"]
async fn suspend_emits_cedar_reload_and_flips_bundle_status() {
    let pool = setup_db().await;
    let state = build_test_state(pool.clone()).await;

    // Subscribe to the live broadcast BEFORE starting the server so we
    // don't miss the event. `policy_store(&state)` returns the OnceLock-
    // backed global `Arc<PolicyStore>` — the same instance the L13a
    // `policy_reload_bridge` writes into when it receives `pg_notify`.
    let store = policy_store(&state);
    let mut live_rx = store.subscribe_live();

    // Spawn the L13a Phase 1 bridge manually (the test fixture doesn't
    // call `spawn_background_tasks`). Wires the Postgres `pg_notify` →
    // `PolicyStore.live` translation that the PDP's SSE subscriber depends
    // on. Give it ~250ms to LISTEN before we trigger the notify.
    let database_url = std::env::var("TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string());
    let bridge_store = Arc::clone(&store);
    tokio::spawn(async move {
        run_policy_reload_bridge_inner(database_url, bridge_store).await;
    });
    tokio::time::sleep(Duration::from_millis(250)).await;

    // WS-FIX-TESTS-ATOMIC-CREATE-MIGRATION — seed workspace + WorkspaceOwner
    // grant; the atomic create endpoint mints the project + agent in one tx.
    let workspace_id = agentum_integration_tests::rbac_seeding::seed_workspace_with_owner_grant(
        &pool,
        "test@agentum.dev",
        None,
    )
    .await
    .expect("seed workspace + owner grant");

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = admin_client();

    let (project_id, agent) = register_agent(&base, &http, "b6-suspend-target", workspace_id).await;
    let agent_id = agent
        .get("agent_id")
        .and_then(|v| v.as_str())
        .expect("agent_id in response")
        .to_string();

    // Step 1: bundle should report `agent_status = "active"` for a freshly
    // registered agent. (The registry sets `active` after provisioning
    // completes — this assertion locks the B6 contract.)
    let bundle = fetch_bundle(&base, &http, &agent_id).await;
    let initial_status = bundle
        .get("agent_status")
        .and_then(|v| v.as_str())
        .expect("agent_status field present in bundle");
    assert_eq!(
        initial_status, "active",
        "freshly registered agent must have agent_status=active in bundle"
    );

    // Step 2: suspend the agent. Stopwatch starts here.
    let suspend_started = Instant::now();
    let suspend_res = http
        .post(format!(
            "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/agents/{agent_id}/suspend"
        ))
        .send()
        .await
        .expect("HTTP suspend");
    assert_eq!(
        suspend_res.status(),
        200,
        "suspend → 200; body={}",
        suspend_res.text().await.unwrap_or_default()
    );

    // Step 3: assert a `cedar_reload` event lands on the live channel
    // within 5 seconds. Polling at 100ms via `tokio::time::timeout` on
    // each recv with a 100ms budget — guarantees we exit promptly on
    // success and we never sleep past the 5s deadline.
    let deadline = Duration::from_secs(5);
    let observed = loop {
        let elapsed = suspend_started.elapsed();
        if elapsed >= deadline {
            break None;
        }
        let budget = std::cmp::min(Duration::from_millis(100), deadline - elapsed);
        match tokio::time::timeout(budget, live_rx.recv()).await {
            // `subscribe_live` now yields `SeqEvent` (sequenced envelope for
            // `Last-Event-ID` replay); the urgent event is the `.event` field.
            Ok(Ok(seq)) => match seq.event {
                UrgentEvent::Policy { reason, .. } if reason == "cedar_reload" => {
                    break Some(reason);
                }
                _ => continue, // non-matching event/variant, keep waiting
            },
            Ok(Err(_)) => continue, // lagged / closed — keep polling
            Err(_) => continue,     // 100ms tick without a message
        }
    };
    let took = suspend_started.elapsed();
    assert!(
        observed.is_some(),
        "B6: no cedar_reload event on policy_store.live within 5s of suspend; \
         the suspend handler did not emit pg_notify or the L13a bridge is broken \
         (elapsed={took:?})"
    );
    assert!(
        took < deadline,
        "B6: cedar_reload event arrived in {took:?} (>5s deadline)"
    );

    // Step 4: the bundle now reports `agent_status = "suspended"`. This
    // closes the loop: a PDP polling at any cadence sees the new value
    // and the engine's early-deny fires on the next authorize.
    let post_suspend = fetch_bundle(&base, &http, &agent_id).await;
    let new_status = post_suspend
        .get("agent_status")
        .and_then(|v| v.as_str())
        .expect("agent_status field present in post-suspend bundle");
    assert_eq!(
        new_status, "suspended",
        "post-suspend bundle must surface agent_status=suspended (got {new_status})"
    );
}

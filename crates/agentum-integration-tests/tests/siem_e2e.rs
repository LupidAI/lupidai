//! SIEM integration E2E tests.
//!
//! Spins up a mock HTTP server as the SIEM endpoint, configures
//! `siem_config` in the DB, triggers lifecycle/audit events via the API,
//! and asserts that the mock server received the expected payload.
//!
//! Tests are guarded by `TEST_DATABASE_URL` and real external services
//! (ScyllaDB, ClickHouse). If those aren't available, tests are skipped
//! via the same `setup_db` path used in integration.rs.

use std::sync::Arc;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;
use agentum_identity::CredentialEncryptor;

// ─── Constants ────────────────────────────────────────────────────────────────

const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";

const SYSTEM_TENANT_ID: &str = "00000000-0000-0000-0000-000000000001";

// ─── Helpers (mirrored from integration.rs — tests are separate files) ────────

fn make_admin_header() -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;

    let secret = hex::decode(TEST_OPERATOR_SECRET_HEX).expect("valid hex");
    let window = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 300;
    let payload = format!("test@agentum.dev|admin|{}|{window}", SYSTEM_TENANT_ID);
    let mut mac = HmacSha256::new_from_slice(&secret).expect("HMAC accepts any key size");
    mac.update(payload.as_bytes());
    let hmac_hex = hex::encode(mac.finalize().into_bytes());
    format!("{payload}.{hmac_hex}")
}

fn admin_client() -> reqwest::Client {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        "X-Agentum-Operator",
        reqwest::header::HeaderValue::from_str(&make_admin_header())
            .expect("header value is ASCII"),
    );
    reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .expect("client builds")
}

// Per-test schema-pinned base URL. `setup_db` stores it in a thread-local so
// `build_test_state` can read it back when constructing `AppState`. Mirrors
// `tests/integration.rs::TEST_DB_URL` (WS-FIX-TEST-POOL-SCHEMA-ISOLATION).
thread_local! {
    static TEST_DB_URL: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

async fn setup_db() -> sqlx::AnyPool {
    sqlx::any::install_default_drivers();
    let base_url = std::env::var("TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string());
    let schema = format!("siem_e2e_{}", uuid::Uuid::new_v4().simple());

    // Bootstrap connection to CREATE the schema, then close so the
    // schema-pinned URL is the only thing in flight. Mirrors
    // `tests/integration.rs::setup_db` (WS-FIX-TEST-POOL-SCHEMA-ISOLATION).
    let bootstrap = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect(&base_url)
        .await
        .unwrap();
    sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
        .execute(&bootstrap)
        .await
        .unwrap();
    bootstrap.close().await;

    // WS-FIX-TEST-POOL-SCHEMA-ISOLATION — encode `search_path` in the URL
    // so every `PgPool` `AppState::from_config` opens against
    // `cfg.database_url` (`workspaces_pg_pool`, `audit_pg_pool`,
    // `addon_pg_pool`, the anomaly + alert-rule sidecars) lands in the
    // test schema, not `public`. The pre-fix `SET search_path` on a
    // `max_connections=1` AnyPool only configured the *test*'s pool;
    // sidecar pools fell back to `public` and 404'd on workspace lookups.
    // Mirrors `tests/integration.rs::setup_db` (commit `c483605d`).
    //
    // `search_path = {schema},public` keeps unqualified CREATE TABLE in
    // the test schema while letting pgcrypto/`digest` (referenced by
    // migration 087) still resolve in `public`.
    let schema_url = if base_url.contains('?') {
        format!("{base_url}&options=-csearch_path%3D{schema}%2Cpublic")
    } else {
        format!("{base_url}?options=-csearch_path%3D{schema}%2Cpublic")
    };
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(5)
        .connect(&schema_url)
        .await
        .unwrap();

    sqlx::migrate!("../../migrations")
        .run(&pool)
        .await
        .expect("run workspace migrations against test schema");

    TEST_DB_URL.with(|cell| {
        *cell.borrow_mut() = Some(schema_url);
    });

    pool
}

async fn build_test_state(pool: sqlx::AnyPool) -> Arc<AppState> {
    let (_, enc_hex) = CredentialEncryptor::generate();
    let (_, cap_hex) = CredentialEncryptor::generate();

    let schema_url = TEST_DB_URL.with(|cell| {
        cell.borrow()
            .clone()
            .expect("setup_db must run before build_test_state")
    });

    let cfg = AgentumConfig {
        encryption_key_hex: enc_hex,
        capability_secret_hex: cap_hex[..64].to_string(),
        operator_secret_hex: TEST_OPERATOR_SECRET_HEX.to_string(),
        hitl_timeout_seconds: 5,
        access_review_days: 90,
        // Schema-pinned URL so the per-pool `from_config` connection
        // factories (workspaces_pg_pool, audit_pg_pool, addon_pg_pool)
        // all land in the test schema, not `public`.
        database_url: schema_url,
        clickhouse_url: Some("http://agentum:agentum_secret@localhost:8123".to_string()),
        scylla_nodes: vec!["127.0.0.1:9042".to_string()],
        ..AgentumConfig::default()
    };

    Arc::new(AppState::from_config(&cfg, pool).await.unwrap())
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
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    (base_url, shutdown_tx)
}

/// WS-FIX-TESTS-ATOMIC-CREATE-MIGRATION — seed workspace + WorkspaceOwner
/// grant. The project + agent are minted via the atomic
/// `POST /workspaces/{ws}/projects` endpoint (project-scoped
/// `POST .../agents` was deleted in `012455a0`).
async fn seed_ws(pool: &sqlx::AnyPool) -> uuid::Uuid {
    agentum_integration_tests::rbac_seeding::seed_workspace_with_owner_grant(
        pool,
        "test@agentum.dev",
        None,
    )
    .await
    .expect("seed workspace + owner grant")
}

/// POST the atomic create-project endpoint and return `(project_id,
/// agent_id)`. Replaces the inline `POST .../agents` snippet every
/// pre-migration test used. The `agent.*` body fields below are the
/// minimal set every SIEM e2e cares about.
async fn atomic_create_agent(
    base: &str,
    http: &reqwest::Client,
    workspace_id: uuid::Uuid,
    agent_name: &str,
    owner_email: &str,
    purpose: &str,
) -> (String, String) {
    // WS-FIX-TEST-ARCHETYPE — atomic create enforces the MVP-1 archetype
    // gate (`projects.rs:548-555`); use `internal_copilot` instead of the
    // deleted handler's lax `"custom"` default carried forward by
    // commit `74ebd1b6`.
    let res = http
        .post(format!("{base}/api/v1/workspaces/{workspace_id}/projects"))
        .json(&serde_json::json!({
            "name": format!("proj-{agent_name}"),
            "archetype": "internal_copilot",
            "agent": {
                "name": agent_name,
                "owner_email": owner_email,
                "purpose": purpose,
                "framework": "custom",
                "declared_tools": [],
                "data_classes": [],
            },
        }))
        .send()
        .await
        .unwrap();
    assert!(
        res.status().is_success(),
        "atomic create_project failed: status={} body={:?}",
        res.status(),
        res.text().await
    );
    let body: serde_json::Value = res.json().await.unwrap();
    (
        body["project_id"].as_str().unwrap().to_string(),
        body["agent_id"].as_str().unwrap().to_string(),
    )
}

/// Spin up a minimal axum server that captures the first POST body it receives,
/// returning 200 OK. Returns the server's base URL and a receiver for the captured body.
async fn mock_siem_server() -> (
    String,
    tokio::sync::oneshot::Receiver<serde_json::Value>,
    tokio::sync::oneshot::Sender<()>,
) {
    use axum::{body::to_bytes, extract::Request, routing::post, Router};

    let (body_tx, body_rx) = tokio::sync::oneshot::channel::<serde_json::Value>();
    let body_tx = Arc::new(tokio::sync::Mutex::new(Some(body_tx)));

    let app = Router::new().route(
        "/siem",
        post(move |req: Request| {
            let body_tx = body_tx.clone();
            async move {
                let body = to_bytes(req.into_body(), usize::MAX)
                    .await
                    .unwrap_or_default();
                if let Some(tx) = body_tx.lock().await.take() {
                    let _ =
                        tx.send(serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null));
                }
                axum::http::StatusCode::OK
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await
            .unwrap();
    });
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    (base_url, body_rx, shutdown_tx)
}

/// Spin up a mock server that always returns the given HTTP status.
/// Returns the server's base URL and a counter of received requests.
async fn mock_siem_server_with_status(
    status: u16,
) -> (
    String,
    Arc<std::sync::atomic::AtomicU32>,
    tokio::sync::oneshot::Sender<()>,
) {
    use axum::{routing::post, Router};
    use std::sync::atomic::{AtomicU32, Ordering};

    let counter = Arc::new(AtomicU32::new(0));
    let counter2 = counter.clone();

    let app = Router::new().route(
        "/siem",
        post(move || {
            let counter = counter2.clone();
            async move {
                counter.fetch_add(1, Ordering::Relaxed);
                axum::http::StatusCode::from_u16(status).unwrap_or(axum::http::StatusCode::OK)
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await
            .unwrap();
    });
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    (base_url, counter, shutdown_tx)
}

/// Insert a siem_config row directly into the DB for the system tenant.
async fn insert_siem_config(pool: &sqlx::AnyPool, endpoint_url: &str, enabled: bool) {
    let enabled_int: i64 = if enabled { 1 } else { 0 };
    sqlx::query(
        "INSERT INTO siem_config (id, tenant_id, backend, endpoint_url, auth_token_encrypted, \
         enabled_triggers, risk_threshold, max_retries, enabled) \
         VALUES ($1, $2, 'structured_json', $3, '', \
         '[\"policy_deny\",\"risk_threshold\",\"lifecycle\"]', 0.7, 3, $4) \
         ON CONFLICT (tenant_id) DO UPDATE SET endpoint_url=$3, enabled=$4",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(SYSTEM_TENANT_ID)
    .bind(endpoint_url)
    .bind(enabled_int)
    .execute(pool)
    .await
    .unwrap();
}

/// Insert a siem_config row with a chosen backend identifier.
async fn insert_siem_config_with_backend(pool: &sqlx::AnyPool, backend: &str, endpoint_url: &str) {
    sqlx::query(
        "INSERT INTO siem_config (id, tenant_id, backend, endpoint_url, auth_token_encrypted, \
         enabled_triggers, risk_threshold, max_retries, enabled) \
         VALUES ($1, $2, $3, $4, '', \
         '[\"policy_deny\",\"risk_threshold\",\"lifecycle\"]', 0.7, 3, 1) \
         ON CONFLICT (tenant_id) DO UPDATE SET backend=$3, endpoint_url=$4, enabled=1",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(SYSTEM_TENANT_ID)
    .bind(backend)
    .bind(endpoint_url)
    .execute(pool)
    .await
    .unwrap();
}

// ─── Tests ────────────────────────────────────────────────────────────────────

/// Suspend an agent → assert the mock SIEM endpoint received a lifecycle payload
/// containing the expected tenant_id and event="suspended".
#[tokio::test]
async fn siem_dispatch_lifecycle_suspend_reaches_configured_endpoint() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;

    // Start mock SIEM and register its URL in siem_config.
    let (siem_base, body_rx, _siem_shutdown) = mock_siem_server().await;
    let siem_url = format!("{siem_base}/siem");
    insert_siem_config(&pool, &siem_url, true).await;

    // Build state + API server.
    let state = build_test_state(pool.clone()).await;
    let (base, _shutdown) = start_server(state.clone()).await;
    let http = admin_client();

    // Atomic create project + agent — yields the agent_id we suspend below.
    let (project_id, agent_id) = atomic_create_agent(
        &base,
        &http,
        workspace_id,
        "siem-test-agent",
        "siem@agentum.dev",
        "SIEM e2e test",
    )
    .await;

    // Suspend the agent — this should fire a SIEM dispatch.
    let suspend = http
        .post(format!(
            "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/agents/{agent_id}/suspend"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(suspend.status(), 200, "suspend failed");

    // Wait up to 2 s for the mock SIEM to receive the payload.
    let payload = tokio::time::timeout(std::time::Duration::from_secs(2), body_rx)
        .await
        .expect("mock SIEM did not receive a request within 2 s")
        .expect("channel closed before payload arrived");

    // The StructuredJSON formatter wraps the trigger in a top-level envelope.
    assert_eq!(
        payload["event_type"].as_str().unwrap_or(""),
        "lifecycle",
        "expected lifecycle event_type, got: {payload}"
    );
    assert_eq!(
        payload["tenant_id"].as_str().unwrap_or(""),
        SYSTEM_TENANT_ID,
        "tenant_id mismatch"
    );
    let nested = &payload["payload"];
    assert_eq!(
        nested["trigger_type"].as_str().unwrap_or(""),
        "lifecycle_alert",
        "expected lifecycle_alert trigger_type in nested payload"
    );
    assert_eq!(
        nested["event"].as_str().unwrap_or(""),
        "suspended",
        "expected event=suspended"
    );
    assert_eq!(
        nested["agent_id"].as_str().unwrap_or(""),
        agent_id,
        "agent_id mismatch"
    );
}

/// Mock SIEM returns 500 on every request. After dispatch the DLQ table
/// should contain an entry for the system tenant.
#[tokio::test]
async fn siem_dispatch_dlq_on_server_error() {
    let pool = setup_db().await;

    // Start a mock that always returns 500.
    // Set max_retries=0 in config so there's only one attempt (avoids slow test).
    let (siem_base, _counter, _siem_shutdown) = mock_siem_server_with_status(500).await;
    let siem_url = format!("{siem_base}/siem");

    // Insert siem_config with max_retries=0 so the DLQ is hit immediately.
    sqlx::query(
        "INSERT INTO siem_config (id, tenant_id, backend, endpoint_url, auth_token_encrypted, \
         enabled_triggers, risk_threshold, max_retries, enabled) \
         VALUES ($1, $2, 'structured_json', $3, '', \
         '[\"policy_deny\",\"risk_threshold\",\"lifecycle\"]', 0.7, 0, 1)",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(SYSTEM_TENANT_ID)
    .bind(&siem_url)
    .execute(&pool)
    .await
    .unwrap();

    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool.clone()).await;
    let (base, _shutdown) = start_server(state.clone()).await;
    let http = admin_client();

    // Atomic create — register + suspend an agent to trigger a SIEM dispatch.
    let (project_id, agent_id) = atomic_create_agent(
        &base,
        &http,
        workspace_id,
        "dlq-test-agent",
        "dlq@agentum.dev",
        "DLQ test",
    )
    .await;

    let suspend = http
        .post(format!(
            "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/agents/{agent_id}/suspend"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(suspend.status(), 200);

    // Give the background task time to exhaust retries and write the DLQ entry.
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;

    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM siem_dead_letter_queue WHERE tenant_id = $1")
            .bind(SYSTEM_TENANT_ID)
            .fetch_one(&pool)
            .await
            .unwrap();

    assert!(
        count >= 1,
        "expected at least one DLQ entry for tenant {SYSTEM_TENANT_ID}, found {count}"
    );
}

/// Configure backend = `elastic_ecs` and assert the body the mock receives
/// uses Elastic Common Schema dotted-field shape (event.action, event.outcome,
/// event.severity, agent.id, organization.id).
#[tokio::test]
async fn siem_elastic_ecs_emits_dotted_fields() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;

    let (siem_base, body_rx, _siem_shutdown) = mock_siem_server().await;
    let siem_url = format!("{siem_base}/siem");
    insert_siem_config_with_backend(&pool, "elastic_ecs", &siem_url).await;

    let state = build_test_state(pool.clone()).await;
    let (base, _shutdown) = start_server(state.clone()).await;
    let http = admin_client();

    let (project_id, agent_id) = atomic_create_agent(
        &base,
        &http,
        workspace_id,
        "ecs-test-agent",
        "ecs@agentum.dev",
        "ECS shape e2e test",
    )
    .await;

    let suspend = http
        .post(format!(
            "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/agents/{agent_id}/suspend"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(suspend.status(), 200);

    let payload = tokio::time::timeout(std::time::Duration::from_secs(2), body_rx)
        .await
        .expect("mock SIEM did not receive a request within 2 s")
        .expect("channel closed before payload arrived");

    assert_eq!(
        payload["event.kind"].as_str().unwrap_or(""),
        "alert",
        "expected ECS event.kind=alert, got: {payload}"
    );
    assert!(
        payload["event.action"].as_str().is_some(),
        "missing event.action: {payload}"
    );
    assert_eq!(
        payload["organization.id"].as_str().unwrap_or(""),
        SYSTEM_TENANT_ID,
        "organization.id mismatch"
    );
    assert_eq!(
        payload["agent.id"].as_str().unwrap_or(""),
        agent_id,
        "agent.id mismatch"
    );
    assert!(
        payload["@timestamp"].as_str().is_some(),
        "ECS shape must include @timestamp"
    );
    assert!(
        payload["event.severity"].is_number(),
        "event.severity must be numeric"
    );
}

/// Suspend an agent with backend="wazuh" → assert the mock receiver got
/// a flat, `agentum.*`-prefixed JSON object (not a `rule.*` shape, which
/// is what Wazuh's rule engine *produces* after matching, not what a
/// source emits).
#[tokio::test]
async fn siem_wazuh_emits_flat_agentum_prefixed_fields() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;

    let (siem_base, body_rx, _siem_shutdown) = mock_siem_server().await;
    let siem_url = format!("{siem_base}/siem");
    insert_siem_config_with_backend(&pool, "wazuh", &siem_url).await;

    let state = build_test_state(pool.clone()).await;
    let (base, _shutdown) = start_server(state.clone()).await;
    let http = admin_client();

    let (project_id, agent_id) = atomic_create_agent(
        &base,
        &http,
        workspace_id,
        "wazuh-test-agent",
        "wazuh@agentum.dev",
        "Wazuh shape e2e test",
    )
    .await;

    let suspend = http
        .post(format!(
            "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/agents/{agent_id}/suspend"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(suspend.status(), 200);

    let payload = tokio::time::timeout(std::time::Duration::from_secs(2), body_rx)
        .await
        .expect("mock SIEM did not receive a request within 2 s")
        .expect("channel closed before payload arrived");

    // Source-shape: top-level `integration=agentum` + `agentum.*` namespace.
    assert_eq!(
        payload["integration"].as_str().unwrap_or(""),
        "agentum",
        "missing top-level integration=agentum: {payload}"
    );
    assert!(
        payload["@timestamp"].as_str().is_some(),
        "missing @timestamp: {payload}"
    );
    let a = &payload["agentum"];
    assert!(a.is_object(), "agentum block missing: {payload}");
    assert_eq!(a["category"].as_str().unwrap_or(""), "lifecycle");
    assert_eq!(a["tenant_id"].as_str().unwrap_or(""), SYSTEM_TENANT_ID);
    assert_eq!(a["agent_id"].as_str().unwrap_or(""), agent_id);
    assert!(a["signature_id"].as_str().is_some());
    assert!(a["trigger"].is_object());

    // Source MUST NOT emit `rule.*` — Wazuh assigns rule.id/level itself
    // via the operator's local_rules.xml. Surfacing it would collide.
    assert!(
        payload.get("rule").is_none(),
        "wazuh source MUST NOT emit rule.* — that's the rule engine's output: {payload}"
    );
}

/// End-to-end Sentinel DCR wiring: stand up a mock AAD token endpoint
/// (overriding `AGENTUM_SIEM_SENTINEL_AAD_HOST`), populate the six
/// Sentinel columns + an encrypted client secret, trigger a lifecycle
/// event, and assert the engine drove the AAD token-exchange flow.
///
/// The DCE POST itself uses `https://{dce_host}/...` per Microsoft's
/// public contract; reqwest won't downgrade to http, so the test stops
/// at the AAD hit — that already proves the full dispatcher → engine →
/// auth path is wired (no other code path on this branch calls
/// `SentinelDcrAuth::token`).
#[tokio::test]
async fn siem_sentinel_dcr_aad_token_exchange_runs() {
    use axum::{routing::post, Router};
    use std::sync::atomic::{AtomicU32, Ordering};

    let pool = setup_db().await;
    let state = build_test_state(pool.clone()).await;

    // Mock AAD token endpoint.
    let aad_hits = Arc::new(AtomicU32::new(0));
    let aad_hits_clone = aad_hits.clone();
    let aad_app = Router::new().route(
        "/:tenant/oauth2/v2.0/token",
        post(move || {
            let aad_hits = aad_hits_clone.clone();
            async move {
                aad_hits.fetch_add(1, Ordering::Relaxed);
                axum::Json(serde_json::json!({
                    "access_token": "fake-bearer-token",
                    "expires_in": 3600,
                    "token_type": "Bearer"
                }))
            }
        }),
    );
    let aad_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let aad_addr = aad_listener.local_addr().unwrap();
    let aad_base = format!("http://{aad_addr}");
    let (_aad_shutdown_tx, aad_shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        axum::serve(aad_listener, aad_app)
            .with_graceful_shutdown(async {
                let _ = aad_shutdown_rx.await;
            })
            .await
            .unwrap();
    });
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    std::env::set_var("AGENTUM_SIEM_SENTINEL_AAD_HOST", &aad_base);

    // Encrypt the AAD client secret with the per-tenant AAD binding.
    let aad = format!("siem:{SYSTEM_TENANT_ID}:sentinel_aad_client_secret");
    let secret_encrypted = state
        .encryptor
        .encrypt_with_aad(b"fake-client-secret", aad.as_bytes())
        .expect("encrypt sentinel secret");

    sqlx::query(
        "INSERT INTO siem_config (id, tenant_id, backend, endpoint_url, auth_token_encrypted, \
         enabled_triggers, risk_threshold, max_retries, enabled, \
         sentinel_dce_host, sentinel_dcr_immutable_id, sentinel_stream_name, \
         sentinel_aad_tenant_id, sentinel_aad_client_id, sentinel_aad_client_secret_encrypted) \
         VALUES ($1, $2, 'sentinel_dcr', '', '', \
         '[\"policy_deny\",\"risk_threshold\",\"lifecycle\"]', 0.7, 0, 1, \
         'unreachable.example.invalid', 'dcr-fake-immutable-id', 'Custom-AgentumAudit_CL', \
         'tenant-fake-aad', 'client-id-fake', $3)",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(SYSTEM_TENANT_ID)
    .bind(&secret_encrypted)
    .execute(&pool)
    .await
    .unwrap();

    let workspace_id = seed_ws(&pool).await;
    let (base, _shutdown) = start_server(state.clone()).await;
    let http = admin_client();

    let (project_id, agent_id) = atomic_create_agent(
        &base,
        &http,
        workspace_id,
        "dcr-test-agent",
        "dcr@agentum.dev",
        "Sentinel DCR e2e",
    )
    .await;

    let suspend = http
        .post(format!(
            "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/agents/{agent_id}/suspend"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(suspend.status(), 200);

    let mut waited_ms = 0u64;
    while aad_hits.load(Ordering::Relaxed) == 0 && waited_ms < 2000 {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        waited_ms += 50;
    }
    assert!(
        aad_hits.load(Ordering::Relaxed) >= 1,
        "Sentinel DCR engine should have requested an AAD token but didn't ({waited_ms}ms waited)"
    );

    std::env::remove_var("AGENTUM_SIEM_SENTINEL_AAD_HOST");
}

/// With siem enabled=0, a suspend action must not result in any request
/// to the mock SIEM server.
#[tokio::test]
async fn siem_disabled_config_does_not_dispatch() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;

    let (siem_base, counter, _siem_shutdown) = mock_siem_server_with_status(200).await;
    let siem_url = format!("{siem_base}/siem");
    // enabled = 0 → dispatcher should silently skip.
    insert_siem_config(&pool, &siem_url, false).await;

    let state = build_test_state(pool.clone()).await;
    let (base, _shutdown) = start_server(state.clone()).await;
    let http = admin_client();

    let (project_id, agent_id) = atomic_create_agent(
        &base,
        &http,
        workspace_id,
        "no-siem-agent",
        "nosiem@agentum.dev",
        "disabled SIEM test",
    )
    .await;

    let suspend = http
        .post(format!(
            "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/agents/{agent_id}/suspend"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(suspend.status(), 200);

    // Wait a moment to give any erroneous async task a chance to fire.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    assert_eq!(
        counter.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "mock SIEM should not have received any request when SIEM is disabled"
    );
}

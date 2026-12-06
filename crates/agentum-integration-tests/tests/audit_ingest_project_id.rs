//! Task 4.2 — Audit ingest resolves `project_id` from `agent_id`.
//!
//! The batch ingest handler at
//! `crates/agentum-api/src/routes/audit_ingest.rs::ingest_audit_events_batch`
//! must populate `AuditEvent.project_id` from the agent's owning project at
//! ingest time. The ClickHouse `audit_events.project_id` column already
//! exists (Task 4.1, runtime DDL in `crates/agentum-audit/src/store.rs`);
//! the ingest-time write is what this test covers.
//!
//! Harness mirrors `tests/l05_audit_ingest.rs`: full API boots in-process
//! against a per-test Postgres schema + the real ClickHouse audit store;
//! we read emitted events via `state.recorder.subscribe()` instead of a
//! ClickHouse round-trip (`recorder.emit` populates the in-memory broadcast
//! channel and the ClickHouse writer with the same struct).
//!
//! TDD pre-implementation expectation: the assertion on the emitted
//! event's `project_id` returns `None`. Post-implementation expectation:
//! `Some(project_id)`.

use std::sync::Arc;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;
use agentum_identity::CredentialEncryptor;
use uuid::Uuid;

const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";
const SYSTEM_TENANT_ID: &str = "00000000-0000-0000-0000-000000000001";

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

async fn setup_db() -> sqlx::AnyPool {
    sqlx::any::install_default_drivers();
    let db_url = std::env::var("TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string());
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect(&db_url)
        .await
        .unwrap_or_else(|e| {
            panic!(
                "audit_ingest_project_id integration test requires Postgres at TEST_DATABASE_URL \
                 ({db_url}); connect failed: {e}. Set TEST_DATABASE_URL or start the dev docker stack."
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
    let (_, enc_hex) = CredentialEncryptor::generate();
    let (_, cap_hex) = CredentialEncryptor::generate();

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
            .expect("integration test requires reachable ClickHouse + Scylla"),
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
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    (base_url, shutdown_tx)
}

/// Register an agent under the system tenant via the admin-authed API and
/// return `(agent_id, session_jwt)` — same pattern as `l05_audit_ingest.rs`.
async fn register_agent_with_jwt(
    base: &str,
    http: &reqwest::Client,
    name: &str,
) -> (String, String) {
    let res = http
        .post(format!("{base}/api/v1/agents"))
        .json(&serde_json::json!({
            "name": name,
            "owner_email": "ci@agentum.dev",
            "purpose": "audit_ingest project_id resolution test",
            "framework": "custom",
            "declared_tools": [],
            "data_classes": [],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        201,
        "agent register failed: {:?}",
        res.text().await
    );
    let body: serde_json::Value = res.json().await.unwrap();
    (
        body["agent_id"].as_str().unwrap().to_string(),
        body["session_jwt"].as_str().unwrap().to_string(),
    )
}

/// Seed a workspace + project, then link the given agent to that project.
/// Mirrors the pattern in `ev_01_alerts_migration.rs::seed_linked_chain`
/// (workspace → project → agent) but parameterised on an existing agent.
/// Returns the new `project_id`.
async fn seed_project_and_link_agent(pool: &sqlx::AnyPool, agent_id: &str) -> Uuid {
    let workspace_id = Uuid::new_v4();
    let project_id = Uuid::new_v4();
    let tenant_id = SYSTEM_TENANT_ID;

    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1::uuid, $2, $3, $4, 'audit-ingest-project-id@example.com') \
         ON CONFLICT DO NOTHING",
    )
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .bind(format!("ws-{}", &workspace_id.to_string()[..8]))
    .bind(format!("ws-{}", &workspace_id.to_string()[..8]))
    .execute(pool)
    .await
    .expect("insert workspace");

    sqlx::query(
        "INSERT INTO projects (project_id, workspace_id, tenant_id, name, slug, archetype, \
                               agent_id, created_by_email) \
         VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'custom', $6, \
                 'audit-ingest-project-id@example.com')",
    )
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .bind(format!("proj-{}", &project_id.to_string()[..8]))
    .bind(format!("proj-{}", &project_id.to_string()[..8]))
    .bind(agent_id)
    .execute(pool)
    .await
    .expect("insert project");

    sqlx::query("UPDATE agents SET project_id = $1::uuid WHERE agent_id = $2")
        .bind(project_id.to_string())
        .bind(agent_id)
        .execute(pool)
        .await
        .expect("link agent → project");

    project_id
}

/// Task 4.2 — batch ingest must populate `project_id` from `agent_id`.
///
/// We don't round-trip via ClickHouse: the `FlightRecorder` broadcasts the
/// exact `AuditEvent` struct it writes to ClickHouse, so subscribing to
/// the broadcast channel asserts on the same value the column would carry.
#[tokio::test]
async fn batch_ingest_resolves_project_id_from_agent_id() {
    let pool = setup_db().await;
    let state = build_test_state(pool.clone()).await;
    let mut rx = state.recorder.subscribe();
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    let (agent_id, jwt) =
        register_agent_with_jwt(&base, &http, "audit-ingest-project-id-resolve").await;
    let project_id = seed_project_and_link_agent(&pool, &agent_id).await;

    let res = reqwest::Client::new()
        .post(format!("{base}/api/v1/audit/ingest/batch"))
        .header("authorization", format!("Bearer {jwt}"))
        .json(&serde_json::json!({
            "events": [
                {
                    "session_id": "sess-task-4-2",
                    "event_type": "tool_call",
                    "outcome": "ok",
                }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200, "body: {:?}", res.text().await);

    // Recorder broadcasts within milliseconds.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let mut emitted: Vec<_> = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        emitted.push(ev);
    }
    let target = emitted
        .iter()
        .find(|ev| ev.session_id == "sess-task-4-2")
        .expect("emitted event for sess-task-4-2");
    assert_eq!(target.agent_id, agent_id);
    assert_eq!(
        target.project_id.as_deref(),
        Some(project_id.to_string().as_str()),
        "batch ingest must resolve project_id from the agent_id's row in `agents`"
    );
}

/// Agents that are not linked to any project still ingest successfully —
/// `project_id` is `None` and the event flows through. Guards against an
/// implementation that hard-rejects un-onboarded agents.
#[tokio::test]
async fn batch_ingest_no_project_link_emits_none() {
    let pool = setup_db().await;
    let state = build_test_state(pool.clone()).await;
    let mut rx = state.recorder.subscribe();
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    let (agent_id, jwt) = register_agent_with_jwt(&base, &http, "audit-ingest-no-project").await;

    let res = reqwest::Client::new()
        .post(format!("{base}/api/v1/audit/ingest/batch"))
        .header("authorization", format!("Bearer {jwt}"))
        .json(&serde_json::json!({
            "events": [
                { "session_id": "sess-task-4-2-noproj", "event_type": "tool_call", "outcome": "ok" }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);

    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let mut emitted: Vec<_> = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        emitted.push(ev);
    }
    let target = emitted
        .iter()
        .find(|ev| ev.session_id == "sess-task-4-2-noproj")
        .expect("emitted event for sess-task-4-2-noproj");
    assert_eq!(target.agent_id, agent_id);
    assert_eq!(
        target.project_id, None,
        "agents with no project_id must emit project_id=None, not an error"
    );
}

//! L06a — `/audit/ingest{,/batch}` preserves PDP-side fields end-to-end.
//!
//! Regression guard for the wire-contract gap closed by L06a: the Rust
//! deserialization struct at `crates/agentum-api/src/routes/audit_ingest.rs`
//! historically had no fields for `policy_hash`, `decision_source`,
//! `span_id`, or `parent_span_id`. `serde::Deserialize` discards unknown
//! keys silently, so every L06 / L05c-shaped event from the SDK landed in
//! ClickHouse with empty strings and `None` span ids.
//!
//! Three scenarios:
//!   1. Single `/audit/ingest` carries all four fields → emitted `AuditEvent`
//!      preserves all four values.
//!   2. Batch `/audit/ingest/batch` with two events (one `LocalPdpDecision`,
//!      one `LocalPdpStale`) → both emitted `AuditEvent`s preserve per-event
//!      values.
//!   3. Backward compatibility — pre-L06 payload omits all four keys → 200,
//!      emitted `AuditEvent` has empty strings for the `String` columns and
//!      `None` for the `Option<String>` span ids (matches pre-L06a behavior).
//!
//! Per `.claude/rules/tests.md`, this test surfaces missing infra rather
//! than skipping silently: if `TEST_DATABASE_URL` Postgres or the
//! ClickHouse URL aren't reachable, `build_test_state()` panics with a
//! clear message and the test fails.

use std::sync::Arc;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;
use agentum_core::models::audit::AuditEventType;
use agentum_identity::CredentialEncryptor;

// ─── Shared fixtures (mirror l05_audit_ingest.rs) ────────────────────────────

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
                "L06a integration test requires Postgres at TEST_DATABASE_URL ({db_url}); \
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
    let (_, enc_hex) = CredentialEncryptor::generate();
    let (_, cap_hex) = CredentialEncryptor::generate();

    let cfg = AgentumConfig {
        encryption_key_hex: enc_hex,
        capability_secret_hex: cap_hex[..64].to_string(),
        operator_secret_hex: TEST_OPERATOR_SECRET_HEX.to_string(),
        // ADR-0009 Phase 7: policies live in Postgres; no `policies_dir`.
        hitl_timeout_seconds: 5,
        access_review_days: 90,
        clickhouse_url: Some("http://agentum:agentum_secret@localhost:8123".to_string()),
        scylla_nodes: vec!["127.0.0.1:9042".to_string()],
        ..AgentumConfig::default()
    };

    Arc::new(
        AppState::from_config(&cfg, pool)
            .await
            .expect("L06a integration test requires a reachable ClickHouse + Scylla"),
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

/// WS-FIX-TESTS-ATOMIC-CREATE-MIGRATION — seed workspace + WorkspaceOwner
/// grant. The atomic `POST /workspaces/{ws}/projects` then mints the
/// project + agent in one transaction.
async fn seed_ws(pool: &sqlx::AnyPool) -> uuid::Uuid {
    agentum_integration_tests::rbac_seeding::seed_workspace_with_owner_grant(
        pool,
        "test@agentum.dev",
        None,
    )
    .await
    .expect("seed workspace + owner grant")
}

/// Register an agent under the system tenant via the atomic create-project
/// endpoint (project-scoped `POST .../agents` was deleted in `012455a0`).
/// Returns `(agent_id, session_jwt)`. Mirrors `l05_audit_ingest.rs`.
async fn register_agent_with_jwt(
    base: &str,
    http: &reqwest::Client,
    name: &str,
    workspace_id: uuid::Uuid,
) -> (String, String) {
    // WS-FIX-TEST-ARCHETYPE — atomic create enforces the MVP-1 archetype
    // gate (`projects.rs:548-555`); use `internal_copilot` instead of the
    // deleted handler's lax `"custom"` default carried forward by
    // commit `74ebd1b6`.
    let res = http
        .post(format!("{base}/api/v1/workspaces/{workspace_id}/projects"))
        .json(&serde_json::json!({
            "name": format!("proj-{name}"),
            "archetype": "internal_copilot",
            "agent": {
                "name": name,
                "owner_email": "ci@agentum.dev",
                "purpose": "L06a audit ingest test",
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
        "atomic create_project failed: {:?}",
        res.text().await
    );
    let body: serde_json::Value = res.json().await.unwrap();
    (
        body["agent_id"].as_str().unwrap().to_string(),
        body["credential"]["session_jwt"]
            .as_str()
            .unwrap()
            .to_string(),
    )
}

/// Insert an API key directly into the `api_keys` table, bypassing the
/// admin-bootstrap routes. Returns the plaintext key the caller should
/// send as `X-API-Key`. Mirrors `l05_audit_ingest.rs::insert_api_key`.
async fn insert_api_key(
    pool: &sqlx::AnyPool,
    plaintext: &str,
    tenant_id: &str,
    role: &str,
    email: &str,
    agent_scope: Option<&str>,
) {
    use argon2::password_hash::{PasswordHasher, SaltString};
    use argon2::Argon2;

    let salt = SaltString::generate(&mut argon2::password_hash::rand_core::OsRng);
    let hash = Argon2::default()
        .hash_password(plaintext.as_bytes(), &salt)
        .expect("argon2 hash")
        .to_string();

    let fp = agentum_api::middleware::auth::compute_api_key_fingerprint(plaintext);

    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let scope_s = agent_scope.unwrap_or("");

    sqlx::query(
        "INSERT INTO api_keys \
         (id, tenant_id, role, email, argon2_hash, created_by, created_at, \
          agent_scope, expires_at, ip_allow_cidrs, scope_features, label, \
          key_fingerprint) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, NULLIF($8, ''), NULL, NULL, NULL, NULL, $9)",
    )
    .bind(&id)
    .bind(tenant_id)
    .bind(role)
    .bind(email)
    .bind(&hash)
    .bind("test:l06a")
    .bind(&now)
    .bind(scope_s)
    .bind(&fp)
    .execute(pool)
    .await
    .expect("insert api_keys row");
}

// ─── Tests ────────────────────────────────────────────────────────────────────

/// Scenario 1 — single `/audit/ingest` preserves all four PDP fields end-to-end.
#[tokio::test]
async fn single_ingest_preserves_pdp_fields() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool.clone()).await;
    let mut rx = state.recorder.subscribe();
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    let (agent_id, _jwt) =
        register_agent_with_jwt(&base, &http, "l06a-single-pdp-fields", workspace_id).await;

    let plaintext = format!("ak_test_l06a_single_{}", uuid::Uuid::new_v4().simple());
    insert_api_key(
        &pool,
        &plaintext,
        SYSTEM_TENANT_ID,
        "operator",
        "l06a-single@agentum.dev",
        Some(&agent_id),
    )
    .await;

    let res = reqwest::Client::new()
        .post(format!("{base}/api/v1/audit/ingest"))
        .header("x-api-key", &plaintext)
        .json(&serde_json::json!({
            "session_id": "sess-l06a-single",
            "event_type": "local_pdp_decision",
            "outcome": "allow",
            "agent_id": agent_id,
            "policy_hash": "deadbeef",
            "decision_source": "local_pdp",
            "span_id": "0123456789abcdef",
            "parent_span_id": "fedcba9876543210",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200, "body: {:?}", res.text().await);

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let mut emitted: Vec<_> = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        emitted.push(ev);
    }
    let target = emitted
        .iter()
        .find(|ev| ev.session_id == "sess-l06a-single")
        .expect("emitted event for sess-l06a-single");

    assert_eq!(target.event_type, AuditEventType::LocalPdpDecision);
    assert_eq!(target.policy_hash, "deadbeef");
    assert_eq!(target.decision_source, "local_pdp");
    assert_eq!(target.span_id.as_deref(), Some("0123456789abcdef"));
    assert_eq!(target.parent_span_id.as_deref(), Some("fedcba9876543210"));
}

/// Scenario 2 — batch `/audit/ingest/batch` preserves per-event PDP fields.
#[tokio::test]
async fn batch_ingest_preserves_pdp_fields_per_event() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool.clone()).await;
    let mut rx = state.recorder.subscribe();
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    let (agent_id, _jwt) =
        register_agent_with_jwt(&base, &http, "l06a-batch-pdp-fields", workspace_id).await;

    let plaintext = format!("ak_test_l06a_batch_{}", uuid::Uuid::new_v4().simple());
    insert_api_key(
        &pool,
        &plaintext,
        SYSTEM_TENANT_ID,
        "operator",
        "l06a-batch@agentum.dev",
        Some(&agent_id),
    )
    .await;

    let res = reqwest::Client::new()
        .post(format!("{base}/api/v1/audit/ingest/batch"))
        .header("x-api-key", &plaintext)
        .json(&serde_json::json!({
            "events": [
                {
                    "session_id": "sess-l06a-batch-decision",
                    "event_type": "local_pdp_decision",
                    "outcome": "allow",
                    "agent_id": agent_id,
                    "policy_hash": "aaa",
                    "decision_source": "local_pdp",
                    "span_id": "1111111111111111",
                    "parent_span_id": "2222222222222222",
                },
                {
                    "session_id": "sess-l06a-batch-stale",
                    "event_type": "local_pdp_stale",
                    "outcome": "ok",
                    "agent_id": agent_id,
                    "policy_hash": "bbb",
                    "decision_source": "local_pdp",
                    "span_id": "3333333333333333",
                    "parent_span_id": "4444444444444444",
                },
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200, "body: {:?}", res.text().await);
    let body: serde_json::Value = res.json().await.unwrap();
    assert_eq!(body["ingested"], serde_json::json!(2));

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let mut emitted: Vec<_> = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        emitted.push(ev);
    }

    let decision = emitted
        .iter()
        .find(|ev| ev.session_id == "sess-l06a-batch-decision")
        .expect("emitted event for sess-l06a-batch-decision");
    assert_eq!(decision.event_type, AuditEventType::LocalPdpDecision);
    assert_eq!(decision.policy_hash, "aaa");
    assert_eq!(decision.decision_source, "local_pdp");
    assert_eq!(decision.span_id.as_deref(), Some("1111111111111111"));
    assert_eq!(decision.parent_span_id.as_deref(), Some("2222222222222222"));

    let stale = emitted
        .iter()
        .find(|ev| ev.session_id == "sess-l06a-batch-stale")
        .expect("emitted event for sess-l06a-batch-stale");
    assert_eq!(stale.event_type, AuditEventType::LocalPdpStale);
    assert_eq!(stale.policy_hash, "bbb");
    assert_eq!(stale.decision_source, "local_pdp");
    assert_eq!(stale.span_id.as_deref(), Some("3333333333333333"));
    assert_eq!(stale.parent_span_id.as_deref(), Some("4444444444444444"));
}

/// Scenario 3 — backward-compat: pre-L06 payloads (no `policy_hash`,
/// `decision_source`, `span_id`, or `parent_span_id`) still ingest. The
/// emitted `AuditEvent` has empty strings for the `String` columns and
/// `None` for the `Option<String>` span ids — matches pre-L06a behavior.
#[tokio::test]
async fn ingest_without_pdp_fields_back_compat() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool.clone()).await;
    let mut rx = state.recorder.subscribe();
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    let (agent_id, _jwt) =
        register_agent_with_jwt(&base, &http, "l06a-backcompat", workspace_id).await;

    let plaintext = format!("ak_test_l06a_backcompat_{}", uuid::Uuid::new_v4().simple());
    insert_api_key(
        &pool,
        &plaintext,
        SYSTEM_TENANT_ID,
        "operator",
        "l06a-backcompat@agentum.dev",
        Some(&agent_id),
    )
    .await;

    let res = reqwest::Client::new()
        .post(format!("{base}/api/v1/audit/ingest"))
        .header("x-api-key", &plaintext)
        .json(&serde_json::json!({
            "session_id": "sess-l06a-backcompat",
            "event_type": "tool_call",
            "outcome": "ok",
            "agent_id": agent_id,
            // No policy_hash / decision_source / span_id / parent_span_id.
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200, "body: {:?}", res.text().await);

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let mut emitted: Vec<_> = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        emitted.push(ev);
    }
    let target = emitted
        .iter()
        .find(|ev| ev.session_id == "sess-l06a-backcompat")
        .expect("emitted event for sess-l06a-backcompat");

    assert_eq!(target.policy_hash, "", "missing policy_hash → empty string");
    assert_eq!(
        target.decision_source, "",
        "missing decision_source → empty string"
    );
    assert!(target.span_id.is_none(), "missing span_id → None");
    assert!(
        target.parent_span_id.is_none(),
        "missing parent_span_id → None"
    );
}

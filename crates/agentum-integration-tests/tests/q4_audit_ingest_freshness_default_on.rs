//! Q4 — `/audit/ingest` replay-prevention default is now ON.
//!
//! Migration `162_audit_ingest_freshness_default_on.sql` flipped the
//! `tenant_settings.audit_ingest_require_freshness` default to `TRUE` and
//! backfilled existing OFF/NULL rows. Combined with the in-`lib.rs` DDL
//! flip (`crates/agentum-api/src/lib.rs:2116`) and the
//! AnyPool→PgPool fix in `check_freshness_headers`
//! (`crates/agentum-api/src/routes/audit_ingest.rs::check_freshness_headers`),
//! a fresh tenant now rejects `/audit/ingest` calls that omit
//! `X-Agentum-Nonce` + `X-Agentum-Timestamp`.
//!
//! The AnyPool→PgPool fix is load-bearing: `sqlx::AnyPool` cannot decode
//! Postgres `BOOL` at runtime (`AnyDriverError("Any driver does not
//! support the Postgres type PgTypeInfo(Bool)")`), so the prior code
//! silently errored on the `SELECT audit_ingest_require_freshness` and
//! `.unwrap_or(None).unwrap_or(false)` returned `false`, permanently
//! disabling the gate. Without the swap to `state.audit_pg_pool`, the
//! default flip is a no-op at runtime — these tests would still see 200
//! responses on the no-headers path.
//!
//! Per `.claude/rules/tests.md`, the test surfaces missing infra rather
//! than skipping silently: if Postgres / ClickHouse / Scylla are
//! unreachable, `build_test_state` panics with a clear message.
//!
//! Two paired tests:
//!   1. POST without freshness headers → 403 `permission_denied`.
//!   2. POST with valid headers → 200 `{ "ok": true }`.

use std::sync::Arc;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;
use agentum_identity::CredentialEncryptor;

// ─── Shared fixtures (mirror tests/l05_audit_ingest.rs) ──────────────────────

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

thread_local! {
    static TEST_DB_URL: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

async fn setup_db() -> sqlx::AnyPool {
    sqlx::any::install_default_drivers();
    let base_url = std::env::var("TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string());
    let schema = format!("test_{}", uuid::Uuid::new_v4().simple());

    let bootstrap = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect(&base_url)
        .await
        .unwrap_or_else(|e| {
            panic!(
                "Q4 integration test requires Postgres at TEST_DATABASE_URL ({base_url}); \
                 connect failed: {e}. Set TEST_DATABASE_URL or start the dev docker stack."
            )
        });
    sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
        .execute(&bootstrap)
        .await
        .unwrap();
    bootstrap.close().await;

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
        database_url: schema_url,
        clickhouse_url: Some("http://agentum:agentum_secret@localhost:8123".to_string()),
        scylla_nodes: vec!["127.0.0.1:9042".to_string()],
        ..AgentumConfig::default()
    };

    Arc::new(
        AppState::from_config(&cfg, pool)
            .await
            .expect("Q4 integration test requires a reachable ClickHouse + Scylla"),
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

async fn seed_ws(pool: &sqlx::AnyPool) -> uuid::Uuid {
    agentum_integration_tests::rbac_seeding::seed_workspace_with_owner_grant(
        pool,
        "test@agentum.dev",
        None,
    )
    .await
    .expect("seed workspace + owner grant")
}

/// Materialise a `tenant_settings` row for the system tenant so the
/// column defaults (post-migration 162: `audit_ingest_require_freshness
/// = TRUE`) take effect. The atomic project-create flow used by
/// `register_agent_with_jwt` does NOT seed `tenant_settings` (only
/// `signup`, `superadmin`, and `upsert_tenant_settings` do), so without
/// this row `check_freshness_headers` reads `NULL` and the gate stays
/// off — masking the Q4 fix. We `ON CONFLICT DO NOTHING` so re-runs in
/// the same schema are inert. Inserting only `tenant_id` is the
/// canonical "take the DDL defaults" pattern — every other column
/// (including the freshness flag) inherits its `DEFAULT`.
async fn seed_default_tenant_settings(pool: &sqlx::AnyPool, tenant_id: &str) {
    sqlx::query("INSERT INTO tenant_settings (tenant_id) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(tenant_id)
        .execute(pool)
        .await
        .expect("seed default tenant_settings row");
}

/// Register an agent under the system tenant and return `(agent_id,
/// session_jwt)`. Same atomic create-project path used by
/// `l05_audit_ingest.rs::register_agent_with_jwt`.
async fn register_agent_with_jwt(
    base: &str,
    http: &reqwest::Client,
    name: &str,
    workspace_id: uuid::Uuid,
) -> (String, String) {
    let res = http
        .post(format!("{base}/api/v1/workspaces/{workspace_id}/projects"))
        .json(&serde_json::json!({
            "name": format!("proj-{name}"),
            "archetype": "internal_copilot",
            "agent": {
                "name": name,
                "owner_email": "ci@agentum.dev",
                "purpose": "Q4 audit ingest freshness test",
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

// ─── Tests ────────────────────────────────────────────────────────────────────

/// Q4 — fresh tenant (created under migration 162's default) rejects
/// `/audit/ingest` without freshness headers. Pre-Q4 this returned 200
/// because the column defaulted to FALSE.
///
/// The 403 only fires when:
///   (a) the DDL default is TRUE (migration 162 + `lib.rs:2116`), AND
///   (b) `check_freshness_headers` reads through `audit_pg_pool` (PgPool),
///       not `pool` (AnyPool) — see the AnyPool↔BOOL note on the function.
/// If either is missing the test will see a 200 — the assertion below is
/// load-bearing for both fixes.
#[tokio::test]
async fn missing_freshness_headers_rejected_by_default() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    seed_default_tenant_settings(&pool, SYSTEM_TENANT_ID).await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    let (_agent_id, jwt) =
        register_agent_with_jwt(&base, &http, "q4-missing-headers", workspace_id).await;

    let res = reqwest::Client::new()
        .post(format!("{base}/api/v1/audit/ingest"))
        .header("authorization", format!("Bearer {jwt}"))
        .json(&serde_json::json!({
            "session_id": "sess-q4-missing",
            "event_type": "tool_call",
            "outcome": "ok",
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(
        res.status(),
        reqwest::StatusCode::FORBIDDEN,
        "Q4 default-on freshness gate must reject ingest without nonce+timestamp; got {} (body: {:?})",
        res.status(),
        res.text().await
    );
    let body: serde_json::Value = res.json().await.unwrap();
    assert_eq!(
        body["code"], "permission_denied",
        "stable error code expected from `PermissionDenied` mapping; body: {body}"
    );
    let err_msg = body["error"].as_str().unwrap_or("");
    assert!(
        err_msg.contains("X-Agentum-Nonce") || err_msg.contains("X-Agentum-Timestamp"),
        "error message should name the missing freshness header; got: {err_msg:?}"
    );
}

/// Q4 happy path — fresh tenant with the default-on gate accepts
/// `/audit/ingest` when the SDK sends valid `X-Agentum-Nonce` + a fresh
/// `X-Agentum-Timestamp` (unix seconds).
#[tokio::test]
async fn freshness_headers_present_accepted() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    seed_default_tenant_settings(&pool, SYSTEM_TENANT_ID).await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    let (_agent_id, jwt) =
        register_agent_with_jwt(&base, &http, "q4-headers-present", workspace_id).await;

    let nonce = uuid::Uuid::new_v4().to_string();
    let ts = chrono::Utc::now().timestamp().to_string();

    let res = reqwest::Client::new()
        .post(format!("{base}/api/v1/audit/ingest"))
        .header("authorization", format!("Bearer {jwt}"))
        .header("x-agentum-nonce", &nonce)
        .header("x-agentum-timestamp", &ts)
        .json(&serde_json::json!({
            "session_id": "sess-q4-happy",
            "event_type": "tool_call",
            "outcome": "ok",
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(
        res.status(),
        reqwest::StatusCode::OK,
        "valid freshness headers should be accepted; body: {:?}",
        res.text().await
    );
    let body: serde_json::Value = res.json().await.unwrap();
    assert_eq!(body["ok"], serde_json::Value::Bool(true));
}

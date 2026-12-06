//! WS-V2-06 — route-reorg 308 redirect coverage.
//!
//! Verifies the tactical reorg that renamed five genuinely tenant-scoped route
//! groups to scope-correct `/tenant/*` paths while keeping the old flat paths
//! alive as `308 Permanent Redirect` shims for one release:
//!
//!   /operators*        → /tenant/operators*
//!   /groups*           → /tenant/groups*
//!   /siem/*            → /tenant/siem/*
//!   /compliance/*      → /tenant/compliance/*
//!   /prompt-blocklist* → /tenant/prompt-blocklist*
//!
//! For each renamed group it asserts:
//!   - GET the OLD flat path → 308 with `Location: /api/v1/tenant/...` and
//!     `x-deprecated: true`.
//!   - GET the NEW path → the handler responds (not a 308, not a 404).
//!
//! It also pins the explicitly-DEFERRED routes (`/admin/webhooks`, `/shadow`,
//! `/analytics/*`, `/alert-rules`) to their flat paths: they must NOT have been
//! renamed or deleted by this ticket.
//!
//! Gated on live Postgres + ClickHouse + Scylla because `AppState` construction
//! requires them; run with `--ignored` when the datastores are reachable.

use std::sync::Arc;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;
use agentum_identity::CredentialEncryptor;

// ─── Harness (mirrors tests/integration.rs) ────────────────────────────────────

const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";

const SYSTEM_TENANT_ID: &str = "00000000-0000-0000-0000-000000000001";

/// Compute a valid `X-Agentum-Operator` header value for the admin role.
/// Payload format: `<email>|<role>|<tenant_id>|<window>` — must match
/// `middleware/auth.rs`.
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
    let payload = format!("test@agentum.dev|admin|{SYSTEM_TENANT_ID}|{window}");
    let mut mac = HmacSha256::new_from_slice(&secret).expect("HMAC accepts any key size");
    mac.update(payload.as_bytes());
    let hmac_hex = hex::encode(mac.finalize().into_bytes());
    format!("{payload}.{hmac_hex}")
}

/// Client that injects the operator HMAC and does NOT follow redirects, so the
/// 308 status + `Location` are observable.
fn no_redirect_client() -> reqwest::Client {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        "X-Agentum-Operator",
        reqwest::header::HeaderValue::from_str(&make_admin_header())
            .expect("header value is ASCII"),
    );
    reqwest::Client::builder()
        .default_headers(headers)
        .redirect(reqwest::redirect::Policy::none())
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
        .unwrap();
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

// ─── Assertions ─────────────────────────────────────────────────────────────

/// Assert the OLD flat path returns 308 with the expected `Location` and the
/// `x-deprecated` marker.
async fn assert_redirected(
    http: &reqwest::Client,
    base: &str,
    old_path: &str,
    expected_location: &str,
) {
    let resp = http
        .get(format!("{base}{old_path}"))
        .send()
        .await
        .unwrap_or_else(|e| panic!("GET {old_path} sends: {e}"));
    assert_eq!(
        resp.status(),
        308,
        "GET {old_path} should 308 Permanent Redirect, got {}",
        resp.status()
    );
    let location = resp
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert_eq!(
        location, expected_location,
        "GET {old_path} Location header mismatch"
    );
    let deprecated = resp
        .headers()
        .get("x-deprecated")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert_eq!(
        deprecated, "true",
        "GET {old_path} must carry x-deprecated: true"
    );
}

/// Assert the path is served by a handler — i.e. it is NOT a 308 redirect and
/// NOT a 404. (Auth/validation 4xx/5xx are acceptable; we only care that the
/// route is mounted at this location and is not the deprecation shim.)
async fn assert_handler_mounted(http: &reqwest::Client, base: &str, path: &str) {
    let resp = http
        .get(format!("{base}{path}"))
        .send()
        .await
        .unwrap_or_else(|e| panic!("GET {path} sends: {e}"));
    assert_ne!(
        resp.status(),
        308,
        "GET {path} must hit a handler, not a 308 redirect"
    );
    assert_ne!(
        resp.status(),
        404,
        "GET {path} must be mounted (got 404 — route missing)"
    );
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn old_flat_paths_308_redirect_to_tenant_scoped() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;
    let http = no_redirect_client();

    // One representative old path per renamed group → 308 + Location.
    assert_redirected(
        &http,
        &base,
        "/api/v1/operators",
        "/api/v1/tenant/operators",
    )
    .await;
    assert_redirected(&http, &base, "/api/v1/groups", "/api/v1/tenant/groups").await;
    assert_redirected(
        &http,
        &base,
        "/api/v1/siem/config",
        "/api/v1/tenant/siem/config",
    )
    .await;
    assert_redirected(
        &http,
        &base,
        "/api/v1/compliance/report",
        "/api/v1/tenant/compliance/report",
    )
    .await;
    assert_redirected(
        &http,
        &base,
        "/api/v1/prompt-blocklist",
        "/api/v1/tenant/prompt-blocklist",
    )
    .await;

    // A dynamic-segment old path redirects to its static collection root.
    assert_redirected(
        &http,
        &base,
        "/api/v1/siem/metrics",
        "/api/v1/tenant/siem/metrics",
    )
    .await;
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn new_tenant_scoped_paths_are_handler_mounted() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;
    let http = no_redirect_client();

    // New paths must reach a handler (not the deprecation shim, not a 404).
    assert_handler_mounted(&http, &base, "/api/v1/tenant/operators").await;
    assert_handler_mounted(&http, &base, "/api/v1/tenant/groups").await;
    assert_handler_mounted(&http, &base, "/api/v1/tenant/siem/config").await;
    assert_handler_mounted(&http, &base, "/api/v1/tenant/siem/metrics").await;
    assert_handler_mounted(&http, &base, "/api/v1/tenant/compliance/report").await;
    assert_handler_mounted(&http, &base, "/api/v1/tenant/prompt-blocklist").await;
}

#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn deferred_routes_remain_at_flat_paths() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;
    let http = no_redirect_client();

    // WS-V2-06 explicitly did NOT rename or delete these. They must still be
    // served at their flat paths by a handler (no 308, no 404).
    //
    // /admin/webhooks — has 7 live frontend callers; must NOT be deleted.
    assert_handler_mounted(&http, &base, "/api/v1/admin/webhooks").await;
    // shadow / analytics / alert-rules — deferred to the full-reorg spec; their
    // master-IA home is project scope, which needs schema work first.
    assert_handler_mounted(&http, &base, "/api/v1/shadow").await;
    assert_handler_mounted(&http, &base, "/api/v1/analytics/event-volume").await;
    assert_handler_mounted(&http, &base, "/api/v1/alert-rules").await;
}

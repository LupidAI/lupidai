//! WS-ROUTE-REORG-AGENTS-D — asserts every deprecated flat
//! `/api/v1/agents*` and `/api/v1/users*` path returns 404 after the
//! AGENTS reorg family lands. NOT 308 — Wave-2 is single-mount; the
//! legacy paths are deleted, not redirected.
//!
//! Companion coverage to `ws_v2_07_unversioned_routes_404.rs` (which
//! pins the un-versioned `/agents`, `/users`, etc. bare-mount removal)
//! and the carve-out test `ws_v2_06_route_reorg_308.rs` (which pins
//! the Wave-1 redirect targets — explicitly scoped to Wave-1, not
//! extended here).
//!
//! Per `.claude/rules/tests.md`, this test surfaces missing infra
//! rather than skipping silently. `#[ignore]`-gated on live Postgres +
//! ClickHouse + Scylla; run under `make test-integration` with the dev
//! docker stack reachable.

use std::sync::Arc;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;
use agentum_identity::CredentialEncryptor;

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
    let payload = format!("test@agentum.dev|admin|{SYSTEM_TENANT_ID}|{window}");
    let mut mac = HmacSha256::new_from_slice(&secret).expect("HMAC accepts any key size");
    mac.update(payload.as_bytes());
    let hmac_hex = hex::encode(mac.finalize().into_bytes());
    format!("{payload}.{hmac_hex}")
}

/// Client that injects the operator HMAC header and does NOT follow
/// redirects, so the "single-mount, no 308" assertion is observable.
fn admin_client() -> reqwest::Client {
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

    Arc::new(
        AppState::from_config(&cfg, pool)
            .await
            .expect("requires live ClickHouse + Scylla"),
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

/// Every deprecated flat `/api/v1/agents*` and `/api/v1/users*` path
/// returns 404. The assertion is "the route itself is gone", not
/// "authentication or authorisation succeeded" — the operator HMAC is
/// valid; the router never resolves these paths to a handler.
///
/// NOT a 308: Wave-2 is single-mount with no redirects. The previously
/// flat handlers now live exclusively under
/// `/api/v1/workspaces/{ws}/projects/{p}/agents...` (or the
/// workspace-aggregate forms — see WS-ROUTE-REORG-AGENTS-{A,B,C}).
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla (TEST_DATABASE_URL et al)"]
async fn flat_agent_paths_return_404() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    // A real UUID — keeps the path-shape valid so the 404 cannot be
    // explained away as path-parsing failure. Same UUID across every
    // sub-test; the assertion is on the route, not the payload.
    let zid = "00000000-0000-0000-0000-000000000000";
    let dead_paths: [(&str, String); 21] = [
        ("POST", "/api/v1/agents".to_string()),
        ("GET", "/api/v1/agents".to_string()),
        ("GET", "/api/v1/agents/stats".to_string()),
        ("GET", format!("/api/v1/agents/{zid}")),
        ("PUT", format!("/api/v1/agents/{zid}")),
        ("PUT", format!("/api/v1/agents/{zid}/status")),
        ("POST", format!("/api/v1/agents/{zid}/kill")),
        ("POST", format!("/api/v1/agents/{zid}/rotate")),
        ("POST", format!("/api/v1/agents/{zid}/suspend")),
        ("POST", format!("/api/v1/agents/{zid}/activate")),
        ("POST", format!("/api/v1/agents/{zid}/quarantine")),
        ("GET", format!("/api/v1/agents/{zid}/interception-health")),
        ("GET", format!("/api/v1/agents/{zid}/users")),
        ("GET", format!("/api/v1/agents/{zid}/analytics")),
        ("GET", format!("/api/v1/agents/{zid}/users/activity-matrix")),
        ("GET", format!("/api/v1/users/{zid}")),
        ("GET", format!("/api/v1/users/{zid}/sessions")),
        ("GET", "/api/v1/agents/orphans".to_string()),
        ("POST", "/api/v1/agents/orphans/detect".to_string()),
        ("POST", format!("/api/v1/agents/{zid}/delegate")),
        ("GET", format!("/api/v1/agents/{zid}/delegate/verify")),
    ];

    for (method, path) in dead_paths.iter() {
        let req = match *method {
            "GET" => http.get(format!("{base}{path}")),
            "POST" => http.post(format!("{base}{path}")),
            "PUT" => http.put(format!("{base}{path}")),
            other => panic!("unsupported method {other}"),
        };
        let res = req
            .send()
            .await
            .unwrap_or_else(|e| panic!("send {method} {path}: {e}"));
        assert_eq!(
            res.status().as_u16(),
            404,
            "expected 404 (route gone) on {method} {path}; got {} (Wave-2 is single-mount — no 308)",
            res.status()
        );
    }
}

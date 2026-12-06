//! WS-V2-07 — single-mount: the unversioned root mount of `api_routes()` was
//! deleted, so every management route is now served ONLY under `/api/v1`.
//!
//! Before this ticket `build_router` mounted `api_routes()` twice — nested at
//! `/api/v1` AND merged bare at the root — so every route resolved at both
//! `/api/v1/<x>` and `/<x>`. That bare root merge is gone. This suite pins the
//! new behavior:
//!
//!   - bare `/workspaces`                         → 404 (unversioned mount gone)
//!   - `/api/v1/workspaces`                        → handler (NOT 404)
//!   - `/api/v1/templates/workspaces`              → handler (NOT 404) — the
//!     `templates.rs` route string was relativized so it resolves under the nest
//!     instead of double-prefixing.
//!   - `/api/v1/api/v1/templates/workspaces`       → 404 (no double-prefix mount)
//!   - `/api/v1/operators`                         → 308 (WS-V2-06 redirect, which
//!     lives in `api_routes` with a relative path, still fires under the nest)
//!   - bare `/operators`                           → 404 (the old flat alias is
//!     gone too)
//!
//! Gated on live Postgres + ClickHouse + Scylla because `AppState` construction
//! requires them; run with `--ignored` when the datastores are reachable.

use std::sync::Arc;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;
use agentum_identity::CredentialEncryptor;

// ─── Harness (mirrors tests/ws_v2_06_route_reorg_308.rs) ────────────────────────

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
/// 308 status is observable and a bare-path 404 is never masked by a follow.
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

async fn status_of(http: &reqwest::Client, base: &str, path: &str) -> u16 {
    http.get(format!("{base}{path}"))
        .send()
        .await
        .unwrap_or_else(|e| panic!("GET {path} sends: {e}"))
        .status()
        .as_u16()
}

// ─── Tests ──────────────────────────────────────────────────────────────────

/// The bare (unversioned) mount is gone — `/workspaces` with no `/api/v1`
/// prefix must 404. The versioned form must still reach a handler (any of
/// 200/401/403 depending on auth — just not a 404).
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn unversioned_workspaces_404_versioned_resolves() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;
    let http = no_redirect_client();

    assert_eq!(
        status_of(&http, &base, "/workspaces").await,
        404,
        "bare /workspaces must 404 after the unversioned root mount was removed"
    );

    let versioned = status_of(&http, &base, "/api/v1/workspaces").await;
    assert_ne!(
        versioned, 404,
        "/api/v1/workspaces must reach a handler (got 404 — route missing)"
    );
    assert_ne!(
        versioned, 308,
        "/api/v1/workspaces is a handler, not a redirect shim"
    );
}

/// `templates.rs` registered the ABSOLUTE `/api/v1/templates/workspaces`
/// string; under the single nest that would have double-prefixed to
/// `/api/v1/api/v1/...`. After relativizing it to `/templates/workspaces` the
/// canonical `/api/v1/templates/workspaces` resolves and the double-prefix
/// 404s.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn templates_workspaces_resolves_without_double_prefix() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;
    let http = no_redirect_client();

    let canonical = status_of(&http, &base, "/api/v1/templates/workspaces").await;
    assert_ne!(
        canonical, 404,
        "/api/v1/templates/workspaces must resolve (got 404 — relative-path fix missing)"
    );
    assert_ne!(
        canonical, 308,
        "/api/v1/templates/workspaces is a handler, not a redirect shim"
    );

    assert_eq!(
        status_of(&http, &base, "/api/v1/api/v1/templates/workspaces").await,
        404,
        "the double-prefixed path must 404 — no /api/v1/api/v1 mount exists"
    );
}

/// The WS-V2-06 308 redirects live inside `api_routes()` with relative paths,
/// so after the single-mount change the versioned old path still 308s while
/// the bare flat alias 404s.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn ws_v2_06_redirect_still_fires_under_single_mount() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;
    let http = no_redirect_client();

    assert_eq!(
        status_of(&http, &base, "/api/v1/operators").await,
        308,
        "/api/v1/operators must still 308-redirect to /api/v1/tenant/operators"
    );

    assert_eq!(
        status_of(&http, &base, "/operators").await,
        404,
        "bare /operators must 404 — the unversioned alias is gone"
    );
}

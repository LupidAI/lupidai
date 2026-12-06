//! L05 — `/audit/ingest{,/batch}` API-key auth parity + JWT regression guard.
//!
//! Boots the full API in-process (with a per-test Postgres schema and the
//! real ClickHouse audit store) and exercises both ingest routes under
//! both auth modes:
//!
//! * **JWT path** — byte-identical to pre-L05. The gateway audit shipper
//!   at `crates/agentum-gateway/src/policy_sync.rs:349-382` ships
//!   `{ events: [...] }` with `Authorization: Bearer <jwt>` and only reads
//!   the HTTP status code; this test fails if the response shape or status
//!   regresses. Includes an explicit anti-spoof test where the request body
//!   carries a wrong `agent_id` and the JWT claim must win.
//!
//! * **API-key path** — new in L05. The SDK plane only ever holds an API
//!   key (see `sdk/typescript/src/client.ts:310-319`). Tests cover:
//!     - Scoped key + matching body `agent_id` → 200
//!     - Scoped key + mismatched body `agent_id` → 403
//!     - Tenant-wide key + cross-tenant body `agent_id` → 403
//!     - Missing body `agent_id` → 422 (`AgentumError::Config` per spec)
//!
//! Per `.claude/rules/tests.md`, this test surfaces missing infra rather
//! than skipping silently: if `TEST_DATABASE_URL` Postgres or the
//! ClickHouse URL aren't reachable, `build_test_state()` panics with a
//! clear message and the test fails. CI runs against the dev docker stack
//! at `localhost:5432` + `localhost:8123`.

use std::sync::Arc;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;
use agentum_identity::CredentialEncryptor;

// ─── Shared fixtures (mirror tests/integration.rs) ───────────────────────────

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
    let schema = format!("test_{}", uuid::Uuid::new_v4().simple());

    // Bootstrap connection to CREATE the schema, then close so the
    // schema-pinned URL is the only thing in flight. Mirrors
    // `tests/integration.rs::setup_db` (WS-FIX-TEST-POOL-SCHEMA-ISOLATION).
    let bootstrap = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect(&base_url)
        .await
        .unwrap_or_else(|e| {
            panic!(
                "L05 integration test requires Postgres at TEST_DATABASE_URL ({base_url}); \
                 connect failed: {e}. Set TEST_DATABASE_URL or start the dev docker stack."
            )
        });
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
        // ADR-0009 Phase 7: policies live in Postgres; no `policies_dir`.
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

    Arc::new(
        AppState::from_config(&cfg, pool)
            .await
            .expect("L05 integration test requires a reachable ClickHouse + Scylla"),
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

// ─── L05-specific helpers ────────────────────────────────────────────────────

/// WS-FIX-TESTS-ATOMIC-CREATE-MIGRATION — seed only the workspace + a
/// WorkspaceOwner grant; the atomic `POST /workspaces/{ws}/projects`
/// mints the project + agent in one transaction.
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
/// Returns `(agent_id, session_jwt)`. The session JWT is the same shape
/// used by the existing audit_ingest tests in `agentum-api/src/lib.rs`.
///
/// `agent_id` is sourced from `body["agent_id"]` — the `Project` is
/// flattened at the top level, so the field name matches the deleted
/// register-agent response shape (commit `cecbc689` feature parity).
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
                "purpose": "L05 audit ingest test",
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
/// send as `X-API-Key`. Mirrors the INSERT shape used by
/// `crates/agentum-api/src/routes/admin_keys.rs:391-413`.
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

    // Argon2 hash. The verify path is timing-safe; we don't care about
    // randomness here, but use a real RNG-derived salt to mirror prod.
    let salt = SaltString::generate(&mut argon2::password_hash::rand_core::OsRng);
    let hash = Argon2::default()
        .hash_password(plaintext.as_bytes(), &salt)
        .expect("argon2 hash")
        .to_string();

    // Use the production fingerprint helper directly — it's truncated to
    // 16 hex chars with a domain separator, which a naive SHA-256 would
    // not match. `compute_api_key_fingerprint` is already `pub` for
    // exactly this reason.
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
    .bind("test:l05")
    .bind(&now)
    .bind(scope_s)
    .bind(&fp)
    .execute(pool)
    .await
    .expect("insert api_keys row");
}

/// Insert a tenant row directly so cross-tenant tests have a real row to
/// reference. Mirrors `crates/agentum-api/src/routes/admin_bootstrap.rs`
/// — minimal columns only.
async fn insert_tenant(pool: &sqlx::AnyPool, tenant_id: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let _ = sqlx::query(
        "INSERT INTO tenants (id, name, created_at) VALUES ($1, $2, $3) \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(tenant_id)
    .bind(format!("test-tenant-{}", &tenant_id[..8]))
    .bind(&now)
    .execute(pool)
    .await;
}

// ─── Tests ────────────────────────────────────────────────────────────────────

/// Regression guard for the gateway audit shipper: JWT-authed
/// single-event POST returns 200 with the legacy `{ "ok": true }` shape.
#[tokio::test]
async fn jwt_path_single_ingest_unchanged() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    let (_agent_id, jwt) =
        register_agent_with_jwt(&base, &http, "l05-jwt-single", workspace_id).await;

    let res = reqwest::Client::new()
        .post(format!("{base}/api/v1/audit/ingest"))
        .header("authorization", format!("Bearer {jwt}"))
        .json(&serde_json::json!({
            "session_id": "sess-l05-jwt-1",
            "event_type": "tool_call",
            "outcome": "ok",
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(res.status(), 200);
    let body: serde_json::Value = res.json().await.unwrap();
    assert_eq!(body["ok"], serde_json::Value::Bool(true));
}

/// Gateway shape: `{ events: [...] }` Bearer-authed batch POST returns
/// 200 with `{ "ingested": N }`. This is the exact wire shape that
/// `crates/agentum-gateway/src/policy_sync.rs:402-403` produces.
#[tokio::test]
async fn jwt_path_batch_ingest_gateway_shape_unchanged() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    let (_agent_id, jwt) =
        register_agent_with_jwt(&base, &http, "l05-jwt-batch", workspace_id).await;

    let res = reqwest::Client::new()
        .post(format!("{base}/api/v1/audit/ingest/batch"))
        .header("authorization", format!("Bearer {jwt}"))
        .json(&serde_json::json!({
            "events": [
                { "session_id": "sess-l05-jwt-2", "event_type": "tool_call", "outcome": "ok" },
                { "session_id": "sess-l05-jwt-2", "event_type": "tool_call", "outcome": "ok" },
            ],
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(res.status(), 200);
    let body: serde_json::Value = res.json().await.unwrap();
    assert_eq!(body["ingested"], serde_json::json!(2));
}

/// Anti-spoof: JWT path ignores body `agent_id` even when set to a
/// foreign value. The audit row must record the JWT claim's agent_id,
/// not the body's claim.
#[tokio::test]
async fn jwt_path_body_agent_id_ignored_anti_spoof() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool).await;
    let mut rx = state.recorder.subscribe();
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    let (real_agent_id, jwt) =
        register_agent_with_jwt(&base, &http, "l05-jwt-spoof", workspace_id).await;
    let bogus_agent_id = uuid::Uuid::new_v4().to_string();
    assert_ne!(real_agent_id, bogus_agent_id);

    let res = reqwest::Client::new()
        .post(format!("{base}/api/v1/audit/ingest"))
        .header("authorization", format!("Bearer {jwt}"))
        .json(&serde_json::json!({
            "session_id": "sess-l05-spoof",
            "event_type": "tool_call",
            "outcome": "ok",
            // The spoof attempt — body claims a foreign agent_id; the
            // JWT's claim must win.
            "agent_id": bogus_agent_id,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);

    // Recorder broadcasts within milliseconds.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let mut emitted: Vec<_> = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        emitted.push(ev);
    }
    let target = emitted
        .iter()
        .find(|ev| ev.session_id == "sess-l05-spoof")
        .expect("emitted event for sess-l05-spoof");
    assert_eq!(
        target.agent_id, real_agent_id,
        "JWT claim must win over body.agent_id (anti-spoof)"
    );
    assert_ne!(
        target.agent_id, bogus_agent_id,
        "body.agent_id must NOT propagate on the JWT path"
    );
}

/// API-key path with an agent-scoped key + matching body `agent_id`
/// succeeds. The audit row records the resolved agent_id.
#[tokio::test]
async fn api_key_scoped_match_writes_row() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool.clone()).await;
    let mut rx = state.recorder.subscribe();
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    let (agent_id, _jwt) =
        register_agent_with_jwt(&base, &http, "l05-apikey-scoped", workspace_id).await;

    let plaintext = format!("ak_test_l05_scoped_{}", uuid::Uuid::new_v4().simple());
    insert_api_key(
        &pool,
        &plaintext,
        SYSTEM_TENANT_ID,
        "operator",
        "scoped@agentum.dev",
        Some(&agent_id),
    )
    .await;

    let res = reqwest::Client::new()
        .post(format!("{base}/api/v1/audit/ingest"))
        .header("x-api-key", &plaintext)
        .json(&serde_json::json!({
            "session_id": "sess-l05-scoped",
            "event_type": "tool_call",
            "outcome": "ok",
            "agent_id": agent_id,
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
        .find(|ev| ev.session_id == "sess-l05-scoped")
        .expect("emitted event for sess-l05-scoped");
    assert_eq!(target.agent_id, agent_id);
    assert_eq!(target.tenant_id, SYSTEM_TENANT_ID);
}

/// API-key path on the batch route with a scoped key + matching body
/// `agent_id` succeeds with `{ "ingested": 2 }`.
#[tokio::test]
async fn api_key_scoped_match_batch_writes_rows() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool.clone()).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    let (agent_id, _jwt) =
        register_agent_with_jwt(&base, &http, "l05-apikey-scoped-batch", workspace_id).await;

    let plaintext = format!("ak_test_l05_batch_{}", uuid::Uuid::new_v4().simple());
    insert_api_key(
        &pool,
        &plaintext,
        SYSTEM_TENANT_ID,
        "operator",
        "scoped-batch@agentum.dev",
        Some(&agent_id),
    )
    .await;

    let res = reqwest::Client::new()
        .post(format!("{base}/api/v1/audit/ingest/batch"))
        .header("x-api-key", &plaintext)
        .json(&serde_json::json!({
            "events": [
                {
                    "session_id": "sess-l05-scoped-batch",
                    "event_type": "tool_call",
                    "outcome": "ok",
                    "agent_id": agent_id,
                },
                {
                    "session_id": "sess-l05-scoped-batch",
                    "event_type": "tool_call",
                    "outcome": "ok",
                    "agent_id": agent_id,
                },
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200, "body: {:?}", res.text().await);
    let body: serde_json::Value = res.json().await.unwrap();
    assert_eq!(body["ingested"], serde_json::json!(2));
}

/// API-key path with a missing body `agent_id` rejects with the
/// `AgentumError::Config` shape (HTTP 422 — see
/// `crates/agentum-api/src/error.rs:52-55`). The spec literal code uses
/// `AgentumError::Config` so the actual status is 422, not the 400
/// mentioned colloquially in the spec test description.
#[tokio::test]
async fn api_key_missing_agent_id_rejected() {
    let pool = setup_db().await;
    let state = build_test_state(pool.clone()).await;
    let (base, _shutdown) = start_server(state).await;

    let plaintext = format!("ak_test_l05_missing_{}", uuid::Uuid::new_v4().simple());
    insert_api_key(
        &pool,
        &plaintext,
        SYSTEM_TENANT_ID,
        "operator",
        "missing@agentum.dev",
        None, // tenant-wide
    )
    .await;

    let res = reqwest::Client::new()
        .post(format!("{base}/api/v1/audit/ingest"))
        .header("x-api-key", &plaintext)
        .json(&serde_json::json!({
            "session_id": "sess-l05-missing",
            "event_type": "tool_call",
            "outcome": "ok",
            // No agent_id — must reject.
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 422, "expected 422 from AgentumError::Config");
}

/// API-key path with a scoped key + mismatched body `agent_id` rejects
/// 403 via `require_agent_scope_match`. The mismatched ID is a real
/// agent in the same tenant — only the scope check should fire.
#[tokio::test]
async fn api_key_scoped_mismatch_rejected_403() {
    let pool = setup_db().await;
    let ws_a = seed_ws(&pool).await;
    let ws_b = seed_ws(&pool).await;
    let state = build_test_state(pool.clone()).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    let (agent_a, _jwt_a) = register_agent_with_jwt(&base, &http, "l05-scope-a", ws_a).await;
    let (agent_b, _jwt_b) = register_agent_with_jwt(&base, &http, "l05-scope-b", ws_b).await;
    assert_ne!(agent_a, agent_b);

    // Key is scoped to agent_a; we try to write as agent_b.
    let plaintext = format!("ak_test_l05_mismatch_{}", uuid::Uuid::new_v4().simple());
    insert_api_key(
        &pool,
        &plaintext,
        SYSTEM_TENANT_ID,
        "operator",
        "mismatch@agentum.dev",
        Some(&agent_a),
    )
    .await;

    let res = reqwest::Client::new()
        .post(format!("{base}/api/v1/audit/ingest"))
        .header("x-api-key", &plaintext)
        .json(&serde_json::json!({
            "session_id": "sess-l05-mismatch",
            "event_type": "tool_call",
            "outcome": "ok",
            "agent_id": agent_b,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        403,
        "scoped key + mismatched agent_id must 403 via require_agent_scope_match"
    );
}

/// API-key path with a tenant-wide key trying to attribute an event to
/// an agent owned by a different tenant rejects 403 via
/// `verify_agent_in_tenant`.
#[tokio::test]
async fn api_key_tenant_wide_cross_tenant_rejected_403() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool.clone()).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    // agent_a lives in the system tenant.
    let (agent_a, _jwt) = register_agent_with_jwt(&base, &http, "l05-cross-a", workspace_id).await;

    // Issue a tenant-wide key in a *different* tenant. Insert that
    // tenant first so FKs resolve.
    let other_tenant_id = uuid::Uuid::new_v4().to_string();
    insert_tenant(&pool, &other_tenant_id).await;
    let plaintext = format!("ak_test_l05_cross_{}", uuid::Uuid::new_v4().simple());
    insert_api_key(
        &pool,
        &plaintext,
        &other_tenant_id,
        "operator",
        "cross@agentum.dev",
        None, // tenant-wide
    )
    .await;

    let res = reqwest::Client::new()
        .post(format!("{base}/api/v1/audit/ingest"))
        .header("x-api-key", &plaintext)
        .json(&serde_json::json!({
            "session_id": "sess-l05-cross",
            "event_type": "tool_call",
            "outcome": "ok",
            // agent_a is a *real* agent — but in a different tenant from
            // the API key's tenant. verify_agent_in_tenant must reject.
            "agent_id": agent_a,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        403,
        "tenant-wide key + cross-tenant agent_id must 403 via verify_agent_in_tenant"
    );
}

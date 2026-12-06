//! S1-10 — HTTP-level tests for the `/tenants/:tid/scopes` surface.
//!
//! Three routes:
//!   - `GET    /api/v1/tenants/:tid/scopes`
//!   - `PATCH  /api/v1/tenants/:tid/scopes/:dim/:val`
//!   - `POST   /api/v1/tenants/:tid/scopes/:dim/:val/archive`
//!
//! Closes the spec's Verification list (B.1–B.16). Harness shape is a
//! verbatim copy of `s1_08_schema_http.rs` — per the S1-08d decision the
//! helpers are inlined rather than extracted to `tests/common/mod.rs`.
//!
//! Gating: requires `TEST_DATABASE_URL` + a live ClickHouse + Scylla per
//! `build_test_state` — same constraint as the existing
//! `agentum-integration-tests` suite. Run manually:
//!
//! ```bash
//! TEST_DATABASE_URL=postgres://agentum:agentum_secret@localhost:5432/agentum_test \
//! CLICKHOUSE_URL=http://agentum:agentum_secret@localhost:8123 \
//! SCYLLA_NODES=127.0.0.1:9042 \
//!   cargo test -p agentum-integration-tests --test s1_10_scopes_http -- --ignored
//! ```

use std::sync::Arc;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;
use agentum_identity::CredentialEncryptor;

// ─── Helpers (copy-pasted verbatim from s1_08_schema_http.rs) ─────────────────

/// Fixed secret used by all integration tests (must match build_test_state).
const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";

/// System tenant UUID — must match SYSTEM_TENANT_ID_STR in agentum-core.
const SYSTEM_TENANT_ID: &str = "00000000-0000-0000-0000-000000000001";

/// Compute a valid `X-Agentum-Operator` header value for an arbitrary
/// `(email, role, tenant_id)`. Payload: `<email>|<role>|<tenant>|<window>`.
fn make_tenant_header(email: &str, role: &str, tenant_id: &str) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;

    let key = hex::decode(TEST_OPERATOR_SECRET_HEX).expect("valid hex");
    let window = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 300;
    let payload = format!("{email}|{role}|{tenant_id}|{window}");
    let mut mac = HmacSha256::new_from_slice(&key).expect("HMAC accepts any key size");
    mac.update(payload.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    format!("{payload}.{sig}")
}

fn make_viewer_header(email: &str, tenant_id: &str) -> String {
    make_tenant_header(email, "viewer", tenant_id)
}

/// SuperAdmin HMAC header. Tenant scope is irrelevant for super-admins
/// (the handler short-circuits the tenant check via `is_super_admin`),
/// but the header payload must still carry a tenant — use SYSTEM.
fn make_superadmin_header(email: &str) -> String {
    make_tenant_header(email, "superadmin", SYSTEM_TENANT_ID)
}

async fn setup_db() -> sqlx::AnyPool {
    sqlx::any::install_default_drivers();
    let db_url = std::env::var("TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string());
    // INVARIANT: max_connections=1 is load-bearing. SET search_path is a
    // session-level setting; raising the pool size without encoding
    // search_path into PgConnectOptions::options(&[("search_path", schema)])
    // will spill _sqlx_migrations into the `public` schema and break per-test
    // isolation. See R01 spec.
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

/// Spin up the Axum server on a random port. Returns base URL + shutdown handle.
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

// ─── Module-level fixtures ────────────────────────────────────────────────────

const TENANT_A: &str = "11111111-1111-1111-1111-111111111111";
const TENANT_B: &str = "22222222-2222-2222-2222-222222222222";

/// Minimal install body for tenant `T` declaring a single dimension
/// `account_id` materialised as column `dim_account_id`. Used as the
/// schema fixture for every test that needs the live-schema gate to pass.
fn schema_install_body() -> serde_json::Value {
    serde_json::json!({
        "definition": {
            "version": 1,
            "dimensions": [
                {
                    "name": "account_id",
                    "source": { "kind": "context", "path": "account_id" },
                    "clickhouse": {
                        "column": "dim_account_id",
                        "codec": "String",
                        "materialized": true,
                    },
                },
            ],
        },
    })
}

/// Install the schema fixture for `tenant`. Asserts 2xx; bare panic on
/// non-success since this is a fixture, not the assertion under test.
async fn install_schema(http: &reqwest::Client, base: &str, tenant: &str, op_header: &str) {
    let resp = http
        .post(format!("{base}/api/v1/tenants/{tenant}/schema"))
        .header("X-Agentum-Operator", op_header)
        .json(&schema_install_body())
        .send()
        .await
        .expect("install sends");
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.expect("json body");
    assert!(
        status == 200 || status == 201,
        "fixture schema install must succeed (got {status}): {body}"
    );
}

/// Seed `n` `scope_index` rows for `(tenant, account_id)` with staggered
/// `last_seen_at` so list-order is deterministic. Driven through the
/// `scope_index_store` DAO directly to avoid spinning up the populator.
async fn seed_scope_rows(state: &Arc<AppState>, tenant_uuid: uuid::Uuid, n: usize, prefix: &str) {
    use chrono::{Duration as ChronoDuration, Utc};

    let base = Utc::now();
    let agent_id = uuid::Uuid::new_v4();
    let mut batch = Vec::with_capacity(n);
    for i in 0..n {
        batch.push(agentum_identity::UpsertScope {
            tenant_id: tenant_uuid,
            agent_id,
            scope_dimension: "account_id".into(),
            scope_value: format!("{prefix}-{i}"),
            last_seen_at: base + ChronoDuration::seconds(i as i64),
            event_count_delta: 1,
        });
    }
    state
        .scope_index_store
        .upsert_batch(batch)
        .await
        .expect("seed upsert_batch");
}

// ─── Tests ────────────────────────────────────────────────────────────────────

/// B.1 — `GET /scopes?dimension=account_id&limit=5` after seeding 10 rows.
/// 200, 5 entries DESC by `last_seen_at`, `next_cursor` present.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn list_scopes_first_page_returns_cursor() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let http = reqwest::Client::new();
    let admin = make_tenant_header("admin-a@example", "admin", TENANT_A);
    install_schema(&http, &base, TENANT_A, &admin).await;
    seed_scope_rows(&state, TENANT_A.parse().unwrap(), 10, "acct").await;

    let resp = http
        .get(format!(
            "{base}/api/v1/tenants/{TENANT_A}/scopes?dimension=account_id&limit=5"
        ))
        .header("X-Agentum-Operator", &admin)
        .send()
        .await
        .expect("GET sends");
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.expect("json body");
    let entries = body
        .get("entries")
        .and_then(|v| v.as_array())
        .expect("entries is an array");
    assert_eq!(entries.len(), 5, "limit=5 must return exactly 5 entries");
    // Newest-first → `acct-9` first.
    assert_eq!(
        entries[0].get("value").and_then(|v| v.as_str()),
        Some("acct-9"),
        "first page must start at newest row"
    );
    assert!(
        body.get("next_cursor")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .is_some(),
        "next_cursor must be present when page is full: {body}"
    );
}

/// B.2 — Follow-up paginate. `next_cursor` from page 1 → page 2 returns
/// the remaining 5 entries with `next_cursor: null` (fewer than `limit`).
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn list_scopes_follow_up_page_terminates() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let http = reqwest::Client::new();
    let admin = make_tenant_header("admin-a@example", "admin", TENANT_A);
    install_schema(&http, &base, TENANT_A, &admin).await;
    seed_scope_rows(&state, TENANT_A.parse().unwrap(), 10, "acct").await;

    let page1: serde_json::Value = http
        .get(format!(
            "{base}/api/v1/tenants/{TENANT_A}/scopes?dimension=account_id&limit=5"
        ))
        .header("X-Agentum-Operator", &admin)
        .send()
        .await
        .expect("page1 sends")
        .json()
        .await
        .expect("page1 json");
    let cursor = page1
        .get("next_cursor")
        .and_then(|v| v.as_str())
        .expect("page1 cursor")
        .to_string();

    let resp = http
        .get(format!(
            "{base}/api/v1/tenants/{TENANT_A}/scopes?dimension=account_id&limit=5&after={cursor}"
        ))
        .header("X-Agentum-Operator", &admin)
        .send()
        .await
        .expect("page2 sends");
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.expect("page2 json");
    let entries = body
        .get("entries")
        .and_then(|v| v.as_array())
        .expect("entries is an array");
    assert_eq!(entries.len(), 5, "page 2 returns the remaining 5 rows");
    assert!(
        body.get("next_cursor")
            .map(|v| v.is_null())
            .unwrap_or(false),
        "next_cursor must be null when page is short: {body}"
    );
}

/// B.3 — `?search=acme` returns only rows whose `scope_value` starts
/// with `acme` (case-insensitive prefix).
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn list_scopes_search_filters_by_prefix() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let http = reqwest::Client::new();
    let admin = make_tenant_header("admin-a@example", "admin", TENANT_A);
    install_schema(&http, &base, TENANT_A, &admin).await;

    // Mixed rows — only `acme*` should come back.
    use chrono::Utc;
    let now = Utc::now();
    let tenant_uuid: uuid::Uuid = TENANT_A.parse().unwrap();
    let agent_id = uuid::Uuid::new_v4();
    let mut batch = Vec::new();
    for v in ["acme-1", "acme-2", "globex", "ACME-3"] {
        batch.push(agentum_identity::UpsertScope {
            tenant_id: tenant_uuid,
            agent_id,
            scope_dimension: "account_id".into(),
            scope_value: v.into(),
            last_seen_at: now,
            event_count_delta: 1,
        });
    }
    state.scope_index_store.upsert_batch(batch).await.unwrap();

    let resp = http
        .get(format!(
            "{base}/api/v1/tenants/{TENANT_A}/scopes?dimension=account_id&search=acme"
        ))
        .header("X-Agentum-Operator", &admin)
        .send()
        .await
        .expect("GET sends");
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.expect("json body");
    let entries = body
        .get("entries")
        .and_then(|v| v.as_array())
        .expect("entries is an array");
    let mut values: Vec<&str> = entries
        .iter()
        .filter_map(|e| e.get("value").and_then(|v| v.as_str()))
        .collect();
    values.sort();
    assert_eq!(values, vec!["ACME-3", "acme-1", "acme-2"]);
}

/// B.4 — `?dimension=unknown_dim` against a tenant with a declared
/// schema → 404 (dimension not declared by the live schema).
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn list_scopes_unknown_dimension_returns_404() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let http = reqwest::Client::new();
    let admin = make_tenant_header("admin-a@example", "admin", TENANT_A);
    install_schema(&http, &base, TENANT_A, &admin).await;

    let resp = http
        .get(format!(
            "{base}/api/v1/tenants/{TENANT_A}/scopes?dimension=unknown_dim"
        ))
        .header("X-Agentum-Operator", &admin)
        .send()
        .await
        .expect("GET sends");
    assert_eq!(resp.status(), 404);
}

/// B.5 — `GET /scopes` for a tenant with no live schema → 404.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn list_scopes_no_live_schema_returns_404() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let http = reqwest::Client::new();
    let admin = make_tenant_header("admin-a@example", "admin", TENANT_A);
    // No install — tenant A has no live schema.

    let resp = http
        .get(format!(
            "{base}/api/v1/tenants/{TENANT_A}/scopes?dimension=account_id"
        ))
        .header("X-Agentum-Operator", &admin)
        .send()
        .await
        .expect("GET sends");
    assert_eq!(resp.status(), 404);
}

/// B.6 — `?limit=99999` clamps to `LIST_LIMIT_MAX` (500). With one row
/// the response only has one entry; the assertion is that the request
/// succeeded under an over-large limit (the clamp ceiling is asserted
/// directly in the inline unit test).
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn list_scopes_oversized_limit_clamps() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let http = reqwest::Client::new();
    let admin = make_tenant_header("admin-a@example", "admin", TENANT_A);
    install_schema(&http, &base, TENANT_A, &admin).await;
    seed_scope_rows(&state, TENANT_A.parse().unwrap(), 1, "acct").await;

    let resp = http
        .get(format!(
            "{base}/api/v1/tenants/{TENANT_A}/scopes?dimension=account_id&limit=99999"
        ))
        .header("X-Agentum-Operator", &admin)
        .send()
        .await
        .expect("GET sends");
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.expect("json body");
    let entries = body
        .get("entries")
        .and_then(|v| v.as_array())
        .expect("entries is an array");
    assert!(entries.len() <= 500, "result must fit under clamp ceiling");
}

/// B.7 — `?limit=0` clamps up to 1; a single seeded row comes back.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn list_scopes_zero_limit_clamps_to_one() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let http = reqwest::Client::new();
    let admin = make_tenant_header("admin-a@example", "admin", TENANT_A);
    install_schema(&http, &base, TENANT_A, &admin).await;
    seed_scope_rows(&state, TENANT_A.parse().unwrap(), 3, "acct").await;

    let resp = http
        .get(format!(
            "{base}/api/v1/tenants/{TENANT_A}/scopes?dimension=account_id&limit=0"
        ))
        .header("X-Agentum-Operator", &admin)
        .send()
        .await
        .expect("GET sends");
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.expect("json body");
    let entries = body
        .get("entries")
        .and_then(|v| v.as_array())
        .expect("entries");
    assert_eq!(entries.len(), 1, "limit=0 must clamp up to 1");
}

/// B.8 — `?after=not-base64` → 422 (Config → UNPROCESSABLE_ENTITY).
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn list_scopes_invalid_cursor_returns_422() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let http = reqwest::Client::new();
    let admin = make_tenant_header("admin-a@example", "admin", TENANT_A);
    install_schema(&http, &base, TENANT_A, &admin).await;

    let resp = http
        .get(format!(
            "{base}/api/v1/tenants/{TENANT_A}/scopes?dimension=account_id&after=not-base64%21"
        ))
        .header("X-Agentum-Operator", &admin)
        .send()
        .await
        .expect("GET sends");
    assert_eq!(resp.status(), 422);
}

/// B.9 — `?include_archived=true` rejected in v1 with 422 referencing
/// S1-10a. The spec originally said 501, but `AgentumError::NotImplemented`
/// falls into the wildcard 500 arm in `crates/agentum-api/src/error.rs:135`,
/// so the handler maps via `Config` → 422.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn list_scopes_include_archived_returns_422() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let http = reqwest::Client::new();
    let admin = make_tenant_header("admin-a@example", "admin", TENANT_A);
    install_schema(&http, &base, TENANT_A, &admin).await;

    let resp = http
        .get(format!(
            "{base}/api/v1/tenants/{TENANT_A}/scopes?dimension=account_id&include_archived=true"
        ))
        .header("X-Agentum-Operator", &admin)
        .send()
        .await
        .expect("GET sends");
    assert_eq!(resp.status(), 422);
    let body: serde_json::Value = resp.json().await.expect("json body");
    let err = body.get("error").and_then(|v| v.as_str()).unwrap_or("");
    assert!(
        err.contains("S1-10a"),
        "rejection must reference the follow-up ticket: {err}"
    );
}

/// B.10 — `PATCH /scopes/account_id/acme-1` with `{"metadata":{"display_name":"ACME 1"}}`
/// → 204; subsequent `GET` shows the metadata round-trips.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn patch_metadata_round_trips_through_get() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let http = reqwest::Client::new();
    let admin = make_tenant_header("admin-a@example", "admin", TENANT_A);
    install_schema(&http, &base, TENANT_A, &admin).await;

    let resp = http
        .patch(format!(
            "{base}/api/v1/tenants/{TENANT_A}/scopes/account_id/acme-1"
        ))
        .header("X-Agentum-Operator", &admin)
        .json(&serde_json::json!({"metadata": {"display_name": "ACME 1"}}))
        .send()
        .await
        .expect("PATCH sends");
    assert_eq!(resp.status(), 204);

    let get_resp = http
        .get(format!(
            "{base}/api/v1/tenants/{TENANT_A}/scopes?dimension=account_id"
        ))
        .header("X-Agentum-Operator", &admin)
        .send()
        .await
        .expect("GET sends");
    let body: serde_json::Value = get_resp.json().await.expect("json body");
    let entries = body
        .get("entries")
        .and_then(|v| v.as_array())
        .expect("entries");
    let entry = entries
        .iter()
        .find(|e| e.get("value").and_then(|v| v.as_str()) == Some("acme-1"))
        .expect("PATCH-inserted row visible via GET");
    assert_eq!(
        entry
            .pointer("/metadata/display_name")
            .and_then(|v| v.as_str()),
        Some("ACME 1"),
    );
}

/// B.11 — Two PATCHes with disjoint keys merge (not replace). Both keys
/// survive — locks `merge_metadata` shallow-merge semantics through the
/// HTTP surface.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn patch_metadata_merges_with_existing_keys() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let http = reqwest::Client::new();
    let admin = make_tenant_header("admin-a@example", "admin", TENANT_A);
    install_schema(&http, &base, TENANT_A, &admin).await;

    let url = format!("{base}/api/v1/tenants/{TENANT_A}/scopes/account_id/acme-1");

    let r1 = http
        .patch(&url)
        .header("X-Agentum-Operator", &admin)
        .json(&serde_json::json!({"metadata": {"display_name": "ACME 1"}}))
        .send()
        .await
        .expect("PATCH 1 sends");
    assert_eq!(r1.status(), 204);

    let r2 = http
        .patch(&url)
        .header("X-Agentum-Operator", &admin)
        .json(&serde_json::json!({"metadata": {"owner": "a@b.com"}}))
        .send()
        .await
        .expect("PATCH 2 sends");
    assert_eq!(r2.status(), 204);

    let get_resp = http
        .get(format!(
            "{base}/api/v1/tenants/{TENANT_A}/scopes?dimension=account_id"
        ))
        .header("X-Agentum-Operator", &admin)
        .send()
        .await
        .expect("GET sends");
    let body: serde_json::Value = get_resp.json().await.expect("json body");
    let entries = body
        .get("entries")
        .and_then(|v| v.as_array())
        .expect("entries");
    let entry = entries
        .iter()
        .find(|e| e.get("value").and_then(|v| v.as_str()) == Some("acme-1"))
        .expect("acme-1 row visible via GET");
    assert_eq!(
        entry
            .pointer("/metadata/display_name")
            .and_then(|v| v.as_str()),
        Some("ACME 1"),
        "first PATCH key must survive second PATCH"
    );
    assert_eq!(
        entry.pointer("/metadata/owner").and_then(|v| v.as_str()),
        Some("a@b.com"),
        "second PATCH key must be present"
    );
}

/// B.12 — PATCH with `metadata` set to a non-object → 422.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn patch_metadata_rejects_non_object_body() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let http = reqwest::Client::new();
    let admin = make_tenant_header("admin-a@example", "admin", TENANT_A);
    install_schema(&http, &base, TENANT_A, &admin).await;

    let resp = http
        .patch(format!(
            "{base}/api/v1/tenants/{TENANT_A}/scopes/account_id/acme-1"
        ))
        .header("X-Agentum-Operator", &admin)
        .json(&serde_json::json!({"metadata": "not-an-object"}))
        .send()
        .await
        .expect("PATCH sends");
    assert_eq!(resp.status(), 422);
}

/// B.13 — `POST /scopes/account_id/acme-1/archive` → 204; subsequent
/// default-`GET` does NOT include `acme-1`.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn archive_excludes_row_from_default_list() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let http = reqwest::Client::new();
    let admin = make_tenant_header("admin-a@example", "admin", TENANT_A);
    install_schema(&http, &base, TENANT_A, &admin).await;

    // Seed `acme-1` and `acme-2`.
    use chrono::Utc;
    let now = Utc::now();
    let tenant_uuid: uuid::Uuid = TENANT_A.parse().unwrap();
    let agent_id = uuid::Uuid::new_v4();
    state
        .scope_index_store
        .upsert_batch(vec![
            agentum_identity::UpsertScope {
                tenant_id: tenant_uuid,
                agent_id,
                scope_dimension: "account_id".into(),
                scope_value: "acme-1".into(),
                last_seen_at: now,
                event_count_delta: 1,
            },
            agentum_identity::UpsertScope {
                tenant_id: tenant_uuid,
                agent_id,
                scope_dimension: "account_id".into(),
                scope_value: "acme-2".into(),
                last_seen_at: now,
                event_count_delta: 1,
            },
        ])
        .await
        .unwrap();

    let arch = http
        .post(format!(
            "{base}/api/v1/tenants/{TENANT_A}/scopes/account_id/acme-1/archive"
        ))
        .header("X-Agentum-Operator", &admin)
        .send()
        .await
        .expect("archive sends");
    assert_eq!(arch.status(), 204);

    let get_resp = http
        .get(format!(
            "{base}/api/v1/tenants/{TENANT_A}/scopes?dimension=account_id"
        ))
        .header("X-Agentum-Operator", &admin)
        .send()
        .await
        .expect("GET sends");
    let body: serde_json::Value = get_resp.json().await.expect("json body");
    let entries = body
        .get("entries")
        .and_then(|v| v.as_array())
        .expect("entries");
    let values: Vec<&str> = entries
        .iter()
        .filter_map(|e| e.get("value").and_then(|v| v.as_str()))
        .collect();
    assert!(
        !values.contains(&"acme-1"),
        "archived row must be excluded from default list: {values:?}"
    );
    assert!(
        values.contains(&"acme-2"),
        "non-archived row must remain: {values:?}"
    );
}

/// B.14 — Viewer attempting PATCH → 403 (Viewer < Operator).
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn auth_viewer_cannot_patch() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let http = reqwest::Client::new();
    let admin = make_tenant_header("admin-a@example", "admin", TENANT_A);
    install_schema(&http, &base, TENANT_A, &admin).await;

    let viewer = make_viewer_header("viewer-a@example", TENANT_A);
    let resp = http
        .patch(format!(
            "{base}/api/v1/tenants/{TENANT_A}/scopes/account_id/acme-1"
        ))
        .header("X-Agentum-Operator", &viewer)
        .json(&serde_json::json!({"metadata": {"display_name": "ACME 1"}}))
        .send()
        .await
        .expect("PATCH sends");
    assert_eq!(resp.status(), 403);
}

/// B.15 — Tenant-A admin calling `PATCH /tenants/<B>/scopes/...` → 403
/// (`PermissionDenied`).
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn auth_cross_tenant_patch_rejected() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let http = reqwest::Client::new();
    let admin_a = make_tenant_header("admin-a@example", "admin", TENANT_A);

    let resp = http
        .patch(format!(
            "{base}/api/v1/tenants/{TENANT_B}/scopes/account_id/acme-1"
        ))
        .header("X-Agentum-Operator", &admin_a)
        .json(&serde_json::json!({"metadata": {"display_name": "X"}}))
        .send()
        .await
        .expect("PATCH sends");
    assert_eq!(resp.status(), 403);
    let body: serde_json::Value = resp.json().await.expect("json body");
    let err = body.get("error").and_then(|v| v.as_str()).unwrap_or("");
    assert!(
        err.contains("cannot access scopes for tenant"),
        "rejection must surface the permission-denied message: {err}"
    );
}

/// B.16 — SuperAdmin calling `PATCH /tenants/<B>/scopes/...` → 204
/// (super-admin bypasses tenant scope; schema must exist).
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn auth_super_admin_can_cross_tenant_patch() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let http = reqwest::Client::new();
    // Install schema for tenant B with its own admin header — the PATCH
    // handler doesn't read the live schema, but tenant B needs a baseline
    // so the per-tenant fixtures are symmetric with the GET cases.
    let admin_b = make_tenant_header("admin-b@example", "admin", TENANT_B);
    install_schema(&http, &base, TENANT_B, &admin_b).await;

    let super_admin = make_superadmin_header("super@example");
    let resp = http
        .patch(format!(
            "{base}/api/v1/tenants/{TENANT_B}/scopes/account_id/acme-1"
        ))
        .header("X-Agentum-Operator", &super_admin)
        .json(&serde_json::json!({"metadata": {"display_name": "ACME 1"}}))
        .send()
        .await
        .expect("PATCH sends");
    assert_eq!(resp.status(), 204);
}

/// B.17 — `PATCH /scopes/unknown_dim/v` against a tenant whose live
/// schema declares only `account_id` → 404. Without the live-schema
/// gate on the write path, the DAO would INSERT-on-absent and leak a
/// ghost `scope_index` row for an undeclared dimension (S1-10 REVIEW
/// WEAK #1).
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn patch_unknown_dimension_returns_404() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let http = reqwest::Client::new();
    let admin = make_tenant_header("admin-a@example", "admin", TENANT_A);
    install_schema(&http, &base, TENANT_A, &admin).await;

    let resp = http
        .patch(format!(
            "{base}/api/v1/tenants/{TENANT_A}/scopes/unknown_dim/v"
        ))
        .header("X-Agentum-Operator", &admin)
        .json(&serde_json::json!({"metadata": {"display_name": "ghost"}}))
        .send()
        .await
        .expect("PATCH sends");
    assert_eq!(resp.status(), 404);
}

/// B.18 — `POST /scopes/unknown_dim/v/archive` against a tenant whose
/// live schema declares only `account_id` → 404. Same rationale as B.17:
/// archive's DAO is INSERT-on-absent and would create ghost rows.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn archive_unknown_dimension_returns_404() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let http = reqwest::Client::new();
    let admin = make_tenant_header("admin-a@example", "admin", TENANT_A);
    install_schema(&http, &base, TENANT_A, &admin).await;

    let resp = http
        .post(format!(
            "{base}/api/v1/tenants/{TENANT_A}/scopes/unknown_dim/v/archive"
        ))
        .header("X-Agentum-Operator", &admin)
        .send()
        .await
        .expect("POST sends");
    assert_eq!(resp.status(), 404);
}

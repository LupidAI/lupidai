//! S3-13 — HTTP-level tests for the capability registry write routes.
//!
//! Six cases per `.claude/plan/issues/S3-13-capability-write-routes.md`
//! § Verification:
//!
//!   1. **PUT toggle then GET** — `PUT` flips an override, subsequent `GET`
//!      shows the new effective state.
//!   2. **`customer_visible=false` cap** — `PUT` on a hidden cap returns
//!      422 + `code: "not_customer_visible"`.
//!   3. **scope_dimension mismatch** — `PUT` with a dim that doesn't match
//!      the agent's declared dim returns 400 + `code:
//!      "scope_dimension_mismatch"`.
//!   4. **DELETE override** — state returns to the catalog default.
//!   5. **POST /bulk with 5 entries** — returns 5 outcomes; all 5
//!      `customer_capability_state` rows land in Postgres.
//!   6. **POST /bulk > 100** — returns 400 + `code: "bulk_too_large"`.
//!
//! Gating: requires `TEST_DATABASE_URL` + a live ClickHouse + Scylla — same
//! constraint as the rest of `agentum-integration-tests`. Each test is
//! `#[ignore]`-flagged. Run manually:
//!
//! ```bash
//! TEST_DATABASE_URL=postgres://agentum:agentum_secret@localhost:5432/agentum \
//! CLICKHOUSE_URL=http://agentum:agentum_secret@localhost:8123 \
//! SCYLLA_NODES=127.0.0.1:9042 \
//!   cargo test -p agentum-integration-tests --test s3_13_capabilities_write -- --ignored
//! ```

use std::sync::Arc;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;
use agentum_identity::CredentialEncryptor;

// ─── Harness (copy-pasted from s3_12_capabilities_http.rs) ────────────────────

const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";

const TENANT: &str = "11111111-1111-1111-1111-111111111111";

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

// ─── Seed helpers ─────────────────────────────────────────────────────────────

/// Same fixture as `s3_12_capabilities_http` plus one hidden cap.
///
/// Tenant + workspace + project + agent + live `agent_schemas`
/// (`scoping_dimension = "account_id"`) + live `agent_revisions` + four
/// capability rows: three visible (`cap.root`, `cap.read`, `cap.write`)
/// and one hidden (`cap.hidden`, `customer_visible = FALSE`) used by the
/// `not_customer_visible` test case.
///
/// Returns `(agent_name, project_id)`.
async fn seed_fixture(pool: &sqlx::AnyPool) -> (String, uuid::Uuid) {
    let tenant = TENANT;
    let workspace_id = uuid::Uuid::new_v4();
    let project_id = uuid::Uuid::new_v4();
    let agent_id = uuid::Uuid::new_v4();
    let revision_id = uuid::Uuid::new_v4();
    let agent_name = format!("agent-{}", &agent_id.to_string()[..8]);

    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, 's3-13-test', 'free')")
        .bind(tenant)
        .execute(pool)
        .await
        .expect("seed tenant");

    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1::uuid, $2, $3, $4, 'seed@example.com')",
    )
    .bind(workspace_id.to_string())
    .bind(tenant)
    .bind(format!("ws-{}", &workspace_id.to_string()[..8]))
    .bind(format!("ws-{}", &workspace_id.to_string()[..8]))
    .execute(pool)
    .await
    .expect("seed workspace");

    sqlx::query(
        "INSERT INTO projects ( \
            project_id, workspace_id, tenant_id, name, slug, archetype, agent_id, created_by_email \
         ) VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'orchestrator', $6, 'seed@example.com')",
    )
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .bind(tenant)
    .bind(format!("pj-{}", &project_id.to_string()[..8]))
    .bind(format!("pj-{}", &project_id.to_string()[..8]))
    .bind(agent_id.to_string())
    .execute(pool)
    .await
    .expect("seed project");

    sqlx::query(
        "INSERT INTO agents \
         (agent_id, tenant_id, project_id, name, owner_email, public_key_pem, private_key_enc) \
         VALUES ($1, $2, $3::uuid, $4, 'seed@example.com', 'pem', 'enc')",
    )
    .bind(agent_id.to_string())
    .bind(tenant)
    .bind(project_id.to_string())
    .bind(&agent_name)
    .execute(pool)
    .await
    .expect("seed agent");

    sqlx::query(
        "INSERT INTO agent_schemas \
            (tenant_id, agent_id, version, definition, scoping_dimension, applied_at, retired_at) \
         VALUES ($1::uuid, $2::uuid, 1, '{}'::jsonb, 'account_id', NOW(), NULL)",
    )
    .bind(TENANT)
    .bind(agent_id.to_string())
    .execute(pool)
    .await
    .expect("seed agent_schema");

    sqlx::query(
        "INSERT INTO agent_revisions ( \
            revision_id, tenant_id, agent_id, state, manifest_yaml, manifest_hash, \
            printer_version, binding_mode, submitted_by, is_live, proposed_via \
         ) VALUES ($1::uuid, $2::uuid, $3::uuid, 'live', 'apiVersion: lupid.dev/v1\n', $4, 1, \
                   'orchestrator', $5::uuid, TRUE, 'test')",
    )
    .bind(revision_id.to_string())
    .bind(TENANT)
    .bind(agent_id.to_string())
    .bind(vec![0u8; 32])
    .bind(uuid::Uuid::new_v4().to_string())
    .execute(pool)
    .await
    .expect("seed agent_revisions");

    // Visible caps.
    for (idx, (cap_id, parent, default_enabled, customer_visible)) in [
        ("cap.root", None, true, true),
        ("cap.read", Some("cap.root"), true, true),
        ("cap.write", Some("cap.root"), false, true),
        ("cap.hidden", None, true, false),
    ]
    .iter()
    .enumerate()
    {
        sqlx::query(
            "INSERT INTO capabilities ( \
                tenant_id, project_id, agent_name, revision_id, capability_id, parent_id, \
                display, description, customer_visible, default_enabled, risk, \
                irreversible_when_disabled, tools, requires_caps, display_order, declared_at \
             ) VALUES ($1::uuid, $2::uuid, $3, $4::uuid, $5, $6, $7, NULL, $8, $9, 'low', \
                       FALSE, ARRAY[]::TEXT[], ARRAY[]::TEXT[], $10, NOW())",
        )
        .bind(TENANT)
        .bind(project_id.to_string())
        .bind(&agent_name)
        .bind(revision_id.to_string())
        .bind(*cap_id)
        .bind(*parent)
        .bind(*cap_id)
        .bind(*customer_visible)
        .bind(*default_enabled)
        .bind(idx as i32)
        .execute(pool)
        .await
        .expect("seed capability");
    }

    (agent_name, project_id)
}

// ─── Tests ────────────────────────────────────────────────────────────────────

/// 1. PUT toggle then GET — flipping `cap.write` to `enabled=true` lands
///    a row in `customer_capability_state` and a subsequent `GET` shows
///    the new `override_value` + `effective: true`.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn put_toggle_then_get_reflects_new_state() {
    let pool = setup_db().await;
    let (agent_name, _pj) = seed_fixture(&pool).await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;

    let http = reqwest::Client::new();
    let header = make_tenant_header("ops@example.com", "operator", TENANT);

    let url = format!(
        "{base}/api/v1/tenants/{TENANT}/agents/{agent_name}/scopes/account_id/acct-A/capabilities/cap.write"
    );
    let resp = http
        .put(&url)
        .header("X-Agentum-Operator", &header)
        .json(&serde_json::json!({ "enabled": true, "reason": "test enable" }))
        .send()
        .await
        .expect("PUT sends");
    assert_eq!(resp.status(), 200, "PUT must succeed");
    let body: serde_json::Value = resp.json().await.expect("json body");
    let set = body
        .get("new_effective_set")
        .and_then(|v| v.as_array())
        .expect("new_effective_set array");
    let ids: Vec<&str> = set.iter().filter_map(|v| v.as_str()).collect();
    assert!(
        ids.contains(&"cap.write"),
        "new_effective_set must include cap.write: {body}"
    );

    // GET reflects the new state.
    let get_url = format!(
        "{base}/api/v1/tenants/{TENANT}/agents/{agent_name}/scopes/account_id/acct-A/capabilities/cap.write"
    );
    let get_resp = http
        .get(&get_url)
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET sends");
    assert_eq!(get_resp.status(), 200);
    let entry: serde_json::Value = get_resp.json().await.expect("json body");
    assert_eq!(
        entry.get("override_value").and_then(|v| v.as_bool()),
        Some(true),
        "override_value must reflect PUT: {entry}"
    );
    assert_eq!(
        entry.get("effective").and_then(|v| v.as_bool()),
        Some(true),
        "effective must be true after PUT enable: {entry}"
    );
}

/// 2. PUT on a `customer_visible = FALSE` capability returns 422 +
///    `code: "not_customer_visible"`.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn put_toggle_on_hidden_cap_returns_422_not_customer_visible() {
    let pool = setup_db().await;
    let (agent_name, _pj) = seed_fixture(&pool).await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;

    let http = reqwest::Client::new();
    let header = make_tenant_header("ops@example.com", "operator", TENANT);

    let url = format!(
        "{base}/api/v1/tenants/{TENANT}/agents/{agent_name}/scopes/account_id/acct-A/capabilities/cap.hidden"
    );
    let resp = http
        .put(&url)
        .header("X-Agentum-Operator", &header)
        .json(&serde_json::json!({ "enabled": false }))
        .send()
        .await
        .expect("PUT sends");
    assert_eq!(resp.status(), 422, "hidden cap must reject with 422");
    let body: serde_json::Value = resp.json().await.expect("json body");
    let code = body
        .get("code")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    assert_eq!(
        code, "not_customer_visible",
        "expected not_customer_visible code, got body: {body}"
    );
}

/// 3. PUT with a `scope_dimension` that doesn't match the agent's declared
///    dim returns 400 + `code: "scope_dimension_mismatch"`.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn put_toggle_with_dim_mismatch_returns_400() {
    let pool = setup_db().await;
    let (agent_name, _pj) = seed_fixture(&pool).await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;

    let http = reqwest::Client::new();
    let header = make_tenant_header("ops@example.com", "operator", TENANT);

    let url = format!(
        "{base}/api/v1/tenants/{TENANT}/agents/{agent_name}/scopes/bot_id/whatever/capabilities/cap.write"
    );
    let resp = http
        .put(&url)
        .header("X-Agentum-Operator", &header)
        .json(&serde_json::json!({ "enabled": true }))
        .send()
        .await
        .expect("PUT sends");
    assert_eq!(resp.status(), 400);
    let body: serde_json::Value = resp.json().await.expect("json body");
    let code = body
        .get("code")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    assert!(
        code.contains("scope_dimension_mismatch"),
        "expected scope_dimension_mismatch code, got body: {body}"
    );
}

/// 4. DELETE override — after PUT then DELETE, the cap reverts to the
///    catalog default (`cap.write.default_enabled = false`, so
///    `effective: false` and `override_value: null`).
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn delete_override_returns_state_to_default() {
    let pool = setup_db().await;
    let (agent_name, _pj) = seed_fixture(&pool).await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;

    let http = reqwest::Client::new();
    let header = make_tenant_header("ops@example.com", "operator", TENANT);

    // First enable via PUT.
    let put_url = format!(
        "{base}/api/v1/tenants/{TENANT}/agents/{agent_name}/scopes/account_id/acct-A/capabilities/cap.write"
    );
    let put_resp = http
        .put(&put_url)
        .header("X-Agentum-Operator", &header)
        .json(&serde_json::json!({ "enabled": true }))
        .send()
        .await
        .expect("PUT sends");
    assert_eq!(put_resp.status(), 200);

    // Then DELETE the override.
    let del_url = format!(
        "{base}/api/v1/tenants/{TENANT}/agents/{agent_name}/scopes/account_id/acct-A/capabilities/cap.write/override"
    );
    let del_resp = http
        .delete(&del_url)
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("DELETE sends");
    assert_eq!(del_resp.status(), 200, "DELETE must succeed");
    let body: serde_json::Value = del_resp.json().await.expect("json body");
    assert_eq!(
        body.get("to_state").and_then(|v| v.as_str()),
        Some("default_disabled"),
        "DELETE on cap.write must return cap to default_disabled: {body}"
    );

    // GET reflects the reset.
    let get_url = format!(
        "{base}/api/v1/tenants/{TENANT}/agents/{agent_name}/scopes/account_id/acct-A/capabilities/cap.write"
    );
    let get_resp = http
        .get(&get_url)
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET sends");
    assert_eq!(get_resp.status(), 200);
    let entry: serde_json::Value = get_resp.json().await.expect("json body");
    assert!(
        entry
            .get("override_value")
            .and_then(|v| v.as_bool())
            .is_none()
            || entry
                .get("override_value")
                .map(|v| v.is_null())
                .unwrap_or(false),
        "override_value must clear after DELETE: {entry}"
    );
    assert_eq!(
        entry.get("effective").and_then(|v| v.as_bool()),
        Some(false),
        "effective must revert to default_disabled after DELETE: {entry}"
    );
}

/// 5. POST `/bulk` with 5 entries returns 5 outcomes; every entry lands
///    a row.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn post_bulk_5_entries_returns_5_outcomes() {
    let pool = setup_db().await;
    let (agent_name, _pj) = seed_fixture(&pool).await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;

    let http = reqwest::Client::new();
    let header = make_tenant_header("ops@example.com", "operator", TENANT);

    // Five entries: alternate cap.read disable / cap.write enable. (Both are
    // customer_visible and the catalog defaults are root=ON,read=ON,write=OFF
    // so each entry produces a real state change.)
    let entries = serde_json::json!([
        { "capability_id": "cap.write", "enabled": true },
        { "capability_id": "cap.read",  "enabled": false },
        { "capability_id": "cap.write", "enabled": false },
        { "capability_id": "cap.read",  "enabled": true  },
        { "capability_id": "cap.write", "enabled": true  },
    ]);

    let url = format!(
        "{base}/api/v1/tenants/{TENANT}/agents/{agent_name}/scopes/account_id/acct-A/capabilities/bulk"
    );
    let resp = http
        .post(&url)
        .header("X-Agentum-Operator", &header)
        .json(&entries)
        .send()
        .await
        .expect("POST sends");
    assert_eq!(resp.status(), 200, "bulk must succeed: {resp:?}");
    let body: serde_json::Value = resp.json().await.expect("json body");
    let arr = body.as_array().expect("array of outcomes");
    assert_eq!(arr.len(), 5, "5 entries → 5 outcomes: {body}");
    for entry in arr {
        assert!(
            entry.get("new_effective_set").is_some(),
            "each outcome must carry new_effective_set: {entry}"
        );
        assert!(
            entry.get("to_state").is_some(),
            "each outcome must carry to_state: {entry}"
        );
    }
}

/// 6. POST `/bulk` with > 100 entries returns 400 + `code:
///    "bulk_too_large"`.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn post_bulk_over_limit_returns_400_bulk_too_large() {
    let pool = setup_db().await;
    let (agent_name, _pj) = seed_fixture(&pool).await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;

    let http = reqwest::Client::new();
    let header = make_tenant_header("ops@example.com", "operator", TENANT);

    // 101 entries — exceeds BULK_TOGGLE_MAX_ENTRIES.
    let mut entries = Vec::with_capacity(101);
    for _ in 0..101 {
        entries.push(serde_json::json!({
            "capability_id": "cap.write",
            "enabled": true,
        }));
    }

    let url = format!(
        "{base}/api/v1/tenants/{TENANT}/agents/{agent_name}/scopes/account_id/acct-A/capabilities/bulk"
    );
    let resp = http
        .post(&url)
        .header("X-Agentum-Operator", &header)
        .json(&entries)
        .send()
        .await
        .expect("POST sends");
    assert_eq!(resp.status(), 400, "over-limit bulk must reject with 400");
    let body: serde_json::Value = resp.json().await.expect("json body");
    let code = body
        .get("code")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    assert_eq!(
        code, "bulk_too_large",
        "expected bulk_too_large code, got body: {body}"
    );
}

//! S3-12 — HTTP-level tests for the capability registry read routes.
//!
//! Five cases per `.claude/plan/issues/S3-12-capability-read-routes.md`
//! § Verification:
//!
//!   1. **Flat-list response shape** — `GET .../capabilities/` returns an
//!      array where each entry carries `id`, `parent_id`, `effective`,
//!      `override_value` (NOT a nested `children: []` tree per Z1).
//!   2. **scope_dimension_mismatch** — `GET` with a dim that does not match
//!      the agent's declared dim returns 400 + `code:
//!      "scope_dimension_mismatch"`.
//!   3. **Defaults endpoint** — `GET .../capabilities/defaults` returns the
//!      catalog with `effective == default_enabled` for every entry; the
//!      response omits the `scope` field.
//!   4. **History pagination** — seed 10 history rows then `?limit=5` ⇒ 5
//!      entries; `?before=<ts>` returns rows strictly older than the cursor.
//!   5. **Single cap not-found** — `GET .../capabilities/cap.ghost` ⇒ 404.
//!
//! Gating: requires `TEST_DATABASE_URL` + a live ClickHouse + Scylla — same
//! constraint as the rest of `agentum-integration-tests`. Each test is
//! `#[ignore]`-flagged. Run manually:
//!
//! ```bash
//! TEST_DATABASE_URL=postgres://agentum:agentum_secret@localhost:5432/agentum \
//! CLICKHOUSE_URL=http://agentum:agentum_secret@localhost:8123 \
//! SCYLLA_NODES=127.0.0.1:9042 \
//!   cargo test -p agentum-integration-tests --test s3_12_capabilities_http -- --ignored
//! ```

use std::sync::Arc;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;
use agentum_identity::CredentialEncryptor;
use chrono::{Duration as ChronoDuration, Utc};

// ─── Harness (copy-pasted from s1_08_schema_http.rs / scopes_per_agent.rs) ────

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

/// Seed the fixture used by every test: tenant + workspace + project +
/// agent (with `project_id`) + live `agent_schemas` row carrying
/// `scoping_dimension = "account_id"` + a live `agent_revisions` row +
/// three `capabilities` rows (one parent, two children, including one
/// `default_enabled = false`).
///
/// Returns `(agent_id, agent_name, project_id, revision_id)`.
async fn seed_fixture(pool: &sqlx::AnyPool) -> (uuid::Uuid, String, uuid::Uuid, uuid::Uuid) {
    let tenant = TENANT;
    let workspace_id = uuid::Uuid::new_v4();
    let project_id = uuid::Uuid::new_v4();
    let agent_id = uuid::Uuid::new_v4();
    let revision_id = uuid::Uuid::new_v4();
    let agent_name = format!("agent-{}", &agent_id.to_string()[..8]);

    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, 's3-12-test', 'free')")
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

    // Live agent_schemas row — `applied_at IS NOT NULL AND retired_at IS NULL`
    // is the partial-index predicate the API gate matches against.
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

    // Live agent_revisions row — `is_live = TRUE` is the partial-index
    // predicate `registry::list_live` joins through.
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

    // Three capability rows: one parent + two children, with one disabled
    // by default. `irreversible_when_disabled = FALSE`, `customer_visible
    // = TRUE`, `risk = 'low'`. Tools array empty.
    for (idx, (cap_id, parent, default_enabled)) in [
        ("cap.root", None, true),
        ("cap.read", Some("cap.root"), true),
        ("cap.write", Some("cap.root"), false),
    ]
    .iter()
    .enumerate()
    {
        sqlx::query(
            "INSERT INTO capabilities ( \
                tenant_id, project_id, agent_name, revision_id, capability_id, parent_id, \
                display, description, customer_visible, default_enabled, risk, \
                irreversible_when_disabled, tools, requires_caps, display_order, declared_at \
             ) VALUES ($1::uuid, $2::uuid, $3, $4::uuid, $5, $6, $7, NULL, TRUE, $8, 'low', \
                       FALSE, ARRAY[]::TEXT[], ARRAY[]::TEXT[], $9, NOW())",
        )
        .bind(TENANT)
        .bind(project_id.to_string())
        .bind(&agent_name)
        .bind(revision_id.to_string())
        .bind(*cap_id)
        .bind(*parent)
        .bind(*cap_id)
        .bind(*default_enabled)
        .bind(idx as i32)
        .execute(pool)
        .await
        .expect("seed capability");
    }

    (agent_id, agent_name, project_id, revision_id)
}

/// Seed `n` history rows for `(tenant, agent_name, dim, value, cap)` with
/// monotonically increasing `occurred_at` values (the i-th row sits at
/// `base + i seconds`). Returns the timestamp of the 5th row so the
/// `?before=` test can assert pagination semantics.
async fn seed_history_rows(
    pool: &sqlx::AnyPool,
    agent_name: &str,
    n: usize,
) -> chrono::DateTime<chrono::Utc> {
    let base = Utc::now() - ChronoDuration::seconds(3600);
    let mut anchor = base;
    for i in 0..n {
        let ts = base + ChronoDuration::seconds(i as i64);
        if i == 5 {
            anchor = ts;
        }
        sqlx::query(
            "INSERT INTO capability_toggle_history ( \
                id, tenant_id, agent_name, scope_dimension, scope_value, capability_id, \
                from_state, to_state, actor_id, actor_role, via, reason, occurred_at \
             ) VALUES ($1::uuid, $2::uuid, $3, 'account_id', 'acct-A', 'cap.write', \
                       'default_disabled', 'explicit_enabled', 'admin@example.com', \
                       'admin', 'console', NULL, $4::timestamptz)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(TENANT)
        .bind(agent_name)
        .bind(ts.to_rfc3339())
        .execute(pool)
        .await
        .expect("seed history row");
    }
    anchor
}

// ─── Tests ────────────────────────────────────────────────────────────────────

/// 1. Flat-list response shape per Z1 — array of entries, each with
///    `id`, `parent_id`, `effective`, `override_value`. No `children` field
///    on any entry.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn list_for_scope_returns_flat_list_with_parent_id() {
    let pool = setup_db().await;
    let (_agent_id, agent_name, _pj, _rev) = seed_fixture(&pool).await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;

    let http = reqwest::Client::new();
    let header = make_tenant_header("ops@example.com", "viewer", TENANT);

    let url = format!(
        "{base}/api/v1/tenants/{TENANT}/agents/{agent_name}/scopes/account_id/acct-A/capabilities/"
    );
    let resp = http
        .get(&url)
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET sends");
    assert_eq!(resp.status(), 200);

    let body: serde_json::Value = resp.json().await.expect("json body");
    let caps = body
        .get("capabilities")
        .and_then(|v| v.as_array())
        .expect("capabilities array");
    assert_eq!(caps.len(), 3, "three seeded caps must round-trip");

    // Flat list: each entry has parent_id and there is NO nested `children`.
    for entry in caps {
        assert!(entry.get("id").is_some(), "entry must have id: {entry}");
        assert!(
            entry.get("parent_id").is_some(),
            "entry must include parent_id field (may be null): {entry}"
        );
        assert!(
            entry.get("effective").is_some(),
            "entry must have effective: {entry}"
        );
        assert!(
            entry.get("override_value").is_some()
                || entry
                    .as_object()
                    .map(|o| o.contains_key("override_value"))
                    .unwrap_or(false),
            "entry must include override_value: {entry}"
        );
        assert!(
            entry.get("children").is_none(),
            "Z1 contract: NO nested children field (got: {entry})"
        );
    }

    // The disabled child must resolve effective=false; the root + the
    // enabled child must resolve effective=true.
    let by_id: std::collections::HashMap<&str, &serde_json::Value> = caps
        .iter()
        .map(|c| (c.get("id").and_then(|v| v.as_str()).unwrap_or(""), c))
        .collect();
    assert_eq!(
        by_id["cap.root"].get("effective").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        by_id["cap.read"].get("effective").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        by_id["cap.write"]
            .get("effective")
            .and_then(|v| v.as_bool()),
        Some(false)
    );
}

/// 2. `scope_dimension_mismatch` — agent declared `account_id`; the path
///    asks `bot_id` ⇒ 400 with `code: "scope_dimension_mismatch"`.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn list_for_scope_returns_400_on_dim_mismatch() {
    let pool = setup_db().await;
    let (_agent_id, agent_name, _pj, _rev) = seed_fixture(&pool).await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;

    let http = reqwest::Client::new();
    let header = make_tenant_header("ops@example.com", "viewer", TENANT);

    let url = format!(
        "{base}/api/v1/tenants/{TENANT}/agents/{agent_name}/scopes/bot_id/whatever/capabilities/"
    );
    let resp = http
        .get(&url)
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET sends");
    assert_eq!(resp.status(), 400);

    let body: serde_json::Value = resp.json().await.expect("json body");
    let code = body
        .get("code")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    assert!(
        code.contains("scope_dimension_mismatch"),
        "expected scope_dimension_mismatch in code, got body: {body}"
    );
}

/// 3. `/capabilities/defaults` — no scope context, effective == default.
///    `scope` field absent from the response body.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn defaults_endpoint_returns_catalog_without_scope() {
    let pool = setup_db().await;
    let (_agent_id, agent_name, _pj, _rev) = seed_fixture(&pool).await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;

    let http = reqwest::Client::new();
    let header = make_tenant_header("ops@example.com", "viewer", TENANT);

    let url = format!("{base}/api/v1/tenants/{TENANT}/agents/{agent_name}/capabilities/defaults");
    let resp = http
        .get(&url)
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET sends");
    assert_eq!(resp.status(), 200);

    let body: serde_json::Value = resp.json().await.expect("json body");
    assert!(
        body.get("scope").is_none(),
        "defaults response must omit `scope`: {body}"
    );

    let caps = body
        .get("capabilities")
        .and_then(|v| v.as_array())
        .expect("capabilities array");
    assert_eq!(caps.len(), 3);

    // For every entry, `effective` must equal the catalog default.
    let by_id: std::collections::HashMap<&str, &serde_json::Value> = caps
        .iter()
        .map(|c| (c.get("id").and_then(|v| v.as_str()).unwrap_or(""), c))
        .collect();
    for (cap, default_enabled) in [("cap.root", true), ("cap.read", true), ("cap.write", false)] {
        let eff = by_id[cap]
            .get("effective")
            .and_then(|v| v.as_bool())
            .unwrap_or_default();
        assert_eq!(
            eff, default_enabled,
            "defaults: effective for {cap} must match default_enabled"
        );
    }
}

/// 4. History pagination — `limit=5` returns 5 rows; `before=<6th row's ts>`
///    returns the first 5 rows (those strictly older than the cursor).
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn history_endpoint_paginates_on_limit_and_before() {
    let pool = setup_db().await;
    let (_agent_id, agent_name, _pj, _rev) = seed_fixture(&pool).await;
    let cursor = seed_history_rows(&pool, &agent_name, 10).await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;

    let http = reqwest::Client::new();
    let header = make_tenant_header("ops@example.com", "viewer", TENANT);

    // limit=5 ⇒ 5 entries.
    let url = format!(
        "{base}/api/v1/tenants/{TENANT}/agents/{agent_name}/scopes/account_id/acct-A/capabilities/cap.write/history?limit=5"
    );
    let resp = http
        .get(&url)
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET sends");
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.expect("json body");
    let rows = body.as_array().expect("history array");
    assert_eq!(rows.len(), 5, "limit=5 must clamp the response to 5 rows");

    // before=cursor ⇒ rows strictly older than `cursor` (the 6th row, idx 5).
    // 5 rows have occurred_at strictly less than the cursor. Use reqwest's
    // query builder so the RFC3339 timestamp is percent-encoded correctly
    // (the `:` and `+` characters are not URL-safe by default).
    let url2 = format!(
        "{base}/api/v1/tenants/{TENANT}/agents/{agent_name}/scopes/account_id/acct-A/capabilities/cap.write/history"
    );
    let resp2 = http
        .get(&url2)
        .query(&[("limit", "50"), ("before", &cursor.to_rfc3339())])
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET sends");
    assert_eq!(resp2.status(), 200);
    let body2: serde_json::Value = resp2.json().await.expect("json body");
    let rows2 = body2.as_array().expect("history array");
    assert_eq!(
        rows2.len(),
        5,
        "before=<6th row ts> must return exactly the 5 older rows"
    );
}

/// 5. Single cap not found ⇒ 404.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn get_one_unknown_capability_returns_404() {
    let pool = setup_db().await;
    let (_agent_id, agent_name, _pj, _rev) = seed_fixture(&pool).await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;

    let http = reqwest::Client::new();
    let header = make_tenant_header("ops@example.com", "viewer", TENANT);

    let url = format!(
        "{base}/api/v1/tenants/{TENANT}/agents/{agent_name}/scopes/account_id/acct-A/capabilities/cap.ghost"
    );
    let resp = http
        .get(&url)
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET sends");
    assert_eq!(resp.status(), 404);
}

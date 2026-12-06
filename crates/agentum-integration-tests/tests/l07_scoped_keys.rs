//! L07 — agent-scoped API keys (opt-in mint at agent-create) +
//! ghost-credential cleanup on Kill/Quarantine.
//!
//! Boots the full API in-process (per-test Postgres schema + real
//! ClickHouse audit store + real Scylla — same harness as `l05_*` and
//! `integration.rs`) and exercises the L07 surface end-to-end.
//!
//! Coverage:
//! * `mint_scoped_key: None` — response carries no `api_key` field and
//!   no `api_keys` row is written.
//! * `mint_scoped_key: Some(true)` — response embeds
//!   `api_key.plaintext_key` and the row exists with
//!   `agent_scope = agent_id` and `role = operator`.
//! * Caller is `Owner` minting — minted role is **clamped** to
//!   `Operator`, never inherited from the caller (privilege-escalation
//!   guard).
//! * Kill transition — scoped api_keys for the agent get `revoked_at`
//!   set.
//! * Quarantine transition — same.
//! * Suspend transition — scoped api_keys are NOT revoked (Q6/Q9
//!   Option C invariant).
//! * Audit double-emit guard — `register_agent`-with-mint and
//!   `create_api_key` each emit exactly one `ApiKeyMinted` row.
//!
//! Per `.claude/rules/tests.md`, missing infra surfaces rather than
//! silently skipping: if Postgres / ClickHouse / Scylla aren't reachable
//! the tests fail with a clear panic from `build_test_state`.

use std::sync::Arc;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;

// ─── Shared fixtures (mirror tests/integration.rs + l05_audit_ingest.rs) ─────

const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";
const SYSTEM_TENANT_ID: &str = "00000000-0000-0000-0000-000000000001";

fn make_operator_header(role: &str) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;

    let secret = hex::decode(TEST_OPERATOR_SECRET_HEX).expect("valid hex");
    let window = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 300;
    let payload = format!("test@agentum.dev|{role}|{}|{window}", SYSTEM_TENANT_ID);
    let mut mac = HmacSha256::new_from_slice(&secret).expect("HMAC accepts any key size");
    mac.update(payload.as_bytes());
    let hmac_hex = hex::encode(mac.finalize().into_bytes());
    format!("{payload}.{hmac_hex}")
}

fn client_with_role(role: &str) -> reqwest::Client {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        "X-Agentum-Operator",
        reqwest::header::HeaderValue::from_str(&make_operator_header(role))
            .expect("header value is ASCII"),
    );
    reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .expect("client builds")
}

fn admin_client() -> reqwest::Client {
    client_with_role("admin")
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
                "L07 integration test requires Postgres at TEST_DATABASE_URL ({base_url}); \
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
    let (_, enc_hex) = agentum_identity::CredentialEncryptor::generate();
    let (_, cap_hex) = agentum_identity::CredentialEncryptor::generate();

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
            .expect("L07 integration test requires a reachable ClickHouse + Scylla"),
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

// ─── L07 helpers ─────────────────────────────────────────────────────────────

/// Count the rows in `api_keys` that match the given agent_scope (i.e.
/// scoped keys belonging to that agent). Used to assert mint /
/// non-mint behaviour.
async fn count_scoped_api_keys(pool: &sqlx::AnyPool, agent_id: &str) -> i64 {
    sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM api_keys WHERE agent_scope = $1")
        .bind(agent_id)
        .fetch_one(pool)
        .await
        .expect("count scoped api_keys")
}

/// Count rows whose `revoked_at` is NULL among the scoped keys for an agent.
async fn count_active_scoped_api_keys(pool: &sqlx::AnyPool, agent_id: &str) -> i64 {
    sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM api_keys WHERE agent_scope = $1 AND revoked_at IS NULL",
    )
    .bind(agent_id)
    .fetch_one(pool)
    .await
    .expect("count active scoped api_keys")
}

/// Read back the role column for a single scoped key. Panics on
/// 0-row or multi-row results — callers should guarantee uniqueness.
async fn role_for_scoped_key(pool: &sqlx::AnyPool, agent_id: &str) -> String {
    sqlx::query_scalar::<_, String>(
        "SELECT role FROM api_keys WHERE agent_scope = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(agent_id)
    .fetch_one(pool)
    .await
    .expect("read role for scoped key")
}

/// WS-FIX-TESTS-ATOMIC-CREATE-MIGRATION — seed workspace + WorkspaceOwner
/// grant. The atomic `POST /workspaces/{ws}/projects` mints the project
/// + agent in one transaction. Returns just the `workspace_id`; tests
///   that need a `project_id` should read it off the create response.
async fn seed_ws(pool: &sqlx::AnyPool) -> uuid::Uuid {
    agentum_integration_tests::rbac_seeding::seed_workspace_with_owner_grant(
        pool,
        "test@agentum.dev",
        None,
    )
    .await
    .expect("seed workspace + owner grant")
}

/// POST the atomic create-project endpoint and return the response body.
/// The caller's `agent_body` is the agent half of the request — the
/// project name + archetype are filled in here (project name derives
/// from `agent_body["name"]`). Mirrors the deleted register-agent
/// response shape (commit `cecbc689` feature parity): the `Project`
/// is flattened at the top level so `body["agent_id"]` works, and the
/// scoped-key fields land under `body["api_key"]` when
/// `mint_scoped_key: true` was passed in `agent_body`.
async fn register_agent(
    base: &str,
    http: &reqwest::Client,
    workspace_id: uuid::Uuid,
    agent_body: serde_json::Value,
) -> serde_json::Value {
    let agent_name = agent_body["name"]
        .as_str()
        .expect("agent.name required in test agent_body")
        .to_string();
    // WS-FIX-TEST-ARCHETYPE — atomic create enforces the MVP-1 archetype
    // gate (`projects.rs:548-555`); use `internal_copilot` instead of the
    // deleted handler's lax `"custom"` default carried forward by
    // commit `74ebd1b6`.
    let body = serde_json::json!({
        "name": format!("proj-{agent_name}"),
        "archetype": "internal_copilot",
        "agent": agent_body,
    });
    let res = http
        .post(format!("{base}/api/v1/workspaces/{workspace_id}/projects"))
        .json(&body)
        .send()
        .await
        .expect("HTTP atomic create_project");
    let status = res.status();
    let json: serde_json::Value = res.json().await.expect("create_project JSON");
    assert!(
        status.is_success(),
        "atomic create_project expected 2xx, got {status} body={json}"
    );
    json
}

// ─── Tests ───────────────────────────────────────────────────────────────────

/// `mint_scoped_key` omitted (== `None`) — backward-compatible path.
/// Response must NOT contain an `api_key` field; no `api_keys` row is
/// written for this agent.
#[tokio::test]
async fn register_without_mint_flag_writes_no_scoped_key() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool.clone()).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    let body = register_agent(
        &base,
        &http,
        workspace_id,
        serde_json::json!({
            "name": "l07-no-mint",
            "owner_email": "ci@agentum.dev",
            "purpose": "L07 negative case",
            "framework": "custom",
            "declared_tools": [],
            "data_classes": [],
        }),
    )
    .await;

    let agent_id = body["agent_id"].as_str().expect("agent_id").to_string();
    assert!(
        body.get("api_key").is_none(),
        "response must not embed api_key when mint_scoped_key is omitted; got {body}"
    );
    assert_eq!(
        count_scoped_api_keys(&pool, &agent_id).await,
        0,
        "no api_keys row should exist for an agent registered without mint_scoped_key"
    );
}

/// `mint_scoped_key: Some(true)` — the response carries `api_key.plaintext_key`,
/// and a single `api_keys` row exists with `agent_scope = agent_id` and
/// `role = operator`.
#[tokio::test]
async fn register_with_mint_flag_writes_operator_scoped_key() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool.clone()).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    let body = register_agent(
        &base,
        &http,
        workspace_id,
        serde_json::json!({
            "name": "l07-mint",
            "owner_email": "ci@agentum.dev",
            "purpose": "L07 mint case",
            "framework": "custom",
            "declared_tools": [],
            "data_classes": [],
            "mint_scoped_key": true,
        }),
    )
    .await;

    let agent_id = body["agent_id"].as_str().expect("agent_id").to_string();
    let api_key = body
        .get("api_key")
        .expect("response must embed api_key when mint_scoped_key=true");
    let plaintext = api_key["plaintext_key"]
        .as_str()
        .expect("plaintext_key present");
    assert!(
        plaintext.starts_with("ak_"),
        "plaintext_key must use the canonical ak_ prefix (got {plaintext})"
    );
    assert_eq!(api_key["scope"].as_str(), Some("agent"));
    assert_eq!(api_key["agent_id"].as_str(), Some(agent_id.as_str()));
    assert_eq!(api_key["role"].as_str(), Some("Operator"));

    assert_eq!(count_scoped_api_keys(&pool, &agent_id).await, 1);
    assert_eq!(role_for_scoped_key(&pool, &agent_id).await, "operator");
}

/// Caller is `Owner` minting — the minted role MUST be clamped to
/// `Operator`, never inherited. This is the privilege-escalation guard
/// for the SDK runtime: a leaked Owner-minted scoped key would otherwise
/// carry tenant-owner privileges (per ADR-0012 §A1).
#[tokio::test]
async fn owner_caller_minted_key_clamped_to_operator() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool.clone()).await;
    let (base, _shutdown) = start_server(state).await;
    let http = client_with_role("owner");

    let body = register_agent(
        &base,
        &http,
        workspace_id,
        serde_json::json!({
            "name": "l07-owner-mint",
            "owner_email": "ci@agentum.dev",
            "purpose": "L07 clamp case",
            "framework": "custom",
            "declared_tools": [],
            "data_classes": [],
            "mint_scoped_key": true,
        }),
    )
    .await;

    let agent_id = body["agent_id"].as_str().expect("agent_id").to_string();
    let api_key = body.get("api_key").expect("api_key in response");
    assert_eq!(
        api_key["role"].as_str(),
        Some("Operator"),
        "Owner-minted scoped key must be clamped to Operator in the response"
    );
    assert_eq!(
        role_for_scoped_key(&pool, &agent_id).await,
        "operator",
        "Owner-minted scoped key must be clamped to operator in the DB row"
    );
}

/// Kill transition revokes scoped api_keys.
#[tokio::test]
async fn kill_revokes_scoped_api_keys() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool.clone()).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    let body = register_agent(
        &base,
        &http,
        workspace_id,
        serde_json::json!({
            "name": "l07-kill-revoke",
            "owner_email": "ci@agentum.dev",
            "purpose": "L07 kill ghost-cred case",
            "framework": "custom",
            "declared_tools": [],
            "data_classes": [],
            "mint_scoped_key": true,
        }),
    )
    .await;
    let agent_id = body["agent_id"].as_str().expect("agent_id").to_string();
    let project_id = body["project_id"].as_str().expect("project_id").to_string();
    assert_eq!(count_active_scoped_api_keys(&pool, &agent_id).await, 1);

    let res = http
        .post(format!(
            "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/agents/{agent_id}/kill"
        ))
        .send()
        .await
        .expect("kill HTTP");
    assert_eq!(
        res.status(),
        200,
        "kill should return 200, got {} body={:?}",
        res.status(),
        res.text().await
    );

    assert_eq!(
        count_scoped_api_keys(&pool, &agent_id).await,
        1,
        "row count is unchanged (revoke is in-place, not delete)"
    );
    assert_eq!(
        count_active_scoped_api_keys(&pool, &agent_id).await,
        0,
        "kill must revoke all active scoped api_keys for the agent"
    );
}

/// Quarantine transition revokes scoped api_keys.
#[tokio::test]
async fn quarantine_revokes_scoped_api_keys() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool.clone()).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    let body = register_agent(
        &base,
        &http,
        workspace_id,
        serde_json::json!({
            "name": "l07-quarantine-revoke",
            "owner_email": "ci@agentum.dev",
            "purpose": "L07 quarantine ghost-cred case",
            "framework": "custom",
            "declared_tools": [],
            "data_classes": [],
            "mint_scoped_key": true,
        }),
    )
    .await;
    let agent_id = body["agent_id"].as_str().expect("agent_id").to_string();
    let project_id = body["project_id"].as_str().expect("project_id").to_string();
    assert_eq!(count_active_scoped_api_keys(&pool, &agent_id).await, 1);

    let res = http
        .post(format!(
            "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/agents/{agent_id}/quarantine"
        ))
        .send()
        .await
        .expect("quarantine HTTP");
    assert_eq!(
        res.status(),
        200,
        "quarantine should return 200, got {} body={:?}",
        res.status(),
        res.text().await
    );

    assert_eq!(
        count_active_scoped_api_keys(&pool, &agent_id).await,
        0,
        "quarantine must revoke all active scoped api_keys for the agent"
    );
}

/// Suspend transition does NOT revoke scoped api_keys (Q6/Q9 Option C
/// invariant). Suspend is a reversible operational pause; api_keys are
/// long-lived bootstrap credentials with no auto-reissue path on
/// Activate. Revoking on Suspend would turn every Suspend→Activate cycle
/// into a re-mint + redistribute incident.
///
/// The defense-in-depth gap is closed at the SDK route layer by L07e's
/// `require_sdk_agent` extractor (`crates/agentum-api/src/routes/sdk.rs`),
/// not by api_key revocation here.
#[tokio::test]
async fn suspend_does_not_revoke_scoped_api_keys() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool.clone()).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    let body = register_agent(
        &base,
        &http,
        workspace_id,
        serde_json::json!({
            "name": "l07-suspend-keep",
            "owner_email": "ci@agentum.dev",
            "purpose": "L07 suspend invariant case",
            "framework": "custom",
            "declared_tools": [],
            "data_classes": [],
            "mint_scoped_key": true,
        }),
    )
    .await;
    let agent_id = body["agent_id"].as_str().expect("agent_id").to_string();
    let project_id = body["project_id"].as_str().expect("project_id").to_string();
    assert_eq!(count_active_scoped_api_keys(&pool, &agent_id).await, 1);

    let res = http
        .post(format!(
            "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/agents/{agent_id}/suspend"
        ))
        .send()
        .await
        .expect("suspend HTTP");
    assert_eq!(
        res.status(),
        200,
        "suspend should return 200, got {} body={:?}",
        res.status(),
        res.text().await
    );

    assert_eq!(
        count_active_scoped_api_keys(&pool, &agent_id).await,
        1,
        "suspend MUST NOT revoke the agent's scoped api_keys (Q6/Q9 Option C)"
    );
}

/// Audit double-emit guard. Both `register_agent`-with-mint and the
/// `POST /admin/api-keys` flow share `mint_api_key_row`. The helper
/// emits exactly one `ApiKeyMinted` row per call; neither caller may
/// also emit one. Refactor regression risk #1.
#[tokio::test]
async fn mint_emits_exactly_one_api_key_minted_event_per_call() {
    use agentum_core::models::audit::AuditEventType;

    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool.clone()).await;
    let mut rx = state.recorder.subscribe();
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    // First call path — register_agent(mint_scoped_key=true).
    let body = register_agent(
        &base,
        &http,
        workspace_id,
        serde_json::json!({
            "name": "l07-audit-register",
            "owner_email": "ci@agentum.dev",
            "purpose": "L07 audit emit count",
            "framework": "custom",
            "declared_tools": [],
            "data_classes": [],
            "mint_scoped_key": true,
        }),
    )
    .await;
    let register_agent_id = body["agent_id"].as_str().expect("agent_id").to_string();

    // Second call path — POST /admin/api-keys against the same agent
    // (so we can disambiguate by agent_id in the audit feed).
    let create_resp = http
        .post(format!("{base}/api/v1/admin/api-keys"))
        .json(&serde_json::json!({
            "email": "scoped-create@agentum.dev",
            "role": "operator",
            "agent_scope": register_agent_id,
        }))
        .send()
        .await
        .expect("create_api_key HTTP");
    assert_eq!(
        create_resp.status(),
        201,
        "create_api_key should 201, got {} body={:?}",
        create_resp.status(),
        create_resp.text().await
    );

    // Recorder broadcasts within milliseconds; give it a beat then drain.
    tokio::time::sleep(std::time::Duration::from_millis(75)).await;
    let mut emitted = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        emitted.push(ev);
    }

    let mints_for_agent: Vec<_> = emitted
        .iter()
        .filter(|ev| {
            ev.event_type == AuditEventType::ApiKeyMinted && ev.agent_id == register_agent_id
        })
        .collect();

    // Exactly two events: one from register_agent's mint path, one from
    // the explicit create_api_key call. If either path double-emitted we'd
    // see 3+. If either path forgot to emit, we'd see 1 or 0.
    assert_eq!(
        mints_for_agent.len(),
        2,
        "expected exactly 2 ApiKeyMinted events (one per mint call) for agent {register_agent_id}, \
         got {} (full set: {:?})",
        mints_for_agent.len(),
        emitted
            .iter()
            .filter(|ev| ev.event_type == AuditEventType::ApiKeyMinted)
            .map(|ev| (&ev.agent_id, &ev.tool, &ev.resource))
            .collect::<Vec<_>>()
    );
}

/// L07 verification hardening — end-to-end check that the Q6/Q9 invariant
/// is safe. The DB-row test above (`suspend_does_not_revoke_scoped_api_keys`)
/// proves the api_keys row survives Suspend; this test proves the route
/// layer rejects requests authenticated by that still-valid key.
///
/// Mint a scoped key, suspend the agent, then call /sdk/evaluate-tool-call
/// with the plaintext key as a Bearer token. L07e's `require_sdk_agent`
/// extractor (`crates/agentum-api/src/routes/sdk.rs:133-161`) must return
/// 403 because `agent.status != AgentStatus::Active`.
#[tokio::test]
async fn evaluate_tool_call_rejects_suspended_agent_with_valid_scoped_key() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool.clone()).await;
    let (base, _shutdown) = start_server(state).await;
    let admin = admin_client();

    // 1. Mint a scoped key.
    let body = register_agent(
        &base,
        &admin,
        workspace_id,
        serde_json::json!({
            "name": "l07-suspend-403",
            "owner_email": "ci@agentum.dev",
            "purpose": "L07 suspended-agent route-layer check",
            "framework": "custom",
            "declared_tools": [],
            "data_classes": [],
            "mint_scoped_key": true,
        }),
    )
    .await;
    let agent_id = body["agent_id"].as_str().expect("agent_id").to_string();
    let project_id = body["project_id"].as_str().expect("project_id").to_string();
    let plaintext = body["api_key"]["plaintext_key"]
        .as_str()
        .expect("plaintext_key present")
        .to_string();

    // 2. Suspend via the admin / HMAC operator path. Per the Q6/Q9 Option
    //    C invariant, the api_key row remains active.
    let suspend = admin
        .post(format!(
            "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/agents/{agent_id}/suspend"
        ))
        .send()
        .await
        .expect("suspend HTTP");
    assert_eq!(
        suspend.status(),
        200,
        "suspend should return 200, got {} body={:?}",
        suspend.status(),
        suspend.text().await
    );
    assert_eq!(
        count_active_scoped_api_keys(&pool, &agent_id).await,
        1,
        "scoped api_key must survive Suspend (Q6/Q9 Option C invariant)"
    );

    // 3. Build a fresh client that authenticates ONLY via the scoped key
    //    (Bearer token), with no operator HMAC header — i.e. the exact
    //    posture of an SDK process in production.
    let scoped = reqwest::Client::builder()
        .build()
        .expect("scoped client builds");

    let res = scoped
        .post(format!("{base}/api/v1/sdk/evaluate-tool-call"))
        .bearer_auth(&plaintext)
        .json(&serde_json::json!({
            "agent_id": agent_id,
            "tool_name": "read_file",
            "arguments": {},
        }))
        .send()
        .await
        .expect("evaluate-tool-call HTTP");

    let status = res.status();
    let body_text = res.text().await.unwrap_or_default();
    assert_eq!(
        status, 403,
        "suspended agent with a valid scoped key must be rejected at the SDK route layer \
         by require_sdk_agent (sdk.rs:133-161); got {status} body={body_text}"
    );
}

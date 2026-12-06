/// End-to-end integration tests for Agentum.
/// Spins up the full API server in-process, exercises all 5 pillars.
use std::sync::Arc;
use std::time::Instant;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;
use agentum_identity::CredentialEncryptor;

// ─── Helpers ──────────────────────────────────────────────────────────────────

/// Fixed secret used by all integration tests (must match build_test_state).
const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";

/// System tenant UUID — must match SYSTEM_TENANT_ID_STR in agentum-core.
const SYSTEM_TENANT_ID: &str = "00000000-0000-0000-0000-000000000001";

/// Compute a valid `X-Agentum-Operator` header value for admin role.
/// Payload format: `<email>|<role>|<tenant_id>|<window>` — must match middleware/auth.rs.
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

/// Build a reqwest client that injects the operator HMAC header on every request.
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

// Per-test schema-pinned base URL. `setup_db` stores it in a
// thread-local so `build_test_state` can read it back without
// changing every caller's signature. The thread-local pattern is
// safe because each test runs on its own task and we set it inside
// the test before constructing `AppState`.
thread_local! {
    static TEST_DB_URL: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

async fn setup_db() -> sqlx::AnyPool {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("error")),
        )
        .with_test_writer()
        .try_init();
    sqlx::any::install_default_drivers();
    let base_url = std::env::var("TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string());
    let schema = format!("test_{}", uuid::Uuid::new_v4().simple());

    // Bootstrap connection to CREATE the schema, then close so the
    // schema-pinned URL is the only thing in flight.
    let bootstrap = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect(&base_url)
        .await
        .unwrap();
    sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
        .execute(&bootstrap)
        .await
        .unwrap();
    bootstrap.close().await;

    // WS-ROUTE-REORG-AGENTS-D — pre-AGENTS-D setup used `SET search_path`
    // on a max_connections=1 AnyPool. That worked for tests that only
    // touched the AnyPool the test held, but `AppState::from_config`
    // opens its OWN `workspaces_pg_pool`/`audit_pg_pool`/etc. against
    // `cfg.database_url`, which had no schema isolation — those new
    // connections fell back to `public` and never saw the test's seeded
    // workspace/project rows. Encoding the schema in the URL fixes both
    // pools at once. Mirrors `ws_route_reorg_audit_core.rs::setup_db`.
    // search_path = `{schema},public` — the schema-first ordering puts
    // every unqualified CREATE TABLE in `test_xxx`, but extension
    // functions installed in `public` (notably `pgcrypto::digest`,
    // referenced by migration 087) still resolve. `%2C` is the
    // URL-encoded comma.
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

    // Stash the schema-pinned URL for build_test_state to pick up.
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
        // This suite bootstraps via a system-tenant `admin` operator. The
        // production-default-deny system-tenant fence (GR-14/B1) rejects that
        // unless explicitly opted in; enable it for the harness only — the
        // production default (`false`) is unchanged.
        allow_system_tenant_operators: true,
        hitl_timeout_seconds: 5,
        access_review_days: 90,
        // Schema-pinned URL so the per-pool `from_config` connection
        // factories (workspaces_pg_pool, audit_pg_pool, addon_pg_pool)
        // all land in the test schema, not `public`.
        database_url: schema_url,
        // Real local Docker service URLs so validate() passes and connections succeed.
        // Tests use an isolated PostgreSQL schema for the main pool; ScyllaDB/ClickHouse are real services.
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

    // Brief pause for the server to bind
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    (base_url, shutdown_tx)
}

// WS-FIX-TESTS-ATOMIC-CREATE-MIGRATION — after `012455a0` the
// project-scoped `POST .../agents` endpoint was deleted; every agent
// is now minted by the atomic `POST /workspaces/{ws}/projects`
// handler in the same transaction that inserts the project row
// (cecbc689 added feature parity for `mint_scoped_key`,
// `policy_profile`, `capabilities`, and the embedded `api_key`
// response). Tests previously calling the (now-gone) `/agents` path
// now seed only a workspace with a WorkspaceOwner grant (sufficient
// for `WorkspaceProjectCreate`) and call `atomic_create_agent` to
// mint a fresh project + agent. Each invocation seeds a *new*
// workspace — the 1:1 project↔agent invariant means a test minting N
// agents needs N atomic creates (and therefore N projects, each in
// its own workspace if the test relies on the seeded grant).
async fn seed_ws(pool: &sqlx::AnyPool) -> uuid::Uuid {
    agentum_integration_tests::rbac_seeding::seed_workspace_with_owner_grant(
        pool,
        "test@agentum.dev",
        None,
    )
    .await
    .expect("seed workspace + owner grant")
}

/// POST the atomic create-project endpoint with an `agent_body` payload
/// (the agent half of the request). The project name + archetype are
/// filled in from the agent name so the call site reads the same as
/// the deleted `register_agent` snippet. Returns `(project_id,
/// response_body)`. `agent_id` is at `response_body["agent_id"]`
/// because the `Project` is flattened at the top level (matches the
/// deleted register-agent shape, byte-for-byte per `cecbc689`).
async fn atomic_create_agent(
    base: &str,
    http: &reqwest::Client,
    workspace_id: uuid::Uuid,
    agent_body: serde_json::Value,
) -> (String, serde_json::Value) {
    let agent_name = agent_body["name"]
        .as_str()
        .expect("agent.name required in test agent_body")
        .to_string();
    // WS-FIX-TEST-ARCHETYPE — atomic create enforces the MVP-1
    // archetype gate (only `internal_copilot` / `framework_first` pass;
    // see `validate_project_type` at
    // `crates/agentum-api/src/routes/projects.rs:548-555`). The Phase D
    // migration in commit `74ebd1b6` carried the deleted handler's lax
    // `"custom"` default forward; switch to `internal_copilot` here so
    // every caller of `atomic_create_agent` clears the MVP-1 gate.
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
    let project_id = json["project_id"]
        .as_str()
        .unwrap_or_else(|| panic!("project_id in response: {json}"))
        .to_string();
    (project_id, json)
}

// ─── Integration Tests ────────────────────────────────────────────────────────

/// Full happy-path flow: register → session → capability → policy → audit → kill
#[tokio::test]
async fn happy_path_full_flow() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool.clone()).await;
    let (base, _shutdown) = start_server(state.clone()).await;
    let http = admin_client();

    // 1. Register agent via atomic create-project (POST .../agents is gone).
    //    `policy_profile: "empty"` skips the default-observe permit so step 5
    //    can assert the empty-policy-set → Deny contract.
    let (project_id, reg_body) = atomic_create_agent(
        &base,
        &http,
        workspace_id,
        serde_json::json!({
            "name": "integration-test-agent",
            "owner_email": "ci@agentum.dev",
            "purpose": "e2e testing",
            "framework": "custom",
            "declared_tools": ["stripe.charges.read"],
            "data_classes": [],
            "policy_profile": "empty",
        }),
    )
    .await;
    let agent_id = reg_body["agent_id"].as_str().unwrap().to_string();
    let jwt = reg_body["credential"]["session_jwt"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(!agent_id.is_empty());
    assert!(!jwt.is_empty());

    // 2. Get agent — verify Active status
    let agent_resp = http
        .get(format!(
            "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/agents/{agent_id}"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(agent_resp.status(), 200);
    let agent: serde_json::Value = agent_resp.json().await.unwrap();
    assert_eq!(agent["status"].as_str().unwrap(), "active");

    // 3. Issue capability token
    let cap_resp = http
        .post(format!("{base}/api/v1/capabilities/issue"))
        .json(&serde_json::json!({
            "agent_id": agent_id,
            "session_id": "sess-test-001",
            "allowed_tools": ["stripe.charges.read", "s3.*"],
            "data_classes": ["PII"],
            "ttl_minutes": 30,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cap_resp.status(), 201);
    let cap_body: serde_json::Value = cap_resp.json().await.unwrap();
    let cap_token = cap_body["token"].as_str().unwrap().to_string();

    // 4. Verify capability — tool allowed
    let verify_resp = http
        .post(format!("{base}/api/v1/capabilities/verify"))
        .json(&serde_json::json!({
            "token": cap_token,
            "tool": "stripe.charges.read",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(verify_resp.status(), 200);
    let verify_body: serde_json::Value = verify_resp.json().await.unwrap();
    assert!(verify_body["allowed"].as_bool().unwrap());

    // 5. Simulate policy — empty policy set → deny
    let sim_resp = http
        .post(format!("{base}/api/v1/policies/simulate"))
        .json(&serde_json::json!({
            "agent_id": agent_id,
            "action": "tool:stripe.charges.read",
            "resource": "stripe-api",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sim_resp.status(), 200);
    let sim_body: serde_json::Value = sim_resp.json().await.unwrap();
    // Cedar returns "Deny" (capitalized Debug format) when no policy matches.
    assert_eq!(sim_body["outcome"].as_str().unwrap(), "Deny");

    // 6. Load a permit policy inline, then re-simulate
    let load_resp = http
        .post(format!("{base}/api/v1/policies/load"))
        .json(&serde_json::json!({
            "policy": format!(
                r#"permit(principal == Agentum::Agent::"{agent_id}", action, resource is Agentum::Resource);"#
            )
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(load_resp.status(), 200);

    let sim2_resp = http
        .post(format!("{base}/api/v1/policies/simulate"))
        .json(&serde_json::json!({
            "agent_id": agent_id,
            "action": "tool:stripe.charges.read",
            "resource": "stripe-api",
        }))
        .send()
        .await
        .unwrap();
    let sim2_body: serde_json::Value = sim2_resp.json().await.unwrap();
    // After loading a permit policy, Cedar returns "Allow" (capitalized Debug format).
    assert_eq!(sim2_body["outcome"].as_str().unwrap(), "Allow");

    // 7. Kill switch
    let kill_resp = http
        .post(format!(
            "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/agents/{agent_id}/kill"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(kill_resp.status(), 200);
    let kill_body: serde_json::Value = kill_resp.json().await.unwrap();
    assert!(kill_body["decommissioned"].as_bool().unwrap());

    // 8. Verify agent is now Decommissioned (terminal state after kill)
    let after_kill = http
        .get(format!(
            "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/agents/{agent_id}"
        ))
        .send()
        .await
        .unwrap();
    let after_kill_body: serde_json::Value = after_kill.json().await.unwrap();
    assert_eq!(
        after_kill_body["status"].as_str().unwrap(),
        "decommissioned"
    );

    // 9. Query audit log — wait for flush.
    //    WS-ROUTE-REORG-AUDIT-A moved the operator audit list to
    //    `/workspaces/:ws/projects/:p/audit`; the flat `/audit` is gone.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let audit_resp = http
        .get(format!(
            "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/audit?agent_id={agent_id}&limit=50"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(audit_resp.status(), 200);
    let audit_body: serde_json::Value = audit_resp.json().await.unwrap();
    let events: Vec<&serde_json::Value> = audit_body["events"].as_array().unwrap().iter().collect();
    let types: Vec<&str> = events
        .iter()
        .filter_map(|e| e["event_type"].as_str())
        .collect();
    assert!(
        types.contains(&"emergency_revocation"),
        "expected emergency_revocation in audit, got: {types:?}"
    );
}

#[tokio::test]
async fn health_endpoint_is_reachable() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;

    let resp = reqwest::get(format!("{base}/health")).await.unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["status"].as_str().unwrap(), "ok");
}

#[tokio::test]
async fn agent_not_found_returns_404() {
    let pool = setup_db().await;
    // Seed a project (with a placeholder agent_id) so the URL resolves to
    // a real project; the GET below probes a bogus agent_id that must 404.
    let (workspace_id, project_id) =
        agentum_integration_tests::rbac_seeding::seed_workspace_project_for_admin(
            &pool,
            "test@agentum.dev",
            None,
        )
        .await
        .expect("seed workspace+project");
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;

    let resp = admin_client()
        .get(format!(
            "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/agents/00000000-0000-0000-0000-000000000000"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
}

// WS-ROUTE-REORG-AGENTS-D — the prior `legacy_bare_paths_still_work` test
// exercised the unprefixed `/agents`, `/audit`, `/capabilities/issue`, and
// `/agents/:id/kill` bridge that the WS-ROUTE-REORG-AGENTS-A sub-spec
// removed. The flat `/api/v1/agents*` paths are also gone (single-mount,
// not redirected). Coverage that those paths are 404 lives in
// `ws_route_reorg_agents_flat_paths_404.rs` (new in sub-spec D) and the
// existing `ws_v2_07_unversioned_routes_404.rs`.

// ─── Performance Assertions ───────────────────────────────────────────────────

#[tokio::test]
async fn cedar_policy_eval_under_1ms_p99() {
    use agentum_authz::{AuthzRequest, PolicyEngine}; // hash_authz_context not needed here (empty ctx)

    let engine = PolicyEngine::with_memory_store().await.unwrap();

    // Empty policy set → deny. Measure 200 iterations.
    let mut durations = Vec::with_capacity(200);
    for _ in 0..200 {
        let start = Instant::now();
        engine
            .evaluate(&AuthzRequest {
                tenant_id: agentum_core::SYSTEM_TENANT_ID_STR,
                agent_id: "test-agent",
                action: "tool:read",
                resource: "api",
                context: serde_json::json!({}),
                context_hash: 0,
                dimensions: std::collections::BTreeMap::new(),
            })
            .await;
        durations.push(start.elapsed());
    }

    durations.sort();
    let p99 = durations[durations.len() * 99 / 100];
    println!("Cedar p99 latency: {:?}", p99);
    assert!(p99.as_millis() < 1, "Cedar p99 {p99:?} exceeds 1ms target");
}

#[tokio::test]
async fn revocation_blocklist_o1_on_10k_entries() {
    use agentum_authn::RevocationBlocklist;

    sqlx::any::install_default_drivers();
    let db_url = std::env::var("TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string());
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect(&db_url)
        .await
        .unwrap();
    // Create an isolated schema for this test run
    let schema = format!("test_{}", uuid::Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(&format!("SET search_path TO \"{schema}\""))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "CREATE TABLE revocation_blocklist (jti TEXT PRIMARY KEY, revoked_at TEXT, reason TEXT)",
    )
    .execute(&pool)
    .await
    .unwrap();

    let bl = RevocationBlocklist::load_from_db(pool.clone())
        .await
        .unwrap();

    // Seed 10,000 revocations directly into memory via revoke()
    for i in 0..10_000usize {
        bl.revoke(&format!("jti-{i:05}"), "perf-test")
            .await
            .unwrap();
    }

    // Measure lookup — both hit and miss
    let start = Instant::now();
    for _ in 0..1000 {
        let _ = bl.is_revoked("jti-05000");
        let _ = bl.is_revoked("jti-nonexistent");
    }
    let elapsed = start.elapsed() / 2000;
    println!("Blocklist lookup avg: {:?}", elapsed);
    assert!(
        elapsed.as_micros() < 100,
        "Blocklist lookup {elapsed:?} exceeds 100µs target"
    );
}

#[tokio::test]
async fn flight_recorder_emit_is_nonblocking() {
    use agentum_audit::{DbAuditStore, FlightRecorder};
    use agentum_core::models::audit::{AuditEvent, AuditEventType};

    sqlx::any::install_default_drivers();
    let db_url = std::env::var("TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string());
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect(&db_url)
        .await
        .unwrap();
    // Create an isolated schema for this test run
    let schema = format!("test_{}", uuid::Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(&format!("SET search_path TO \"{schema}\""))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "CREATE TABLE audit_events (event_id TEXT PRIMARY KEY, event_type TEXT NOT NULL, ts TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, agent_id TEXT, session_id TEXT, actor TEXT, tool TEXT, resource TEXT, outcome TEXT, rule_id TEXT, risk_score REAL DEFAULT 0.0, detail TEXT DEFAULT '{}', user_id TEXT, user_email TEXT, user_trust TEXT, resource_id TEXT)"
    )
    .execute(&pool)
    .await
    .unwrap();

    let store = Arc::new(DbAuditStore::new(pool));
    let recorder = FlightRecorder::new(store);

    let start = Instant::now();
    for _ in 0..1000 {
        recorder
            .emit(AuditEvent {
                event_type: AuditEventType::PolicyAllow,
                ..AuditEvent::default()
            })
            .await;
    }
    let elapsed = start.elapsed() / 1000;
    println!("FlightRecorder emit avg: {:?}", elapsed);
    // emit() should complete in < 10µs per call (bounded mpsc channel)
    assert!(
        elapsed.as_micros() < 10,
        "FlightRecorder emit {elapsed:?} exceeds 10µs target"
    );
}

#[tokio::test]
async fn kill_switch_completes_under_3s() {
    use agentum_audit::{DbAuditStore, FlightRecorder};
    use agentum_authn::RevocationBlocklist;
    use agentum_core::models::agent::RegisterAgentRequest;
    use agentum_identity::{AgentRegistry, CredentialEncryptor};
    use agentum_lifecycle::KillSwitch;

    let pool = setup_db().await;
    let (encryptor, _) = CredentialEncryptor::generate();
    let registry = Arc::new(AgentRegistry::new(pool.clone(), encryptor));

    let (agent, _) = registry
        .register(
            RegisterAgentRequest {
                name: "kill-perf-agent".to_string(),
                owner_email: "perf@example.com".to_string(),
                purpose: "kill timing test".to_string(),
                framework: "custom".to_string(),
                declared_tools: vec![],
                data_classes: vec![],
                trust_level: None,
                policy_profile: None,
                shared_user_model: false,
                auth_mode: Default::default(),
                capabilities: Default::default(),
                mint_scoped_key: None,
                scoped_key_expires_at: None,
            },
            agentum_core::SYSTEM_TENANT_ID_STR,
        )
        .await
        .unwrap();
    // agent is already Active after register()

    let blocklist = Arc::new(
        RevocationBlocklist::load_from_db(pool.clone())
            .await
            .unwrap(),
    );
    let store = Arc::new(DbAuditStore::new(pool.clone()));
    let recorder = Arc::new(FlightRecorder::new(store));
    let ks = KillSwitch::new(registry, blocklist, recorder, pool);

    let start = Instant::now();
    ks.kill(&agent.agent_id.to_string(), "perf_test")
        .await
        .unwrap();
    let elapsed = start.elapsed();

    println!("Kill switch elapsed: {:?}", elapsed);
    assert!(
        elapsed.as_secs() < 3,
        "Kill switch {elapsed:?} exceeds 3s SLA"
    );
}

// ─── New Routes ───────────────────────────────────────────────────────────────

#[tokio::test]
async fn alerts_create_list_and_ack() {
    // WS-FIX-FINAL-4-TESTS — WS-ROUTE-REORG-ALERTS-A (commit 60feeb14)
    // moved create/list/ack under `/workspaces/{ws}/projects/{p}/alerts*`
    // gated by `ProjectAlertsView` / `ProjectAlertsAcknowledge`. The flat
    // `/api/v1/alerts*` router is gone, so seed a workspace + project +
    // an actual `agents` row (create_alert calls `project_agent_id`
    // which queries `agents WHERE project_id = ...`).
    // `seed_workspace_project_agent_for_admin` plants both grants and
    // an agent linked to the project.
    let pool = setup_db().await;
    let (workspace_id, project_id, _agent_id) =
        agentum_integration_tests::rbac_seeding::seed_workspace_project_agent_for_admin(
            &pool,
            "test@agentum.dev",
            None,
            "alerts-test-agent",
        )
        .await
        .expect("seed workspace+project+agent");
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    let alerts_base =
        format!("{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/alerts");

    // POST .../alerts — create
    let create = http
        .post(&alerts_base)
        .json(&serde_json::json!({
            "alert_type": "policy_violation",
            "severity": "warning",
            "title": "Test alert",
            "detail": {"rule": "no-pii"},
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        create.status(),
        201,
        "POST project-scoped alerts should return 201"
    );
    let body: serde_json::Value = create.json().await.unwrap();
    let alert_id = body["alert_id"].as_str().unwrap().to_string();

    // GET .../alerts — list
    let list = http.get(&alerts_base).send().await.unwrap();
    assert_eq!(list.status(), 200);
    let list_body: serde_json::Value = list.json().await.unwrap();
    assert!(list_body["total"].as_u64().unwrap() >= 1);

    // POST .../alerts/:id/ack
    let ack = http
        .post(format!("{alerts_base}/{alert_id}/ack"))
        .send()
        .await
        .unwrap();
    assert_eq!(ack.status(), 200, "ack should return 200");
    let ack_body: serde_json::Value = ack.json().await.unwrap();
    assert!(ack_body["acked"].as_bool().unwrap());
}

#[tokio::test]
async fn shadow_agents_record_list_and_promote() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    // POST /api/v1/shadow — record observation
    let record = http
        .post(format!("{base}/api/v1/shadow"))
        .json(&serde_json::json!({
            "source_ip": "10.0.0.99",
            "endpoint": "https://api.openai.com/v1/chat/completions",
            "detected_framework": "openai-python",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        record.status(),
        201,
        "POST /api/v1/shadow should return 201"
    );
    let body: serde_json::Value = record.json().await.unwrap();
    let shadow_id = body["shadow_id"].as_str().unwrap().to_string();

    // GET /api/v1/shadow — list
    let list = http
        .get(format!("{base}/api/v1/shadow"))
        .send()
        .await
        .unwrap();
    assert_eq!(list.status(), 200);
    let list_body: serde_json::Value = list.json().await.unwrap();
    assert!(list_body["total"].as_u64().unwrap() >= 1);

    // POST /api/v1/shadow/:id/promote
    let promote = http
        .post(format!("{base}/api/v1/shadow/{shadow_id}/promote"))
        .send()
        .await
        .unwrap();
    assert_eq!(promote.status(), 200, "promote should return 200");
    let prom_body: serde_json::Value = promote.json().await.unwrap();
    assert!(prom_body["promoted"].as_bool().unwrap());

    // After promotion, shadow agent should no longer appear in list (promoted=0 filter)
    let list2 = http
        .get(format!("{base}/api/v1/shadow"))
        .send()
        .await
        .unwrap();
    let list2_body: serde_json::Value = list2.json().await.unwrap();
    assert_eq!(list2_body["total"].as_u64().unwrap(), 0);
}

#[tokio::test]
async fn tokens_issue_and_elevate() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    // Register a real agent first — issue_token now validates the agent exists.
    let (_project_id, reg_body) = atomic_create_agent(
        &base,
        &http,
        workspace_id,
        serde_json::json!({
            "name": "token-test-agent",
            "owner_email": "tokens@agentum.dev",
            "purpose": "token issuance test",
            "framework": "custom",
            "declared_tools": ["stripe.charges.read"],
            "data_classes": [],
        }),
    )
    .await;
    let agent_id = reg_body["agent_id"].as_str().unwrap().to_string();
    let session_id = agentum_core::SYSTEM_TENANT_ID_STR.to_string();

    // POST /api/v1/tokens — issue
    let issue = http
        .post(format!("{base}/api/v1/tokens"))
        .json(&serde_json::json!({
            "agent_id": agent_id,
            "session_id": session_id,
            "allowed_tools": ["stripe.charges.read"],
            "data_classes": [],
            "ttl_minutes": 15,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(issue.status(), 201, "POST /api/v1/tokens should return 201");
    let body: serde_json::Value = issue.json().await.unwrap();
    let token = body["token"].as_str().unwrap().to_string();
    assert!(!token.is_empty());

    // POST /api/v1/tokens/elevate — elevate with additional tools
    let elevate = http
        .post(format!("{base}/api/v1/tokens/elevate"))
        .json(&serde_json::json!({
            "token": token,
            "additional_tools": ["s3.GetObject", "stripe.charges.write"],
            "ttl_minutes": 30,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        elevate.status(),
        201,
        "POST /api/v1/tokens/elevate should return 201"
    );
    let elev_body: serde_json::Value = elevate.json().await.unwrap();
    assert!(elev_body["elevated"].as_bool().unwrap());
    assert!(!elev_body["token"].as_str().unwrap().is_empty());
}

#[tokio::test]
async fn agent_suspend_activate_quarantine() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    // Atomic create — register the agent via POST /workspaces/{ws}/projects.
    let (project_id, body) = atomic_create_agent(
        &base,
        &http,
        workspace_id,
        serde_json::json!({
            "name": "lifecycle-test-agent",
            "owner_email": "lifecycle@agentum.dev",
            "purpose": "lifecycle route test",
            "framework": "custom",
            "declared_tools": [],
            "data_classes": [],
        }),
    )
    .await;
    let agent_id = body["agent_id"].as_str().unwrap().to_string();
    let ws_proj_prefix = format!("{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}");

    // Suspend
    let suspend = http
        .post(format!("{ws_proj_prefix}/agents/{agent_id}/suspend"))
        .send()
        .await
        .unwrap();
    assert_eq!(suspend.status(), 200, "suspend should return 200");
    let s_body: serde_json::Value = suspend.json().await.unwrap();
    assert_eq!(s_body["status"].as_str().unwrap(), "suspended");

    // Activate (from suspended → active is a valid transition)
    let activate = http
        .post(format!("{ws_proj_prefix}/agents/{agent_id}/activate"))
        .send()
        .await
        .unwrap();
    assert_eq!(activate.status(), 200, "activate should return 200");
    let a_body: serde_json::Value = activate.json().await.unwrap();
    assert_eq!(a_body["status"].as_str().unwrap(), "active");

    // Quarantine
    let quarantine = http
        .post(format!("{ws_proj_prefix}/agents/{agent_id}/quarantine"))
        .send()
        .await
        .unwrap();
    assert_eq!(quarantine.status(), 200, "quarantine should return 200");
    let q_body: serde_json::Value = quarantine.json().await.unwrap();
    assert_eq!(q_body["status"].as_str().unwrap(), "quarantined");
}

#[tokio::test]
async fn audit_per_agent_endpoint() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    // Atomic create — register agent to have a valid agent_id.
    let (project_id, body) = atomic_create_agent(
        &base,
        &http,
        workspace_id,
        serde_json::json!({
            "name": "audit-agent-test",
            "owner_email": "audit@agentum.dev",
            "purpose": "audit endpoint test",
            "framework": "custom",
            "declared_tools": [],
            "data_classes": [],
        }),
    )
    .await;
    let agent_id = body["agent_id"].as_str().unwrap().to_string();

    // WS-ROUTE-REORG-AUDIT-A — the flat `/audit/:agent_id` carrier path is
    // gone; the project-scoped audit list is the canonical replacement, and
    // the response shape (events array + scoping fields) is preserved.
    let resp = http
        .get(format!(
            "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/audit?agent_id={agent_id}"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        200,
        "GET project-scoped audit should return 200"
    );
    let audit_body: serde_json::Value = resp.json().await.unwrap();
    assert!(audit_body["events"].is_array());
}

/// PUT /workspaces/{ws}/projects/{p}/agents/:id updates mutable agent metadata.
#[tokio::test]
async fn put_agent_updates_metadata() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool.clone()).await;
    let (base, _shutdown) = start_server(state.clone()).await;
    let http = admin_client();

    // Atomic create.
    let (project_id, reg_body) = atomic_create_agent(
        &base,
        &http,
        workspace_id,
        serde_json::json!({
            "name": "update-test-agent",
            "owner_email": "before@test.dev",
            "purpose": "before",
            "framework": "custom",
            "declared_tools": ["tool.old"],
            "data_classes": [],
        }),
    )
    .await;
    let agent_id = reg_body["agent_id"].as_str().unwrap();
    let ws_proj_prefix = format!("{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}");

    // Update
    let update = http
        .put(format!("{ws_proj_prefix}/agents/{agent_id}"))
        .json(&serde_json::json!({
            "owner_email": "after@test.dev",
            "purpose": "updated purpose",
            "declared_tools": ["tool.new"],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(update.status(), 200);
    let body: serde_json::Value = update.json().await.unwrap();
    assert_eq!(body["owner_email"], "after@test.dev");
    assert_eq!(body["purpose"], "updated purpose");
    assert!(body["updated"].as_bool().unwrap_or(false));

    // Verify via GET
    let get = http
        .get(format!("{ws_proj_prefix}/agents/{agent_id}"))
        .send()
        .await
        .unwrap();
    assert_eq!(get.status(), 200);
    let get_body: serde_json::Value = get.json().await.unwrap();
    assert_eq!(get_body["owner_email"], "after@test.dev");
}

/// DELETE /sessions/:id ends a session using the RESTful HTTP verb.
#[tokio::test]
async fn delete_session_ends_it() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool.clone()).await;
    let (base, _shutdown) = start_server(state.clone()).await;
    let http = admin_client();

    // Atomic create — register an agent first.
    let (project_id, reg_body) = atomic_create_agent(
        &base,
        &http,
        workspace_id,
        serde_json::json!({
            "name": "session-delete-agent",
            "owner_email": "sess@test.dev",
            "purpose": "session delete test",
            "framework": "custom",
            "declared_tools": [],
            "data_classes": [],
            // WS-FIX-ATOMIC-CREATE-AUTH-MODE — the session-lifecycle
            // tests don't bind a `user` field on POST /sessions, so the
            // agent must be in `public` mode to clear the U01a
            // auth-mode gate in `routes::sessions::start_session`.
            "auth_mode": "public",
        }),
    )
    .await;
    let agent_id = reg_body["agent_id"].as_str().unwrap();

    // Start a new session (project-scoped per WS-ROUTE-REORG-SESSIONS-A 584ae849)
    let sess = http
        .post(format!(
            "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/sessions"
        ))
        .json(&serde_json::json!({"agent_id": agent_id}))
        .send()
        .await
        .unwrap();
    assert_eq!(sess.status(), 201);
    let sess_body: serde_json::Value = sess.json().await.unwrap();
    let session_id = sess_body["session_id"].as_str().unwrap();

    // DELETE the session (project-scoped)
    let del = http
        .delete(format!(
            "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/sessions/{session_id}"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(del.status(), 200);
    let del_body: serde_json::Value = del.json().await.unwrap();
    assert!(del_body["ended"].as_bool().unwrap_or(false));
}

/// GET /policies returns a list of .cedar policy files.
#[tokio::test]
async fn get_policies_returns_list() {
    // WS-FIX-FINAL-4-TESTS — WS-ROUTE-REORG-POLICIES-A (commit 247e6251)
    // moved the operator list under
    // `/workspaces/{ws}/projects/{p}/policies` gated by
    // `ProjectPoliciesRead`. The flat `/api/v1/policies` GET is gone
    // (only the SDK-ABI `/policies/:agent_id` and the operator
    // `/policies/{simulate,load}` survive flat per
    // `flat_sdk_router()` / `flat_operator_router()` in
    // `routes/policies.rs`). Drive the scoped path with a seeded scope.
    let pool = setup_db().await;
    let (workspace_id, project_id) =
        agentum_integration_tests::rbac_seeding::seed_workspace_project_for_admin(
            &pool,
            "test@agentum.dev",
            None,
        )
        .await
        .expect("seed workspace+project");
    let state = build_test_state(pool.clone()).await;
    let (base, _shutdown) = start_server(state.clone()).await;
    let http = admin_client();

    let resp = http
        .get(format!(
            "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/policies"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert!(body["policies"].is_array());
    assert!(body["total"].is_number());
}

/// POST /policies/simulate returns deny when no policies are loaded.
#[tokio::test]
async fn policy_simulate_deny_when_no_policies() {
    let pool = setup_db().await;
    let state = build_test_state(pool.clone()).await;
    let (base, _shutdown) = start_server(state.clone()).await;
    let http = admin_client();

    let resp = http
        .post(format!("{base}/api/v1/policies/simulate"))
        .json(&serde_json::json!({
            "agent_id": "nonexistent-agent",
            "action": "tool:stripe.payouts.create",
            "resource": "stripe-api",
            "context": {},
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    // No policies loaded — Cedar defaults to deny (capitalized Debug format).
    assert_eq!(body["outcome"].as_str().unwrap(), "Deny");
}

// ─── QA: Compliance Report ────────────────────────────────────────────────────

/// GET /compliance/report returns a JSON report with summary + high_risk_events.
#[tokio::test]
async fn compliance_report_json_format() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;

    let resp = admin_client()
        .get(format!("{base}/api/v1/tenant/compliance/report"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        200,
        "GET /compliance/report should return 200"
    );
    let body: serde_json::Value = resp.json().await.unwrap();
    assert!(body["report_type"].is_string());
    assert!(body["generated_at"].is_string());
    assert!(body["evidence"].is_object());
    assert!(body["evidence"]["summary"].is_array());
    assert!(body["evidence"]["high_risk_events"].is_array());
}

/// GET /compliance/report?format=csv returns CSV with Content-Type text/csv.
#[tokio::test]
async fn compliance_report_csv_format() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    let resp = http
        .get(format!("{base}/api/v1/tenant/compliance/report?format=csv"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        content_type.contains("text/csv"),
        "expected text/csv content-type, got: {content_type}"
    );
    let text = resp.text().await.unwrap();
    assert!(
        text.starts_with("event_type,count,avg_risk_score\n"),
        "CSV must have header row"
    );
}

/// GET /compliance/report?type=access filters to access-related events.
#[tokio::test]
async fn compliance_report_access_type() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;

    let resp = admin_client()
        .get(format!(
            "{base}/api/v1/tenant/compliance/report?type=access"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["report_type"].as_str().unwrap(), "access");
}

// ─── QA: Orphan Detection ─────────────────────────────────────────────────────

/// GET /workspaces/{ws}/orphans returns an empty list on a fresh DB.
#[tokio::test]
async fn orphan_list_empty_on_fresh_db() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;

    let resp = admin_client()
        .get(format!("{base}/api/v1/workspaces/{workspace_id}/orphans"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert!(body["orphans"].is_array());
    assert_eq!(
        body["total"].as_u64().unwrap(),
        0,
        "fresh DB has no orphans"
    );
}

/// GET /workspaces/{ws}/orphans?threshold_days=1 accepts the query param.
#[tokio::test]
async fn orphan_list_accepts_threshold_query() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;

    let resp = admin_client()
        .get(format!(
            "{base}/api/v1/workspaces/{workspace_id}/orphans?threshold_days=1"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert!(body["orphans"].is_array());
}

/// POST /workspaces/{ws}/orphans/detect creates alerts for orphaned agents.
#[tokio::test]
async fn orphan_detect_and_alert() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    let resp = http
        .post(format!(
            "{base}/api/v1/workspaces/{workspace_id}/orphans/detect"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        200,
        "POST workspace orphans/detect should return 200"
    );
    let body: serde_json::Value = resp.json().await.unwrap();
    assert!(body["orphans"].is_array());
    assert!(body["total"].is_number());
    assert!(body["alerts_created"].is_number());
}

// ─── QA: Session Replay ───────────────────────────────────────────────────────

/// GET /sessions/:id/replay returns session metadata + event array.
#[tokio::test]
async fn session_replay_returns_events() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    // Atomic create — register an agent.
    let (project_id, reg_body) = atomic_create_agent(
        &base,
        &http,
        workspace_id,
        serde_json::json!({
            "name": "replay-test-agent",
            "owner_email": "replay@agentum.dev",
            "purpose": "session replay test",
            "framework": "custom",
            "declared_tools": [],
            "data_classes": [],
            // WS-FIX-ATOMIC-CREATE-AUTH-MODE — anonymous session start
            // (no `user` field on POST /sessions); needs `public` to
            // clear the U01a gate.
            "auth_mode": "public",
        }),
    )
    .await;
    let agent_id = reg_body["agent_id"].as_str().unwrap();

    // Start a session (project-scoped per WS-ROUTE-REORG-SESSIONS-A 584ae849)
    let sess = http
        .post(format!(
            "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/sessions"
        ))
        .json(&serde_json::json!({"agent_id": agent_id}))
        .send()
        .await
        .unwrap();
    assert_eq!(sess.status(), 201);
    let sess_body: serde_json::Value = sess.json().await.unwrap();
    let session_id = sess_body["session_id"].as_str().unwrap();

    // Replay the session (project-scoped)
    let replay = http
        .get(format!(
            "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/sessions/{session_id}/replay"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(
        replay.status(),
        200,
        "GET /sessions/:id/replay should return 200"
    );
    let replay_body: serde_json::Value = replay.json().await.unwrap();
    assert_eq!(replay_body["session_id"].as_str().unwrap(), session_id);
    assert_eq!(replay_body["agent_id"].as_str().unwrap(), agent_id);
    assert!(replay_body["events"].is_array());
    assert!(replay_body["total"].is_number());
}

/// GET /sessions/:id/replay on non-existent session returns an error (not panic).
#[tokio::test]
async fn session_replay_nonexistent_returns_error() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;

    let resp = admin_client()
        .get(format!(
            "{base}/api/v1/sessions/00000000-0000-0000-0000-000000000000/replay"
        ))
        .send()
        .await
        .unwrap();
    // Should be 4xx or 5xx — not a panic/200.
    assert!(
        resp.status().is_client_error() || resp.status().is_server_error(),
        "non-existent session replay should not return 200, got: {}",
        resp.status()
    );
}

// ─── QA: HITL Flow ────────────────────────────────────────────────────────────

/// WS-ROUTE-REORG-HITL-A — the flat operator path `/api/v1/hitl/requests` is
/// gone, replaced by `/api/v1/workspaces/{ws}/projects/{p}/hitl/requests`
/// (gated by `require_action(ProjectHitlView)`) and the workspace-aggregate
/// `/api/v1/workspaces/{ws}/hitl/requests`. The empty-list happy-path is
/// covered with seeded RBAC in `ws_route_reorg_hitl.rs`.
#[tokio::test]
async fn hitl_list_pending_flat_path_returns_404() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;

    let resp = admin_client()
        .get(format!("{base}/api/v1/hitl/requests"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        404,
        "flat operator HITL list path is gone (WS-ROUTE-REORG-HITL-A)"
    );
}

/// GET /hitl/requests/:id for a non-existent request returns an error.
/// Post WS-ROUTE-REORG-HITL-A the flat path itself is gone (404 from the
/// router); the loose `client_error || server_error` assertion still
/// passes. Scope-aware coverage lives in `ws_route_reorg_hitl.rs`.
#[tokio::test]
async fn hitl_get_nonexistent_request_returns_error() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;

    let resp = admin_client()
        .get(format!("{base}/api/v1/hitl/requests/nonexistent-req-id"))
        .send()
        .await
        .unwrap();
    assert!(
        resp.status().is_client_error() || resp.status().is_server_error(),
        "non-existent HITL request should return error, got: {}",
        resp.status()
    );
}

/// POST /hitl/requests/:id/decide on a non-existent request returns an error.
/// Post WS-ROUTE-REORG-HITL-A the flat path itself is gone (404 from the
/// router); the loose `client_error || server_error` assertion still
/// passes. Scope-aware coverage lives in `ws_route_reorg_hitl.rs`.
#[tokio::test]
async fn hitl_decide_nonexistent_request_returns_error() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    let resp = http
        .post(format!(
            "{base}/api/v1/hitl/requests/nonexistent-req-id/decide"
        ))
        .json(&serde_json::json!({
            "approved": true,
            "decided_by": "qa-tester",
            "reason": "approved in QA",
        }))
        .send()
        .await
        .unwrap();
    assert!(
        resp.status().is_client_error() || resp.status().is_server_error(),
        "decide on non-existent HITL request should return error, got: {}",
        resp.status()
    );
}

// ─── QA: Delegation Tokens ────────────────────────────────────────────────────

/// POST .../agents/:id/delegate issues a delegation token; GET .../delegate/verify validates it.
#[tokio::test]
async fn delegation_issue_and_verify() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    // Atomic create — register the delegating agent.
    let (project_id, reg_body) = atomic_create_agent(
        &base,
        &http,
        workspace_id,
        serde_json::json!({
            "name": "delegator-agent",
            "owner_email": "delegator@agentum.dev",
            "purpose": "delegation token test",
            "framework": "custom",
            "declared_tools": ["stripe.charges.read"],
            "data_classes": [],
        }),
    )
    .await;
    let agent_id = reg_body["agent_id"].as_str().unwrap();
    let ws_proj_prefix = format!("{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}");

    // Issue delegation token
    let issue = http
        .post(format!("{ws_proj_prefix}/agents/{agent_id}/delegate"))
        .json(&serde_json::json!({
            "delegate_id": "sub-agent-42",
            "scopes": ["stripe.charges.read"],
            "ttl_seconds": 300,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        issue.status(),
        201,
        "POST scoped delegate should return 201"
    );
    let issue_body: serde_json::Value = issue.json().await.unwrap();
    let token = issue_body["delegation_token"].as_str().unwrap();
    assert!(!token.is_empty());
    assert_eq!(issue_body["delegator"].as_str().unwrap(), agent_id);
    assert_eq!(issue_body["delegate"].as_str().unwrap(), "sub-agent-42");
    assert_eq!(issue_body["depth"].as_u64().unwrap(), 1); // depth = current_depth(0) + 1

    // Verify the delegation token
    let verify = http
        .get(format!(
            "{ws_proj_prefix}/agents/{agent_id}/delegate/verify?token={token}"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(
        verify.status(),
        200,
        "GET scoped delegate/verify should return 200"
    );
    let verify_body: serde_json::Value = verify.json().await.unwrap();
    assert!(
        verify_body["valid"].as_bool().unwrap(),
        "delegation token should be valid"
    );
    assert!(verify_body["claims"].is_object());

    // Verify with a bogus token — should return valid: false
    let bad_verify = http
        .get(format!(
            "{ws_proj_prefix}/agents/{agent_id}/delegate/verify?token=bad.token.here"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_verify.status(), 200);
    let bad_body: serde_json::Value = bad_verify.json().await.unwrap();
    assert!(
        !bad_body["valid"].as_bool().unwrap(),
        "bogus token should be invalid"
    );
}

// ─── QA: Agent List Filtering ─────────────────────────────────────────────────

/// GET /workspaces/{ws}/agents?status=active only returns active agents.
#[tokio::test]
async fn agent_list_filter_by_status() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();
    let ws_prefix = format!("{base}/api/v1/workspaces/{workspace_id}");

    // Atomic create — register an agent (it starts as active).
    let (project_id, reg_body) = atomic_create_agent(
        &base,
        &http,
        workspace_id,
        serde_json::json!({
            "name": "filter-test-agent",
            "owner_email": "filter@agentum.dev",
            "purpose": "status filter test",
            "framework": "custom",
            "declared_tools": [],
            "data_classes": [],
        }),
    )
    .await;
    let agent_id = reg_body["agent_id"].as_str().unwrap();
    let ws_proj_prefix = format!("{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}");

    // Suspend the agent
    http.post(format!("{ws_proj_prefix}/agents/{agent_id}/suspend"))
        .send()
        .await
        .unwrap();

    // List only active agents — should not include the suspended one
    let active = http
        .get(format!("{ws_prefix}/agents?status=active"))
        .send()
        .await
        .unwrap();
    assert_eq!(active.status(), 200);
    let active_body: serde_json::Value = active.json().await.unwrap();
    let agents = active_body["agents"].as_array().unwrap();
    for agent in agents {
        assert_eq!(
            agent["status"].as_str().unwrap(),
            "active",
            "filtered list must only contain active agents"
        );
    }

    // List only suspended agents — should contain exactly our agent
    let suspended = http
        .get(format!("{ws_prefix}/agents?status=suspended"))
        .send()
        .await
        .unwrap();
    assert_eq!(suspended.status(), 200);
    let susp_body: serde_json::Value = suspended.json().await.unwrap();
    let susp_agents = susp_body["agents"].as_array().unwrap();
    let found = susp_agents
        .iter()
        .any(|a| a["agent_id"].as_str() == Some(agent_id));
    assert!(
        found,
        "suspended agent must appear in ?status=suspended list"
    );
}

// ─── QA: Credential Rotation ─────────────────────────────────────────────────

/// POST .../agents/:id/rotate returns a new public key.
#[tokio::test]
async fn rotate_credentials_returns_new_key() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    // Atomic create.
    let (project_id, reg_body) = atomic_create_agent(
        &base,
        &http,
        workspace_id,
        serde_json::json!({
            "name": "rotate-test-agent",
            "owner_email": "rotate@agentum.dev",
            "purpose": "rotation test",
            "framework": "custom",
            "declared_tools": [],
            "data_classes": [],
        }),
    )
    .await;
    let agent_id = reg_body["agent_id"].as_str().unwrap();
    // Atomic create surfaces the public key on the embedded `agent` object
    // (the `Agent` struct), not flat on the project — the deleted
    // register-agent shape mirrored this via the explicit `public_key_pem`
    // top-level field. Use the nested form here.
    let original_key = reg_body["agent"]["public_key_pem"]
        .as_str()
        .unwrap()
        .to_string();
    let ws_proj_prefix = format!("{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}");

    // Rotate
    let rotate = http
        .post(format!("{ws_proj_prefix}/agents/{agent_id}/rotate"))
        .send()
        .await
        .unwrap();
    assert_eq!(rotate.status(), 200, "POST scoped rotate should return 200");
    let rotate_body: serde_json::Value = rotate.json().await.unwrap();
    assert!(rotate_body["rotated"].as_bool().unwrap());
    let new_key = rotate_body["public_key_pem"].as_str().unwrap();
    assert!(!new_key.is_empty());
    assert_ne!(
        new_key, original_key,
        "rotated public key must differ from the original"
    );
}

// ─── QA: Policy Per-Agent ─────────────────────────────────────────────────────

/// GET /policies/:agent_id returns null policy when no file exists for the agent.
#[tokio::test]
async fn get_agent_policy_returns_null_when_missing() {
    let pool = setup_db().await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;

    // Use a valid UUID as agent_id — policy file won't exist.
    let resp = admin_client()
        .get(format!(
            "{base}/api/v1/policies/00000000-0000-0000-0000-000000000099"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    // Handler returns {agent_id, policy: null, message} when file not found
    assert!(
        body["policy"].is_null(),
        "missing policy file should return policy: null, got: {:?}",
        body["policy"]
    );
}

/// L03 — `?bundle=true` round-trip with null policy. The integration-test
/// fixture sets `policies_dir = /nonexistent`, so no `.cedar` file is on
/// disk for any agent. Bundle response must therefore carry the empty-string
/// SHA-256 digest as `policy_hash`, locking the API ↔ PDP hash convention.
#[tokio::test]
async fn get_agent_policy_bundle_null_policy_hash_is_empty_sha() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    // Atomic create. `policy_profile: "empty"` skips the default-observe
    // permit-all write — but the fixture's `policies_dir = /nonexistent`
    // would have prevented the write anyway. Keeping it explicit so the
    // test isn't fragile to future fixture changes.
    let (_project_id, reg_body) = atomic_create_agent(
        &base,
        &http,
        workspace_id,
        serde_json::json!({
            "name": "l03-bundle-null-agent",
            "owner_email": "l03@agentum.dev",
            "purpose": "L03 bundle null hash",
            "framework": "custom",
            "declared_tools": [],
            "data_classes": [],
            "policy_profile": "empty",
        }),
    )
    .await;
    let agent_id = reg_body["agent_id"].as_str().unwrap();

    let resp = http
        .get(format!("{base}/api/v1/policies/{agent_id}?bundle=true"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert!(
        body["policy"].is_null(),
        "expected null policy, got: {:?}",
        body["policy"]
    );
    assert_eq!(
        body["policy_hash"], "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "null-policy bundle must hash the empty string"
    );
    // L03 enrichment fields must be present even when policy is null.
    assert!(body["capabilities"].is_object());
    assert!(body["declared_tools"].is_array());
    assert!(body["mcp_servers"].is_object());
    assert!(body["tool_to_server"].is_object());
}

/// L03 — `?bundle=true` round-trip with capabilities + declared_tools +
/// agent_mcp_servers. Asserts API ↔ PDP hash parity by recomputing
/// `sha256_hex(policy)` locally and matching the API response — the
/// PDP would do the same recomputation if it received this payload.
#[tokio::test]
async fn get_agent_policy_bundle_round_trip_with_mcp_servers() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool.clone()).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    // Atomic create — capabilities + declared_tools round-trip via the
    // `cecbc689` feature-parity payload.
    let (_project_id, reg_body) = atomic_create_agent(
        &base,
        &http,
        workspace_id,
        serde_json::json!({
            "name": "l03-bundle-rt-agent",
            "owner_email": "rt@agentum.dev",
            "purpose": "L03 bundle round-trip",
            "framework": "custom",
            "declared_tools": ["send_email", "fetch_url"],
            "data_classes": [],
            "capabilities": { "web_search": true },
            "policy_profile": "empty",
        }),
    )
    .await;
    let agent_id = reg_body["agent_id"].as_str().unwrap().to_string();

    // Seed two MCP server rows directly through the pool (no admin
    // endpoint exists for `agent_mcp_servers` today; the SDK populates
    // it via /sdk/register).
    for (name, upstream, tools) in [
        (
            "alpha",
            "https://alpha.example.com",
            r#"["alpha_only","shared_tool"]"#,
        ),
        (
            "bravo",
            "https://bravo.example.com",
            r#"["bravo_only","shared_tool"]"#,
        ),
    ] {
        sqlx::query(
            "INSERT INTO agent_mcp_servers (agent_mcp_id, agent_id, server_name, transport, upstream, tools) VALUES ($1, $2, $3, 'streamable-http', $4, $5)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&agent_id)
        .bind(name)
        .bind(upstream)
        .bind(tools)
        .execute(&pool)
        .await
        .unwrap();
    }

    let resp = http
        .get(format!("{base}/api/v1/policies/{agent_id}?bundle=true"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["agent_id"].as_str().unwrap(), agent_id);
    // policy is null (fixture has no `.cedar` file on disk).
    assert!(body["policy"].is_null());
    // API ↔ PDP hash parity: recompute locally and compare. The PDP
    // would do the same computation on the received policy_text.
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"");
    let expected_hash = hex::encode(hasher.finalize());
    assert_eq!(
        body["policy_hash"].as_str().unwrap(),
        expected_hash,
        "API policy_hash must equal sha256(policy_text); both API and PDP use this exact transform"
    );

    // Capabilities + declared_tools surfaced.
    assert_eq!(body["capabilities"]["web_search"], true);
    let declared: std::collections::HashSet<String> =
        serde_json::from_value(body["declared_tools"].clone()).unwrap();
    assert!(declared.contains("send_email"));
    assert!(declared.contains("fetch_url"));

    // MCP servers keyed by name with the McpServerManifest shape.
    assert_eq!(body["mcp_servers"]["alpha"]["name"], "alpha");
    assert_eq!(
        body["mcp_servers"]["alpha"]["url"],
        "https://alpha.example.com"
    );
    assert_eq!(body["mcp_servers"]["bravo"]["name"], "bravo");

    // tool_to_server: deterministic last-write-wins by server_name ASC.
    assert_eq!(body["tool_to_server"]["alpha_only"], "alpha");
    assert_eq!(body["tool_to_server"]["bravo_only"], "bravo");
    assert_eq!(
        body["tool_to_server"]["shared_tool"], "bravo",
        "shared_tool must be owned by `bravo` (sorted server_name ASC, last-write-wins)"
    );
}

// ─── QA: Session GET ─────────────────────────────────────────────────────────

/// GET /sessions/:id returns session metadata for an existing session.
#[tokio::test]
async fn get_session_by_id() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    // Atomic create — register agent, then start a session.
    let (project_id, reg_body) = atomic_create_agent(
        &base,
        &http,
        workspace_id,
        serde_json::json!({
            "name": "get-sess-agent",
            "owner_email": "sess@agentum.dev",
            "purpose": "get session test",
            "framework": "custom",
            "declared_tools": [],
            "data_classes": [],
            // WS-FIX-ATOMIC-CREATE-AUTH-MODE — anonymous session start
            // (no `user` field on POST /sessions); needs `public` to
            // clear the U01a gate.
            "auth_mode": "public",
        }),
    )
    .await;
    let agent_id = reg_body["agent_id"].as_str().unwrap();

    // Start a session (project-scoped per WS-ROUTE-REORG-SESSIONS-A 584ae849)
    let sess = http
        .post(format!(
            "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/sessions"
        ))
        .json(&serde_json::json!({"agent_id": agent_id, "source_ip": "192.168.1.10"}))
        .send()
        .await
        .unwrap();
    assert_eq!(sess.status(), 201);
    let sess_body: serde_json::Value = sess.json().await.unwrap();
    let session_id = sess_body["session_id"].as_str().unwrap();

    // GET the session (project-scoped)
    let get = http
        .get(format!(
            "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/sessions/{session_id}"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(get.status(), 200, "GET /sessions/:id should return 200");
    let get_body: serde_json::Value = get.json().await.unwrap();
    assert_eq!(get_body["session_id"].as_str().unwrap(), session_id);
    assert_eq!(get_body["agent_id"].as_str().unwrap(), agent_id);
    assert_eq!(get_body["status"].as_str().unwrap(), "active");
}

// ─── QA: Buffer Pool Unit Integration ────────────────────────────────────────

/// Gateway buffer pool: second acquire reuses the same allocation (RAII round-trip).
#[tokio::test]
async fn buffer_pool_raii_reuse() {
    use agentum_gateway::BufferPool;

    let pool = BufferPool::new(4);
    assert_eq!(pool.req_pool_len(), 0);

    let ptr1 = {
        let buf = pool.acquire_req();
        buf.as_ptr() as usize
    }; // returned to pool on drop

    assert_eq!(pool.req_pool_len(), 1, "buffer must be returned after drop");

    let buf2 = pool.acquire_req();
    assert_eq!(
        buf2.as_ptr() as usize,
        ptr1,
        "second acquire must reuse the pooled allocation"
    );
    drop(buf2);

    // req and resp pools are independent
    drop(pool.acquire_resp());
    assert_eq!(
        pool.req_pool_len(),
        1,
        "resp acquire must not drain req pool"
    );
}

// ─── QA: eBPF Cache No-Op on macOS ───────────────────────────────────────────

/// EbpfCache::warm() is a safe no-op on macOS / without the ebpf feature.
#[tokio::test]
async fn ebpf_cache_noop_on_mac() {
    use agentum_gateway::{parse_src_ip, EbpfCache};

    let cache = EbpfCache::load("lo0", 7070, None);
    // Must not panic on any call
    cache.warm([127, 0, 0, 1], "qa-agent", 60);
    cache.warm([0, 0, 0, 0], "", 0);

    #[cfg(not(target_os = "linux"))]
    assert!(
        !cache.is_active(),
        "eBPF cache must report inactive on non-Linux"
    );

    // parse_src_ip helper
    assert_eq!(parse_src_ip("10.0.0.1"), [10, 0, 0, 1]);
    assert_eq!(parse_src_ip("::1"), [0, 0, 0, 0]);
}

// ─── Agent Stats Endpoint ─────────────────────────────────────────────────────

/// GET /workspaces/{ws}/agents/stats returns correct counts per status.
#[tokio::test]
async fn agent_stats_returns_correct_counts() {
    let pool = setup_db().await;
    // Two projects under the *same* workspace so the workspace-aggregate
    // list + stats both see both agents. Each atomic-create call mints
    // a fresh project carrying one agent (1:1 invariant per
    // WS-ROUTE-REORG-AGENTS-A); both projects share the seeded workspace.
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();
    let ws_prefix = format!("{base}/api/v1/workspaces/{workspace_id}");

    // Register two agents via the atomic create endpoint — each mints
    // its own project under the same workspace.
    let mut agent_ids = Vec::new();
    for name in ["stats-agent-1", "stats-agent-2"] {
        let (project_id, body) = atomic_create_agent(
            &base,
            &http,
            workspace_id,
            serde_json::json!({
                "name": name,
                "owner_email": "stats@agentum.dev",
                "purpose": "stats test",
                "framework": "custom",
                "declared_tools": [],
                "data_classes": [],
            }),
        )
        .await;
        agent_ids.push((project_id, body["agent_id"].as_str().unwrap().to_string()));
    }

    // Suspend the first agent.
    let (first_proj, first_id) = &agent_ids[0];
    http.post(format!(
        "{base}/api/v1/workspaces/{workspace_id}/projects/{first_proj}/agents/{first_id}/suspend"
    ))
    .send()
    .await
    .unwrap();

    // GET workspace-scoped stats — total >=2, >=1 suspended, >=1 active.
    let res = http
        .get(format!("{ws_prefix}/agents/stats"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200, "stats endpoint must return 200");
    let body: serde_json::Value = res.json().await.unwrap();

    assert!(
        body["total"].as_u64().unwrap() >= 2,
        "total must count all agents"
    );
    assert!(
        body["active"].as_u64().unwrap() >= 1,
        "at least one active agent"
    );
    assert!(
        body["suspended"].as_u64().unwrap() >= 1,
        "at least one suspended agent"
    );
    // Response must include all status keys
    assert!(body.get("quarantined").is_some());
    assert!(body.get("decommissioned").is_some());
}

// ─── Alert Validation ─────────────────────────────────────────────────────────

/// POST /alerts rejects missing title and invalid severity.
#[tokio::test]
async fn alert_create_validates_required_fields() {
    // WS-FIX-FINAL-4-TESTS — WS-ROUTE-REORG-ALERTS-A (commit 60feeb14)
    // moved `POST /alerts` under `/workspaces/{ws}/projects/{p}/alerts`
    // gated by `ProjectAlertsAcknowledge`. `create_alert` needs a real
    // `agents` row linked to the project (orphan projects 422).
    let pool = setup_db().await;
    let (workspace_id, project_id, _agent_id) =
        agentum_integration_tests::rbac_seeding::seed_workspace_project_agent_for_admin(
            &pool,
            "test@agentum.dev",
            None,
            "alert-validate-test-agent",
        )
        .await
        .expect("seed workspace+project+agent");
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    let alerts_url =
        format!("{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/alerts");

    // Missing title → 422
    let res = http
        .post(&alerts_url)
        .json(&serde_json::json!({
            "alert_type": "test",
            "severity": "info",
        }))
        .send()
        .await
        .unwrap();
    // Config validation errors → 422 UNPROCESSABLE_ENTITY (see error.rs AgentumError::Config mapping)
    assert_eq!(res.status(), 422, "missing title must return 422");

    // Invalid severity → 422
    let res = http
        .post(&alerts_url)
        .json(&serde_json::json!({
            "title": "Test alert",
            "alert_type": "test",
            "severity": "extreme",  // not in allowlist
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 422, "invalid severity must return 422");

    // Valid alert → 201
    let res = http
        .post(&alerts_url)
        .json(&serde_json::json!({
            "title": "Valid alert",
            "alert_type": "test",
            "severity": "warning",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 201, "valid alert must return 201");
}

// ─── Sessions Pagination ──────────────────────────────────────────────────────

/// GET /sessions with limit/offset returns correct total and page slice.
#[tokio::test]
async fn sessions_pagination_total_is_absolute_count() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    // Atomic create — register an agent and start 3 sessions.
    let (project_id, reg_body) = atomic_create_agent(
        &base,
        &http,
        workspace_id,
        serde_json::json!({
            "name": "sessions-page-agent",
            "owner_email": "page@agentum.dev",
            "purpose": "pagination test",
            "framework": "custom",
            "declared_tools": [],
            "data_classes": [],
            // WS-FIX-ATOMIC-CREATE-AUTH-MODE — anonymous session start
            // (no `user` field on POST /sessions); needs `public` to
            // clear the U01a gate.
            "auth_mode": "public",
        }),
    )
    .await;
    let agent_id = reg_body["agent_id"].as_str().unwrap();

    // Sessions start moved to project scope per WS-ROUTE-REORG-SESSIONS-A 584ae849
    let sessions_base =
        format!("{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/sessions");
    for _ in 0..3 {
        http.post(&sessions_base)
            .json(&serde_json::json!({"agent_id": agent_id}))
            .send()
            .await
            .unwrap();
    }

    // Fetch with limit=2 — page should have 2 items but total should be ≥ 3
    let res = http
        .get(format!(
            "{sessions_base}?agent_id={agent_id}&limit=2&offset=0"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let body: serde_json::Value = res.json().await.unwrap();

    let sessions = body["sessions"].as_array().unwrap();
    let total = body["total"].as_u64().unwrap();

    assert_eq!(sessions.len(), 2, "page should contain exactly 2 sessions");
    assert!(
        total >= 3,
        "total must reflect all sessions, not just the page (got {total})"
    );
    assert_eq!(body["limit"].as_u64().unwrap(), 2);
    assert_eq!(body["offset"].as_u64().unwrap(), 0);
}

// ─── QA: Vault lease listing ──────────────────────────────────────────────────

/// GET /vault/leases with agent_id filter returns all statuses (not just active).
#[tokio::test]
async fn vault_lease_list_includes_all_statuses_when_agent_filtered() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    // Atomic create — register agent.
    let (project_id, reg_body) = atomic_create_agent(
        &base,
        &http,
        workspace_id,
        serde_json::json!({
            "name": "vault-all-status-agent",
            "owner_email": "vault@agentum.dev",
            "purpose": "vault listing test",
            "framework": "custom",
            "declared_tools": [],
            "data_classes": [],
            // WS-FIX-ATOMIC-CREATE-AUTH-MODE — vault test issues a
            // lease without a session/user binding; `public` mode keeps
            // the agent reachable end-to-end through the project-scoped
            // vault routes.
            "auth_mode": "public",
        }),
    )
    .await;
    let agent_id = reg_body["agent_id"].as_str().unwrap().to_string();

    // Vault routes moved to project scope per WS-ROUTE-REORG-VAULT-A 677c42c8
    let vault_base = format!("{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/vault");

    // Store a credential so the static provider can issue a lease.
    let store = http
        .post(format!("{vault_base}/credentials"))
        .json(&serde_json::json!({
            "agent_id": agent_id,
            "service_name": "test-svc",
            "secret_value": "super-secret-token",
            "cred_type": "api_key",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(store.status(), 201, "credential store should succeed");

    // Issue a lease
    let issue = http
        .post(format!("{vault_base}/issue"))
        .json(&serde_json::json!({ "agent_id": agent_id, "service_name": "test-svc" }))
        .send()
        .await
        .unwrap();
    assert_eq!(issue.status(), 201);
    let lease_id = issue.json::<serde_json::Value>().await.unwrap()["lease_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Revoke the lease
    let revoke = http
        .delete(format!("{vault_base}/leases/{lease_id}"))
        .send()
        .await
        .unwrap();
    assert_eq!(revoke.status(), 200);

    // List leases for agent — must include the revoked lease (not just active).
    let list = http
        .get(format!("{vault_base}/leases?agent_id={agent_id}"))
        .send()
        .await
        .unwrap();
    assert_eq!(list.status(), 200);
    let body: serde_json::Value = list.json().await.unwrap();
    let leases = body["leases"].as_array().unwrap();
    assert_eq!(
        leases.len(),
        1,
        "revoked lease must appear in agent-filtered list"
    );
    assert_eq!(leases[0]["status"].as_str().unwrap(), "revoked");
}

/// GET /vault/leases (no filter) returns real total from COUNT, not just page size.
#[tokio::test]
async fn vault_lease_total_reflects_all_leases_not_just_page() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    // Atomic create — register agent.
    let (project_id, reg_body) = atomic_create_agent(
        &base,
        &http,
        workspace_id,
        serde_json::json!({
            "name": "vault-total-test-agent",
            "owner_email": "vault2@agentum.dev",
            "purpose": "vault total test",
            "framework": "custom",
            "declared_tools": [],
            "data_classes": [],
            // WS-FIX-ATOMIC-CREATE-AUTH-MODE — vault test issues a
            // lease without a session/user binding; `public` mode keeps
            // the agent reachable end-to-end through the project-scoped
            // vault routes.
            "auth_mode": "public",
        }),
    )
    .await;
    let agent_id = reg_body["agent_id"].as_str().unwrap().to_string();

    // Vault routes moved to project scope per WS-ROUTE-REORG-VAULT-A 677c42c8
    let vault_base = format!("{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/vault");

    // Store credentials then issue 3 leases.
    for svc in ["svc-a", "svc-b", "svc-c"] {
        let store = http
            .post(format!("{vault_base}/credentials"))
            .json(&serde_json::json!({
                "agent_id": agent_id,
                "service_name": svc,
                "secret_value": format!("secret-for-{svc}"),
                "cred_type": "api_key",
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(store.status(), 201);

        let r = http
            .post(format!("{vault_base}/issue"))
            .json(&serde_json::json!({ "agent_id": agent_id, "service_name": svc }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 201);
    }

    // Fetch with limit=1 — total must still be ≥ 3
    let list = http
        .get(format!("{vault_base}/leases?limit=1"))
        .send()
        .await
        .unwrap();
    assert_eq!(list.status(), 200);
    let body: serde_json::Value = list.json().await.unwrap();
    let total = body["total"].as_u64().unwrap();
    let leases = body["leases"].as_array().unwrap();
    assert_eq!(leases.len(), 1, "should return only 1 lease (limit=1)");
    assert!(
        total >= 3,
        "total should reflect all leases in DB (got {total})"
    );
}

// ─── QA: Audit prune guard ────────────────────────────────────────────────────

/// POST /audit/prune?days=0 must be rejected (minimum 7 days).
#[tokio::test]
async fn audit_prune_rejects_zero_days() {
    // WS-FIX-FINAL-4-TESTS — WS-ROUTE-REORG-AUDIT-A (commit d52945cd)
    // moved `POST /audit/prune` under
    // `/workspaces/{ws}/projects/{p}/audit/prune` gated by
    // `ProjectAuditWrite`. The flat `/api/v1/audit/prune` is gone.
    let pool = setup_db().await;
    let (workspace_id, project_id) =
        agentum_integration_tests::rbac_seeding::seed_workspace_project_for_admin(
            &pool,
            "test@agentum.dev",
            None,
        )
        .await
        .expect("seed workspace+project");
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    let prune_url =
        format!("{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/audit/prune");

    let res = http
        .post(format!("{prune_url}?days=0"))
        .send()
        .await
        .unwrap();
    // days < 7 should return 422 (AgentumError::Config maps to UNPROCESSABLE_ENTITY)
    assert_eq!(res.status(), 422, "days=0 should be rejected");

    let res6 = http
        .post(format!("{prune_url}?days=6"))
        .send()
        .await
        .unwrap();
    assert_eq!(res6.status(), 422, "days=6 should be rejected");

    // days=7 must be accepted
    let res7 = http
        .post(format!("{prune_url}?days=7"))
        .send()
        .await
        .unwrap();
    assert_eq!(res7.status(), 200, "days=7 should succeed");
}

// ─── P4.2: Webapp-agent end-to-end ────────────────────────────────────────────

/// End-to-end proof of the confirmed webapp-agent scenario:
///   - Register an agent with the `default_observe` starter profile.
///   - Upload a path-gated Cedar policy that keys on `context.user.email`.
///   - Simulate alice (permitted email + matching path) → Allow.
///   - Simulate bob (different email)                  → Deny.
///   - Simulate alice's DELETE on the same path        → Deny (no permit
///     for http.delete).
///   - End the alice session cleanly.
///
/// Mirrors `examples/webapp-agent/`. See `SDK_E2E_DESIGN_DECISIONS.md` §D4
/// and `docs/CEDAR_POLICY_GUIDE.md` for the contracts this test pins.
#[tokio::test]
async fn webapp_agent_e2e() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool.clone()).await;
    let (base, _shutdown) = start_server(state.clone()).await;
    let http = admin_client();

    // 1. Atomic create — register the agent with an empty starter policy
    //    set. The path-gated permit loaded in step 2 is the SOLE policy
    //    governing this agent. Using `default_observe` (a blanket permit)
    //    here would shadow the path-gating because Cedar evaluates
    //    permits as OR — Bob would always match the blanket permit and
    //    the test's path/user gating would never fire.
    let (project_id, reg_body) = atomic_create_agent(
        &base,
        &http,
        workspace_id,
        serde_json::json!({
            "name": "webapp-orders-agent",
            "owner_email": "team@example.com",
            "purpose": "read customer orders on behalf of signed-in users",
            "framework": "agentum-ts-sdk",
            "declared_tools": [],
            "data_classes": [],
            "policy_profile": "empty",
        }),
    )
    .await;
    let agent_id = reg_body["agent_id"].as_str().unwrap().to_string();

    // 2. Upload the path-gated + user-gated Cedar policy.
    //    Canonical contract: action="http.get", resource=<host>,
    //    context.path like "/orders*", context.user.email == "alice@example.com".
    let policy_src = format!(
        r#"permit(
             principal == Agentum::Agent::"{agent_id}",
             action    == Agentum::Action::"http.get",
             resource  == Agentum::Resource::"api.example.com"
           ) when {{
             context has user &&
             context.user.email == "alice@example.com" &&
             context.path like "/orders*"
           }};"#
    );
    let load_resp = http
        .post(format!("{base}/api/v1/policies/load"))
        .json(&serde_json::json!({ "policy": policy_src }))
        .send()
        .await
        .unwrap();
    assert_eq!(load_resp.status(), 200, "policy load must succeed");

    // 3. Alice — permitted: email matches, path matches, action matches.
    let alice_get = http
        .post(format!("{base}/api/v1/policies/simulate"))
        .json(&serde_json::json!({
            "agent_id":  agent_id,
            "action":    "http.get",
            "resource":  "api.example.com",
            "context":   { "path": "/orders/1" },
            "user":      { "id": "u_alice", "email": "alice@example.com", "trust": "trusted" },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(alice_get.status(), 200);
    let alice_body: serde_json::Value = alice_get.json().await.unwrap();
    assert_eq!(
        alice_body["outcome"].as_str().unwrap(),
        "Allow",
        "alice GET /orders/1 should be permitted; body={alice_body}"
    );

    // 4. Bob — denied: email does not match the permit's when-clause.
    let bob_get = http
        .post(format!("{base}/api/v1/policies/simulate"))
        .json(&serde_json::json!({
            "agent_id":  agent_id,
            "action":    "http.get",
            "resource":  "api.example.com",
            "context":   { "path": "/orders/1" },
            "user":      { "id": "u_bob", "email": "bob@example.com", "trust": "trusted" },
        }))
        .send()
        .await
        .unwrap();
    let bob_body: serde_json::Value = bob_get.json().await.unwrap();
    assert_eq!(
        bob_body["outcome"].as_str().unwrap(),
        "Deny",
        "bob GET /orders/1 should fall through to default deny; body={bob_body}"
    );

    // 5. Alice DELETE — denied: no permit covers http.delete.
    let alice_delete = http
        .post(format!("{base}/api/v1/policies/simulate"))
        .json(&serde_json::json!({
            "agent_id":  agent_id,
            "action":    "http.delete",
            "resource":  "api.example.com",
            "context":   { "path": "/orders/1" },
            "user":      { "id": "u_alice", "email": "alice@example.com", "trust": "trusted" },
        }))
        .send()
        .await
        .unwrap();
    let del_body: serde_json::Value = alice_delete.json().await.unwrap();
    assert_eq!(
        del_body["outcome"].as_str().unwrap(),
        "Deny",
        "alice DELETE must deny — no permit for http.delete; body={del_body}"
    );

    // 6. Start a real session bound to alice (trusted mode) and assert it
    //    ends cleanly. Exercises the full session-user binding path, not
    //    just simulate. WS-ROUTE-REORG-SESSIONS-A moved the operator
    //    session-start path under `/workspaces/:ws/projects/:p/sessions`.
    let sess_resp = http
        .post(format!(
            "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/sessions"
        ))
        .json(&serde_json::json!({
            "agent_id": agent_id,
            "user":     { "id": "u_alice", "email": "alice@example.com" },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sess_resp.status(), 201, "session start must succeed");
    let sess_body: serde_json::Value = sess_resp.json().await.unwrap();
    let session_id = sess_body["session_id"].as_str().unwrap().to_string();
    assert!(
        !sess_body["jwt"].as_str().unwrap().is_empty(),
        "session mint must include a JWT"
    );

    // `POST /sessions/:id/end` stays flat per WS-ROUTE-REORG-SESSIONS-A —
    // it's a permanent SDK ABI carve-out (see `flat_sdk_router()` and
    // `sdk/typescript/src/client.ts:845`).
    let end_resp = http
        .post(format!("{base}/api/v1/sessions/{session_id}/end"))
        .send()
        .await
        .unwrap();
    assert!(
        end_resp.status().is_success(),
        "session end must succeed, got {}",
        end_resp.status()
    );
}

/// Verified-mode note: a full IdP stand-up (RSA keypair + mock JWKS +
/// issuer + audience config) is covered end-to-end by
/// `agentum-identity/src/user_auth.rs` unit tests (7 cases as of P3.1:
/// good sig / bad sig / expired / wrong aud / wrong iss / missing kid /
/// unknown kid). Reproducing that glue here would duplicate coverage
/// without adding signal, so the integration-test surface stays on
/// trusted mode where the end-to-end wire contract is load-bearing.
#[tokio::test]
#[ignore = "covered by agentum-identity::user_auth unit tests; retained as a breadcrumb"]
async fn webapp_agent_e2e_verified_mode_placeholder() {
    // Intentionally empty. See doc-comment above.
}

/// B2: Suspending an agent must revoke its active session JWTs immediately.
/// Pre-fix this was a no-op — a suspended agent kept authenticating until
/// natural JWT expiry. After B2, the very next request with the same JWT
/// must be rejected by the JWT verifier (blocklist hit).
///
/// We use `/api/v1/audit/ingest` as the JWT-authenticated probe because it
/// runs `state.verifier.verify(token)` on the agent's session JWT and is
/// otherwise side-effect-free for the assertion. The handler maps the
/// underlying `TokenRevoked` to `PermissionDenied` (403); we accept either
/// 401 or 403 to keep the assertion robust against that internal mapping.
#[tokio::test]
async fn suspend_revokes_active_jwts() {
    let pool = setup_db().await;
    let workspace_id = seed_ws(&pool).await;
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;
    let http = admin_client();

    // 1. Atomic create — register an agent. The create endpoint mints a
    //    session JWT and starts a session row, which is what
    //    `revoke_all_for_agent` keys off.
    let (project_id, reg_body) = atomic_create_agent(
        &base,
        &http,
        workspace_id,
        serde_json::json!({
            "name": "b2-revoke-test-agent",
            "owner_email": "b2@agentum.dev",
            "purpose": "B2 suspend revokes JWTs",
            "framework": "custom",
            "declared_tools": [],
            "data_classes": [],
        }),
    )
    .await;
    let agent_id = reg_body["agent_id"].as_str().unwrap().to_string();
    let jwt = reg_body["credential"]["session_jwt"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(!jwt.is_empty(), "registration must mint a session JWT");

    // 2. Sanity check — JWT is accepted before suspend. The endpoint may
    //    reject for unrelated reasons (rate-limit, schema validation), so
    //    we only assert it is NOT a 401/403 auth rejection.
    let probe_body = serde_json::json!({
        "session_id": "sess-b2-pre",
        "event_type": "tool_call",
        "detail": {},
    });
    let pre = http
        .post(format!("{base}/api/v1/audit/ingest"))
        .header("authorization", format!("Bearer {jwt}"))
        .json(&probe_body)
        .send()
        .await
        .unwrap();
    let pre_status = pre.status().as_u16();
    assert!(
        pre_status != 401 && pre_status != 403,
        "pre-suspend probe must not be auth-rejected; got {pre_status}",
    );

    // 3. Suspend the agent. Response must report ≥1 session revoked.
    let suspend = http
        .post(format!(
            "{base}/api/v1/workspaces/{workspace_id}/projects/{project_id}/agents/{agent_id}/suspend"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(suspend.status(), 200);
    let s_body: serde_json::Value = suspend.json().await.unwrap();
    assert_eq!(s_body["status"].as_str().unwrap(), "suspended");
    let revoked = s_body["sessions_revoked"].as_u64().unwrap_or(0);
    assert!(
        revoked >= 1,
        "suspend must revoke ≥1 active JWT (B2); got sessions_revoked={revoked}",
    );

    // 4. Replaying with the same JWT must now be rejected by the verifier.
    //    `audit_ingest` collapses TokenRevoked → PermissionDenied (403); the
    //    upstream verifier surfaces TokenRevoked. Either status is acceptable.
    let post = http
        .post(format!("{base}/api/v1/audit/ingest"))
        .header("authorization", format!("Bearer {jwt}"))
        .json(&serde_json::json!({
            "session_id": "sess-b2-post",
            "event_type": "tool_call",
            "detail": {},
        }))
        .send()
        .await
        .unwrap();
    let post_status = post.status().as_u16();
    assert!(
        post_status == 401 || post_status == 403,
        "post-suspend replay must be 401/403 (revoked); got {post_status}",
    );
}

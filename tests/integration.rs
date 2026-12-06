/// End-to-end integration tests for Agentum.
/// Spins up the full API server in-process, exercises all 5 pillars.
use std::sync::Arc;
use std::time::Instant;

use agentum_api::{build_router, AppState};
use agentum_audit::AuditStore;
use agentum_authz::CapabilityTokenIssuer;
use agentum_core::config::AgentumConfig;
use agentum_identity::CredentialEncryptor;

// ─── Helpers ──────────────────────────────────────────────────────────────────

async fn setup_db() -> sqlx::AnyPool {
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

    for sql in [
        "CREATE TABLE IF NOT EXISTS agents (agent_id TEXT PRIMARY KEY, name TEXT NOT NULL, owner_email TEXT NOT NULL, purpose TEXT NOT NULL DEFAULT '', framework TEXT NOT NULL DEFAULT 'custom', declared_tools TEXT NOT NULL DEFAULT '[]', data_classes TEXT NOT NULL DEFAULT '[]', trust_level TEXT NOT NULL DEFAULT 'medium', status TEXT NOT NULL DEFAULT 'active', version INTEGER NOT NULL DEFAULT 1, public_key_pem TEXT NOT NULL, private_key_enc TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, last_active TEXT)",
        "CREATE TABLE IF NOT EXISTS revocation_blocklist (jti TEXT PRIMARY KEY, revoked_at TEXT, reason TEXT)",
        "CREATE TABLE IF NOT EXISTS sessions (session_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, jwt_jti TEXT NOT NULL, source_ip TEXT, started_at TEXT NOT NULL, ended_at TEXT, status TEXT NOT NULL DEFAULT 'active')",
        "CREATE TABLE IF NOT EXISTS audit_events (event_id TEXT PRIMARY KEY, event_type TEXT NOT NULL, ts TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, agent_id TEXT, session_id TEXT, actor TEXT, tool TEXT, resource TEXT, outcome TEXT, rule_id TEXT, risk_score REAL DEFAULT 0.0, detail TEXT DEFAULT '{}', user_id TEXT, user_email TEXT, user_trust TEXT, resource_id TEXT)",
        "CREATE TABLE IF NOT EXISTS shadow_agents (shadow_id TEXT PRIMARY KEY, source_ip TEXT, detected_framework TEXT, endpoint TEXT, first_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, last_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, request_count INTEGER DEFAULT 1, promoted INTEGER DEFAULT 0)",
        "CREATE TABLE IF NOT EXISTS alerts (alert_id TEXT PRIMARY KEY, ts TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, agent_id TEXT, alert_type TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL, detail TEXT DEFAULT '{}', acked INTEGER DEFAULT 0, acked_by TEXT, acked_at TEXT)",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    pool
}

async fn build_test_state(pool: sqlx::AnyPool) -> Arc<AppState> {
    let (_, enc_hex) = CredentialEncryptor::generate();
    let (_, cap_hex) = CredentialEncryptor::generate();

    let cfg = AgentumConfig {
        encryption_key_hex: enc_hex,
        capability_secret_hex: cap_hex[..64].to_string(),
        policies_dir: std::path::PathBuf::from("/nonexistent"),
        hitl_timeout_seconds: 5,
        access_review_days: 90,
        ..AgentumConfig::default()
    };

    Arc::new(AppState::from_config(&cfg, pool).await.unwrap())
}

/// Spin up the Axum server on a random port. Returns base URL + shutdown handle.
async fn start_server(
    state: Arc<AppState>,
) -> (String, tokio::sync::oneshot::Sender<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let app = build_router(state);
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

    tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async { let _ = shutdown_rx.await; })
            .await
            .unwrap();
    });

    // Brief pause for the server to bind
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;

    (base_url, shutdown_tx)
}

// ─── Integration Tests ────────────────────────────────────────────────────────

/// Full happy-path flow: register → session → capability → policy → audit → kill
#[tokio::test]
async fn happy_path_full_flow() {
    let pool = setup_db().await;
    let state = build_test_state(pool.clone()).await;
    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();

    // 1. Register agent
    let reg = http
        .post(format!("{base}/agents"))
        .json(&serde_json::json!({
            "name": "integration-test-agent",
            "owner_email": "ci@agentum.dev",
            "purpose": "e2e testing",
            "framework": "custom",
            "declared_tools": ["stripe.charges.read"],
            "data_classes": [],
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(reg.status(), 201);
    let reg_body: serde_json::Value = reg.json().await.unwrap();
    let agent_id = reg_body["agent_id"].as_str().unwrap().to_string();
    let jwt = reg_body["session_jwt"].as_str().unwrap().to_string();
    assert!(!agent_id.is_empty());
    assert!(!jwt.is_empty());

    // 2. Get agent — verify Active status
    let agent_resp = http
        .get(format!("{base}/agents/{agent_id}"))
        .send()
        .await
        .unwrap();
    assert_eq!(agent_resp.status(), 200);
    let agent: serde_json::Value = agent_resp.json().await.unwrap();
    assert_eq!(agent["status"].as_str().unwrap(), "active");

    // 3. Issue capability token
    let cap_resp = http
        .post(format!("{base}/capabilities/issue"))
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
        .post(format!("{base}/capabilities/verify"))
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
        .post(format!("{base}/policies/simulate"))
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
    assert_eq!(sim_body["outcome"].as_str().unwrap(), "deny");

    // 6. Load a permit policy inline, then re-simulate
    let load_resp = http
        .post(format!("{base}/policies/load"))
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
        .post(format!("{base}/policies/simulate"))
        .json(&serde_json::json!({
            "agent_id": agent_id,
            "action": "tool:stripe.charges.read",
            "resource": "stripe-api",
        }))
        .send()
        .await
        .unwrap();
    let sim2_body: serde_json::Value = sim2_resp.json().await.unwrap();
    assert_eq!(sim2_body["outcome"].as_str().unwrap(), "allow");

    // 7. Kill switch
    let kill_resp = http
        .post(format!("{base}/agents/{agent_id}/kill"))
        .send()
        .await
        .unwrap();
    assert_eq!(kill_resp.status(), 200);
    let kill_body: serde_json::Value = kill_resp.json().await.unwrap();
    assert!(kill_body["quarantined"].as_bool().unwrap());

    // 8. Verify agent is now Quarantined
    let after_kill = http
        .get(format!("{base}/agents/{agent_id}"))
        .send()
        .await
        .unwrap();
    let after_kill_body: serde_json::Value = after_kill.json().await.unwrap();
    assert_eq!(after_kill_body["status"].as_str().unwrap(), "quarantined");

    // 9. Query audit log — wait for flush
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let audit_resp = http
        .get(format!("{base}/audit?agent_id={agent_id}&limit=50"))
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
        types.iter().any(|t| *t == "emergency_revocation"),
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
    let state = build_test_state(pool).await;
    let (base, _shutdown) = start_server(state).await;

    let resp = reqwest::get(format!(
        "{base}/agents/00000000-0000-0000-0000-000000000000"
    ))
    .await
    .unwrap();
    assert_eq!(resp.status(), 404);
}

// ─── Performance Assertions ───────────────────────────────────────────────────

#[tokio::test]
async fn cedar_policy_eval_under_1ms_p99() {
    use agentum_authz::{AuthzRequest, PolicyEngine};
    use std::path::PathBuf;

    let engine = PolicyEngine::new(&PathBuf::from("/nonexistent")).unwrap();

    // Empty policy set → deny. Measure 200 iterations.
    let mut durations = Vec::with_capacity(200);
    for _ in 0..200 {
        let start = Instant::now();
        engine
            .evaluate(&AuthzRequest {
                agent_id: "test-agent",
                action: "tool:read",
                resource: "api",
                context: serde_json::json!({}),
            })
            .await;
        durations.push(start.elapsed());
    }

    durations.sort();
    let p99 = durations[durations.len() * 99 / 100];
    println!("Cedar p99 latency: {:?}", p99);
    assert!(
        p99.as_millis() < 1,
        "Cedar p99 {p99:?} exceeds 1ms target"
    );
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

    let bl = RevocationBlocklist::load_from_db(pool.clone()).await.unwrap();

    // Seed 10,000 revocations directly into memory via revoke()
    for i in 0..10_000usize {
        bl.revoke(&format!("jti-{i:05}"), "perf-test").await.unwrap();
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
    use agentum_core::models::agent::{AgentStatus, RegisterAgentRequest};
    use agentum_identity::{AgentRegistry, CredentialEncryptor};
    use agentum_lifecycle::KillSwitch;

    let pool = setup_db().await;
    let (encryptor, _) = CredentialEncryptor::generate();
    let registry = Arc::new(AgentRegistry::new(pool.clone(), encryptor));

    let (agent, _) = registry
        .register(RegisterAgentRequest {
            name: "kill-perf-agent".to_string(),
            owner_email: "perf@example.com".to_string(),
            purpose: "kill timing test".to_string(),
            framework: "custom".to_string(),
            declared_tools: vec![],
            data_classes: vec![],
            trust_level: None,
            policy_profile: None,
        })
        .await
        .unwrap();
    // agent is already Active after register()

    let blocklist = Arc::new(RevocationBlocklist::load_from_db(pool.clone()).await.unwrap());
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

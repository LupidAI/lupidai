//! WS-V2-02 — atomic create-project + agent + addon-recommendation seeds.
//!
//! `POST /workspaces/{ws}/projects` now mints the agent in the SAME
//! transaction that inserts the project row. Orphan projects (no agent) are
//! unrepresentable (mig 132 + this handler). These tests prove:
//!
//!   1. happy path: create returns 200/201 with `project.agent_id ==
//!      agent.agent_id`; the DB has exactly 1 project AND 1 agent; the agent
//!      row carries a non-empty `private_key_enc` (proves the keypair +
//!      AES-GCM-AAD encryption path ran, NOT a bare inline INSERT); and the
//!      returned `credential.session_jwt` verifies against the agent's
//!      public key.
//!   2. rollback: a Strict-mode `max_agents` quota breach makes the agent
//!      insert path fail → the whole create is rejected (>= 400) and ZERO
//!      project rows AND ZERO agent rows are committed for that tenant.
//!   3. onboard-after-atomic-create: `/onboard-agent` on a freshly-created
//!      project 409s (the project already has an agent) — the edit-only
//!      outcome that supersedes WS-08's CAS double-assignment test.
//!
//! Harness mirrors `tests/ws08_projects_http.rs` / `tests/ws17_tier_quotas_http.rs`
//! — an isolated `test_<uuid>` schema with the full workspace migration set,
//! `max_connections=1` so the session-level `SET search_path` holds, and a
//! gated `#[ignore]` so `make test-unit` is unaffected (runs under
//! `make test-integration` against the live stack).

use std::sync::Arc;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;
use agentum_core::QuotaEnforcementMode;
use agentum_identity::CredentialEncryptor;
use serde_json::Value as JsonValue;
use uuid::Uuid;

// ─── Harness ──────────────────────────────────────────────────────────────────

const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";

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

struct TestPoolCtx {
    pool: sqlx::AnyPool,
    #[allow(dead_code)]
    schema: String,
    database_url: String,
}

async fn build_test_pool() -> TestPoolCtx {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("error")),
        )
        .with_test_writer()
        .try_init();
    sqlx::any::install_default_drivers();
    let db_url = std::env::var("TEST_DATABASE_URL")
        .or_else(|_| std::env::var("AGENTUM_PG_TEST_URL"))
        .unwrap_or_else(|_| "postgres://agentum:agentum_secret@localhost:5432/agentum".to_string());
    // max_connections=1 is load-bearing: the session-level `SET search_path`
    // below must hold for the migrations and every subsequent query.
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect(&db_url)
        .await
        .expect("connect TEST_DATABASE_URL");
    let schema = format!("test_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
        .execute(&pool)
        .await
        .expect("create test schema");
    sqlx::query(&format!("SET search_path TO \"{schema}\", public"))
        .execute(&pool)
        .await
        .expect("set search_path");
    sqlx::migrate!("../../migrations")
        .run(&pool)
        .await
        .expect("run workspace migrations against test schema");
    let database_url = format!("{db_url}?options=-c%20search_path%3D{}%2Cpublic", schema);
    TestPoolCtx {
        pool,
        schema,
        database_url,
    }
}

async fn build_test_state_with_mode(ctx: TestPoolCtx, mode: QuotaEnforcementMode) -> Arc<AppState> {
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
        database_url: ctx.database_url.clone(),
        quota_enforcement_mode: mode,
        ..AgentumConfig::default()
    };
    Arc::new(
        AppState::from_config(&cfg, ctx.pool)
            .await
            .expect("AppState builds against the test stack"),
    )
}

async fn start_server(state: Arc<AppState>) -> (String, tokio::sync::oneshot::Sender<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind random port");
    let addr = listener.local_addr().expect("local_addr");
    let base_url = format!("http://{addr}");
    let app = build_router(state);
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    (base_url, shutdown_tx)
}

async fn seed_operator(state: &AppState, tenant_id: &str, email: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let _ = sqlx::query(
        "INSERT INTO operators (operator_id, tenant_id, email, password_hash, full_name, role, \
            is_active, created_by, created_at, updated_at) \
         VALUES ($1, $2, $3, '$2b$10$placeholder', 'WS-V2-02 Test', 'admin', 1, 'test', $4, $4) \
         ON CONFLICT (operator_id) DO NOTHING",
    )
    .bind(format!(
        "usr_test_{}",
        &email[..email.find('@').unwrap_or(email.len())]
    ))
    .bind(tenant_id)
    .bind(email)
    .bind(now)
    .execute(&state.pool)
    .await;
}

async fn seed_workspace_owner_grant(
    state: &AppState,
    tenant_id: &str,
    operator_email: &str,
    workspace_id: Uuid,
) {
    sqlx::query(
        "INSERT INTO role_grants (grant_id, tenant_id, grantee_kind, grantee_id, role, \
            scope_kind, scope_id, granted_by_email, granted_at) \
         VALUES ($1::uuid, $2, 'operator', $3, 'WorkspaceOwner', \
                 'workspace', $4, $3, NOW())",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(tenant_id)
    .bind(operator_email)
    .bind(workspace_id.to_string())
    .execute(&state.pool)
    .await
    .expect("seed WorkspaceOwner role_grant");
}

struct SeededScope {
    tenant_id: String,
    workspace_id: Uuid,
}

async fn seed_scope_on_tier(state: &AppState, tier: &str) -> SeededScope {
    let tenant_id = Uuid::new_v4().to_string();
    let workspace_id = Uuid::new_v4();
    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, $3)")
        .bind(&tenant_id)
        .bind(format!("wsv202-{tier}-{}", &tenant_id[..8]))
        .bind(tier)
        .execute(&state.pool)
        .await
        .expect("insert tenant");
    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1::uuid, $2, $3, $4, 'wsv202@example.com')",
    )
    .bind(workspace_id.to_string())
    .bind(&tenant_id)
    .bind(format!("ws-{}", &tenant_id[..8]))
    .bind(format!("ws-{}", &tenant_id[..8]))
    .execute(&state.pool)
    .await
    .expect("insert workspace");
    SeededScope {
        tenant_id,
        workspace_id,
    }
}

async fn count_projects(state: &AppState, tenant_id: &str) -> i64 {
    sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM projects WHERE tenant_id = $1")
        .bind(tenant_id)
        .fetch_one(&state.pool)
        .await
        .expect("count projects")
}

async fn count_agents(state: &AppState, tenant_id: &str) -> i64 {
    sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM agents WHERE tenant_id = $1")
        .bind(tenant_id)
        .fetch_one(&state.pool)
        .await
        .expect("count agents")
}

// ─── Tests ──────────────────────────────────────────────────────────────────

/// #1 — Happy path. POST with an `agent` payload creates the project AND the
/// agent atomically. The response carries a matching `agent_id`, the DB has
/// exactly one project + one agent, the agent row's `private_key_enc` is
/// non-empty (proving the keypair/encryption path ran), and the returned
/// `session_jwt` verifies against the agent's public key.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn atomic_create_mints_agent_with_keypair_and_credential() {
    let ctx = build_test_pool().await;
    let state = build_test_state_with_mode(ctx, QuotaEnforcementMode::Advisory).await;
    // Enterprise → unlimited agent quota, so this path never hits a gate.
    let scope = seed_scope_on_tier(&state, "enterprise").await;
    let email = "owner@wsv202.example";
    seed_operator(&state, &scope.tenant_id, email).await;
    seed_workspace_owner_grant(&state, &scope.tenant_id, email, scope.workspace_id).await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &scope.tenant_id);

    let resp = http
        .post(format!(
            "{base}/api/v1/workspaces/{}/projects",
            scope.workspace_id
        ))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(
            r#"{"name":"Atomic ICP","slug":"atomic-icp","archetype":"internal_copilot",
                "initial_addons":[],
                "agent":{"name":"atomic-agent","purpose":"unit-test","framework":"custom",
                         "declared_tools":["search"],"data_classes":[]}}"#,
        )
        .send()
        .await
        .expect("POST projects sends");
    assert!(
        resp.status().is_success(),
        "atomic create must succeed: status={} body={}",
        resp.status(),
        resp.text().await.unwrap_or_default()
    );
    let body: JsonValue = resp.json().await.expect("create response JSON");

    // `Project` is flattened at the top level; `agent` + `credential` nest.
    let project_agent_id = body
        .get("agent_id")
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("project.agent_id in response body: {body}"));
    let agent_obj = body
        .get("agent")
        .unwrap_or_else(|| panic!("agent in response body: {body}"));
    let agent_id = agent_obj
        .get("agent_id")
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("agent.agent_id in response body: {body}"));
    assert_eq!(
        project_agent_id, agent_id,
        "project.agent_id must equal agent.agent_id (1:1 link)"
    );
    let public_key_pem = agent_obj
        .get("public_key_pem")
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("agent.public_key_pem in response body: {body}"));

    // Exactly one project and one agent for this tenant.
    assert_eq!(count_projects(&state, &scope.tenant_id).await, 1);
    assert_eq!(count_agents(&state, &scope.tenant_id).await, 1);

    // The agent row's encrypted private key must be present + non-empty —
    // this is the load-bearing assertion that the keypair/encryption path ran
    // (a bare `INSERT INTO agents` that skipped the crypto would leave it blank).
    let private_key_enc: String =
        sqlx::query_scalar("SELECT private_key_enc FROM agents WHERE agent_id = $1")
            .bind(agent_id)
            .fetch_one(&state.pool)
            .await
            .expect("fetch private_key_enc");
    assert!(
        !private_key_enc.trim().is_empty(),
        "agent.private_key_enc must be non-empty (keypair + AES-GCM-AAD encryption ran)"
    );

    // The bootstrap credential must be present and verify against the agent's
    // public key (EdDSA), proving the JWT was minted from the real passport.
    let credential = body
        .get("credential")
        .unwrap_or_else(|| panic!("credential in response body: {body}"));
    let session_jwt = credential
        .get("session_jwt")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| panic!("credential.session_jwt in response body: {body}"));
    let claims = agentum_identity::AgentPassport::verify_jwt_with_pem(session_jwt, public_key_pem)
        .expect("session_jwt must verify against the agent's public key");
    assert_eq!(
        claims.agent_id, agent_id,
        "session_jwt claims.agent_id must match the new agent"
    );

    // The session row must exist (no orphaned JWT).
    let session_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sessions WHERE agent_id = $1 AND status = 'active'",
    )
    .bind(agent_id)
    .fetch_one(&state.pool)
    .await
    .expect("count active sessions");
    assert_eq!(session_count, 1, "exactly one active bootstrap session");
}

/// #2 — Rollback. In Strict mode, a `max_agents` quota breach (free tier caps
/// at 3) makes the in-tx quota gate return Err, which rolls back the whole
/// transaction. The create must fail (>= 400) AND leave ZERO new project rows
/// AND ZERO new agent rows for that tenant — proving the project + agent
/// writes are atomic.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn atomic_create_rolls_back_project_and_agent_on_quota_breach() {
    let ctx = build_test_pool().await;
    let state = build_test_state_with_mode(ctx, QuotaEnforcementMode::Strict).await;
    // Free tier → max_agents = 3.
    let scope = seed_scope_on_tier(&state, "free").await;
    let email = "owner@wsv202.example";
    seed_operator(&state, &scope.tenant_id, email).await;
    seed_workspace_owner_grant(&state, &scope.tenant_id, email, scope.workspace_id).await;

    // Pre-seed exactly `max_agents` (3) agents so the next create breaches.
    for i in 0..3 {
        sqlx::query(
            "INSERT INTO agents (agent_id, tenant_id, name, owner_email, purpose, framework, \
                declared_tools, data_classes, trust_level, status, version, public_key_pem, \
                private_key_enc, created_at, updated_at) \
             VALUES ($1::uuid, $2, $3, 'seed@wsv202.example', 'p', 'custom', '[]', '[]', \
                     'medium', 'active', 1, 'pk', 'enc', NOW(), NOW())",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(&scope.tenant_id)
        .bind(format!("seed-agent-{i}"))
        .execute(&state.pool)
        .await
        .expect("seed agent");
    }
    assert_eq!(count_agents(&state, &scope.tenant_id).await, 3);
    let projects_before = count_projects(&state, &scope.tenant_id).await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &scope.tenant_id);

    let resp = http
        .post(format!(
            "{base}/api/v1/workspaces/{}/projects",
            scope.workspace_id
        ))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(
            r#"{"name":"Over Quota","slug":"over-quota","archetype":"custom",
                "initial_addons":[],
                "agent":{"name":"over-quota-agent","purpose":"unit-test","framework":"custom"}}"#,
        )
        .send()
        .await
        .expect("POST projects sends");
    assert!(
        resp.status().as_u16() >= 400,
        "Strict-mode max_agents breach must fail the create: status={}",
        resp.status()
    );

    // The transaction must have rolled back: no new project row, and the agent
    // count is unchanged (the over-quota agent insert was never committed).
    assert_eq!(
        count_projects(&state, &scope.tenant_id).await,
        projects_before,
        "no project row may commit when the in-tx agent quota gate fails"
    );
    assert_eq!(
        count_agents(&state, &scope.tenant_id).await,
        3,
        "no agent row may commit when the quota gate fails (rollback is atomic)"
    );
    // Belt-and-braces: the rolled-back project slug must not exist.
    let slug_rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM projects WHERE slug = 'over-quota'")
            .fetch_one(&state.pool)
            .await
            .expect("count over-quota slug rows");
    assert_eq!(
        slug_rows, 0,
        "the rolled-back project slug must not persist"
    );
}

/// #3 — Onboard-after-atomic-create 409. Every project is now born with an
/// agent, so `/onboard-agent` hits its existing `agent_id IS NOT NULL` guard
/// and 409s. This supersedes the WS-08 CAS double-assignment test (which
/// relied on the now-removed orphan-project path).
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn onboard_after_atomic_create_409() {
    let ctx = build_test_pool().await;
    let state = build_test_state_with_mode(ctx, QuotaEnforcementMode::Advisory).await;
    let scope = seed_scope_on_tier(&state, "enterprise").await;
    let email = "owner@wsv202.example";
    seed_operator(&state, &scope.tenant_id, email).await;
    seed_workspace_owner_grant(&state, &scope.tenant_id, email, scope.workspace_id).await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &scope.tenant_id);

    let create = http
        .post(format!(
            "{base}/api/v1/workspaces/{}/projects",
            scope.workspace_id
        ))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(
            r#"{"name":"Onboard Guard","slug":"onboard-guard","archetype":"custom",
                "initial_addons":[],
                "agent":{"name":"onboard-guard-agent","purpose":"unit-test","framework":"custom"}}"#,
        )
        .send()
        .await
        .expect("create sends");
    assert!(
        create.status().is_success(),
        "atomic create must succeed: status={} body={}",
        create.status(),
        create.text().await.unwrap_or_default()
    );
    let body: JsonValue = create.json().await.expect("create response JSON");
    let project_id = body
        .get("project_id")
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("project_id in response body: {body}"));

    let onboard = http
        .post(format!(
            "{base}/api/v1/workspaces/{}/projects/{}/onboard-agent",
            scope.workspace_id, project_id
        ))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(r#"{"name":"late-agent","owner_email":"late@wsv202.example","purpose":"unit-test","framework":"custom","declared_tools":[],"data_classes":[]}"#)
        .send()
        .await
        .expect("onboard sends");
    assert_eq!(
        onboard.status(),
        409,
        "onboarding an already-onboarded project must 409: body={}",
        onboard.text().await.unwrap_or_default()
    );
}

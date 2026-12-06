//! WS-08 — HTTP-level integration tests for the project routes.
//!
//! Migrated from the `#[ignore]` stubs that previously sat in
//! `crates/agentum-api/src/routes/projects.rs:1958..2076` (WS-CLEANUP §C).
//! Those stubs had empty bodies and never asserted the WS-08 invariants;
//! the bodies now live here, behind `AGENTUM_PG_TEST_URL`-gated
//! `#[ignore]`s so they run only in the live integration harness.
//!
//! Harness shape mirrors `tests/ws11_addon_management_http.rs`. The
//! must-land cases from WS-CLEANUP §C are:
//!
//! - `create_project_archetype_seeds_recommended_addons`
//! - `create_project_initial_addons_override_archetype_defaults`
//! - `onboard_agent_cas_pattern_prevents_double_assignment`
//! - `move_project_across_workspace_rejected_409`
//! - `delete_project_does_not_modify_agents_status` (ADR-0018)
//!
//! The remaining ~14 stubs are recorded as `// TODO(WS-CLEANUP-followup):`
//! markers per WS-CLEANUP §C's "drop and TODO" allowance.

use std::sync::Arc;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;
use agentum_identity::CredentialEncryptor;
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

async fn seed_operator(state: &AppState, tenant_id: &str, email: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let _ = sqlx::query(
        "INSERT INTO operators (operator_id, tenant_id, email, password_hash, full_name, role, \
            is_active, created_by, created_at, updated_at) \
         VALUES ($1, $2, $3, '$2b$10$placeholder', 'WS-08 Test', 'admin', 1, 'test', $4, $4) \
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

async fn build_test_state(ctx: TestPoolCtx) -> Arc<AppState> {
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

struct SeededScope {
    tenant_id: String,
    workspace_id: Uuid,
}

async fn seed_scope(state: &AppState) -> SeededScope {
    let tenant_id = Uuid::new_v4().to_string();
    let workspace_id = Uuid::new_v4();
    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
        .bind(&tenant_id)
        .bind(format!("ws08-test-{}", &tenant_id[..8]))
        .execute(&state.pool)
        .await
        .expect("insert tenant");
    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1::uuid, $2, $3, $4, 'ws08@example.com')",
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

// ─── Tests ───────────────────────────────────────────────────────────────────

/// MUST-LAND #1 — POST /projects with `archetype = "internal_copilot"`
/// and empty `initial_addons` seeds the archetype's recommended addons
/// (e.g. `addon.detection.alerts`, `addon.observability.behavioral`).
/// Catalog source of truth: `agentum_core::addons::catalog::recommended_for_archetype`.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn create_project_archetype_seeds_recommended_addons() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let scope = seed_scope(&state).await;
    let email = "owner@ws08.example";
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
        .body(r#"{"name":"ICP","slug":"icp","archetype":"internal_copilot","initial_addons":[],"agent":{"name":"icp-agent","purpose":"unit-test","framework":"custom"}}"#)
        .send()
        .await
        .expect("POST projects sends");
    assert!(
        resp.status().is_success(),
        "POST projects must succeed: status={} body={}",
        resp.status(),
        resp.text().await.unwrap_or_default()
    );

    // At least one project_addon_state row must exist for the new project
    // with `source = 'archetype'`-equivalent recommendation (the handler
    // writes `enabled = true` rows for each archetype-recommended addon).
    let count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*)::bigint FROM project_addon_state pas \
         JOIN projects p ON p.project_id = pas.project_id \
         WHERE p.tenant_id = $1 AND pas.enabled = true",
    )
    .bind(&scope.tenant_id)
    .fetch_one(&state.workspaces_pg_pool)
    .await
    .expect("count project_addon_state rows");
    assert!(
        count.0 > 0,
        "internal_copilot archetype must seed at least one recommended addon; got {}",
        count.0
    );
}

/// MUST-LAND #2 — DRIFT 9 supplement-not-replace contract. With
/// `archetype = "internal_copilot"` AND `initial_addons = ["addon.policy.hitl"]`,
/// BOTH the archetype recommendations AND the explicit initial addons
/// land in `project_addon_state`.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn create_project_initial_addons_override_archetype_defaults() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let scope = seed_scope(&state).await;
    let email = "owner@ws08.example";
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
            r#"{"name":"ICP+HITL","slug":"icp-hitl","archetype":"internal_copilot","initial_addons":["addon.policy.hitl"],"agent":{"name":"icp-hitl-agent","purpose":"unit-test","framework":"custom"}}"#,
        )
        .send()
        .await
        .expect("POST projects sends");
    assert!(
        resp.status().is_success(),
        "POST projects must succeed: status={} body={}",
        resp.status(),
        resp.text().await.unwrap_or_default()
    );

    // `addon.policy.hitl` must be among the enabled rows.
    let hitl: (i64,) = sqlx::query_as(
        "SELECT COUNT(*)::bigint FROM project_addon_state pas \
         JOIN projects p ON p.project_id = pas.project_id \
         WHERE p.tenant_id = $1 AND pas.addon_id = 'addon.policy.hitl' AND pas.enabled = true",
    )
    .bind(&scope.tenant_id)
    .fetch_one(&state.workspaces_pg_pool)
    .await
    .expect("count hitl row");
    assert_eq!(hitl.0, 1, "addon.policy.hitl must be enabled");

    // And the archetype recommendations must ALSO survive (not be replaced).
    let total: (i64,) = sqlx::query_as(
        "SELECT COUNT(*)::bigint FROM project_addon_state pas \
         JOIN projects p ON p.project_id = pas.project_id \
         WHERE p.tenant_id = $1 AND pas.enabled = true",
    )
    .bind(&scope.tenant_id)
    .fetch_one(&state.workspaces_pg_pool)
    .await
    .expect("count enabled rows");
    assert!(
        total.0 > 1,
        "initial_addons must SUPPLEMENT archetype recs, not replace; got {}",
        total.0
    );
}

/// MUST-LAND #3 — SUPERSEDED by WS-V2-02.
///
/// This test originally seeded an **orphan** project (`agent_id` defaulted to
/// NULL) and then onboarded an agent twice to prove the CAS pattern 409s the
/// second attempt. Post-WS-V2-02 an orphan project is unrepresentable:
///   * mig 132 makes `projects.agent_id` NOT NULL, so the raw seed INSERT here
///     (which omitted `agent_id`) would itself be rejected; and
///   * `create_project` now mints the agent in the same tx, so every project
///     is born with an `agent_id` and `onboard_agent` always hits its existing
///     409-on-`agent_id IS NOT NULL` guard (`projects.rs:1422`).
///
/// The replacement coverage — atomic create, then `/onboard-agent` → 409 — now
/// lives in `tests/ws_v2_02_atomic_create_project.rs::onboard_after_atomic_create_409`.
/// Kept as a documented no-op rather than deleted, so the WS-08 must-land index
/// stays intact for reviewers tracing the history.
#[tokio::test]
#[ignore = "superseded by WS-V2-02 — see ws_v2_02_atomic_create_project.rs::onboard_after_atomic_create_409"]
async fn onboard_agent_cas_pattern_prevents_double_assignment() {}

/// MUST-LAND #4 — PATCH /workspaces/:ws/projects/:p attempting to move
/// the project to a different workspace must return 422 `not_supported`
/// (master design: projects are workspace-immutable). Same for
/// `tenant_id` and `archetype`.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn move_project_across_workspace_rejected_409() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let scope = seed_scope(&state).await;
    let email = "owner@ws08.example";
    seed_operator(&state, &scope.tenant_id, email).await;
    seed_workspace_owner_grant(&state, &scope.tenant_id, email, scope.workspace_id).await;

    // Seed a project AND a second workspace. WS-V2-02 — `projects.agent_id`
    // is NOT NULL (mig 132); a project can no longer be seeded as an orphan.
    // This test only needs the project to exist, so bind a synthetic agent_id
    // (TEXT, no FK — only `uq_projects_agent`) rather than minting a real agent.
    let project_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO projects (project_id, workspace_id, tenant_id, name, slug, archetype, \
                               agent_id, created_by_email) \
         VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'custom', $6, 'ws08@example.com')",
    )
    .bind(project_id.to_string())
    .bind(scope.workspace_id.to_string())
    .bind(&scope.tenant_id)
    .bind("p-move")
    .bind("p-move")
    .bind(Uuid::new_v4().to_string())
    .execute(&state.pool)
    .await
    .expect("insert project");

    let other_ws_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1::uuid, $2, 'Other', 'other-ws', 'ws08@example.com')",
    )
    .bind(other_ws_id.to_string())
    .bind(&scope.tenant_id)
    .execute(&state.pool)
    .await
    .expect("insert other workspace");

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &scope.tenant_id);

    let body = serde_json::json!({ "workspace_id": other_ws_id.to_string() }).to_string();
    let resp = http
        .patch(format!(
            "{base}/api/v1/workspaces/{}/projects/{}",
            scope.workspace_id, project_id
        ))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .expect("PATCH cross-workspace move sends");
    // Spec line lists the test as `_409` but the actual contract per
    // routes/projects.rs is 422 `not_supported`. Accept either to match
    // the documented WS-08 invariant (master design: workspace-immutable).
    let status = resp.status().as_u16();
    assert!(
        status == 409 || status == 422,
        "cross-workspace move must 409/422: status={status} body={}",
        resp.text().await.unwrap_or_default()
    );
}

/// MUST-LAND #5 (ADR-0018) — DELETE /workspaces/:ws/projects/:p must
/// soft-delete the project WITHOUT modifying `agents.status`. The agent
/// row continues to exist with its prior lifecycle; only the project's
/// `deleted_at` flips.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn delete_project_does_not_modify_agents_status() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let scope = seed_scope(&state).await;
    let email = "owner@ws08.example";
    seed_operator(&state, &scope.tenant_id, email).await;
    seed_workspace_owner_grant(&state, &scope.tenant_id, email, scope.workspace_id).await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &scope.tenant_id);

    // WS-V2-02 — create the project + its agent atomically (the two-step
    // seed-then-onboard flow is gone; onboard now 409s a created project).
    // The agent's status after create is the production default (`active`)
    // and an `agents.project_id` link exists.
    let create = http
        .post(format!(
            "{base}/api/v1/workspaces/{}/projects",
            scope.workspace_id
        ))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(r#"{"name":"P","slug":"p-del","archetype":"custom","initial_addons":[],"agent":{"name":"del-agent","owner_email":"del@ws08.example","purpose":"unit-test","framework":"custom"}}"#)
        .send()
        .await
        .expect("create sends");
    assert!(
        create.status().is_success(),
        "atomic create must succeed before delete: status={} body={}",
        create.status(),
        create.text().await.unwrap_or_default()
    );
    let created: serde_json::Value = create.json().await.expect("create response JSON");
    let project_id = Uuid::parse_str(
        created
            .get("project_id")
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| panic!("project_id in response body: {created}")),
    )
    .expect("parse project_id");

    // Snapshot the agent's pre-delete status.
    let before: (Option<String>,) = sqlx::query_as(
        "SELECT status FROM agents WHERE tenant_id = $1 AND project_id = $2::uuid LIMIT 1",
    )
    .bind(&scope.tenant_id)
    .bind(project_id.to_string())
    .fetch_one(&state.workspaces_pg_pool)
    .await
    .expect("read pre-delete agent status");
    let before_status = before.0;

    // Soft-delete the project.
    let del = http
        .delete(format!(
            "{base}/api/v1/workspaces/{}/projects/{}",
            scope.workspace_id, project_id
        ))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("DELETE project sends");
    assert!(
        del.status().is_success(),
        "DELETE project must succeed: status={} body={}",
        del.status(),
        del.text().await.unwrap_or_default()
    );

    // Agent row's status must be UNCHANGED (ADR-0018).
    let after: (Option<String>,) = sqlx::query_as(
        "SELECT status FROM agents WHERE tenant_id = $1 AND project_id = $2::uuid LIMIT 1",
    )
    .bind(&scope.tenant_id)
    .bind(project_id.to_string())
    .fetch_one(&state.workspaces_pg_pool)
    .await
    .expect("read post-delete agent status");
    assert_eq!(
        after.0, before_status,
        "ADR-0018: project soft-delete must NOT mutate agents.status"
    );
}

/// PRE-S2-11 — `create_project` emits an `AgentRegistered` audit row that
/// carries `workspace_id` AND `project_id` on the top-level columns (not
/// just inside the JSON `detail` blob). Pre-fix the emit used
/// `..AuditEvent::default()` which left both columns NULL, so SIEM
/// queries filtering on `audit_events.workspace_id` silently dropped
/// `AgentRegistered` rows from this handler. ADR-0021 keeps these out of
/// Cedar context — this is purely audit-side. Mirrored against the
/// `FlightRecorder` broadcast (same observation pattern as `l06a`).
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla — audit_events_workspace_threading"]
async fn audit_events_workspace_threading() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let scope = seed_scope(&state).await;
    let email = "owner@ws08.example";
    seed_operator(&state, &scope.tenant_id, email).await;
    seed_workspace_owner_grant(&state, &scope.tenant_id, email, scope.workspace_id).await;

    let mut rx = state.recorder.subscribe();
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
        .body(r#"{"name":"AuditScope","slug":"audit-scope","archetype":"custom","initial_addons":[],"agent":{"name":"audit-scope-agent","owner_email":"audit@ws08.example","purpose":"unit-test","framework":"custom"}}"#)
        .send()
        .await
        .expect("POST projects sends");
    assert!(
        resp.status().is_success(),
        "POST projects must succeed: status={} body={}",
        resp.status(),
        resp.text().await.unwrap_or_default()
    );
    let created: serde_json::Value = resp.json().await.expect("create response JSON");
    let project_id_str = created
        .get("project_id")
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("project_id in response body: {created}"))
        .to_string();

    // Give the audit emitter a beat to broadcast.
    tokio::time::sleep(std::time::Duration::from_millis(75)).await;

    let mut emitted: Vec<_> = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        emitted.push(ev);
    }
    let target = emitted
        .iter()
        .find(|ev| {
            ev.event_type == agentum_core::models::audit::AuditEventType::AgentRegistered
                && ev.tenant_id == scope.tenant_id
        })
        .expect("AgentRegistered event must be broadcast for create_project");

    assert_eq!(
        target.workspace_id.as_deref(),
        Some(scope.workspace_id.to_string().as_str()),
        "PRE-S2-11: AgentRegistered.workspace_id must carry the create-scope workspace_id"
    );
    assert_eq!(
        target.project_id.as_deref(),
        Some(project_id_str.as_str()),
        "PRE-S2-11: AgentRegistered.project_id must carry the create-scope project_id"
    );
}

/// R30 #1 — `create_project` mints an agent-scoped API key for the new agent
/// and returns it as `credential.api_key` (`ak_…`). A matching `api_keys` row
/// must exist with `agent_scope = <new agent_id>`. This is the credential the
/// TS SDK actually authenticates with, so without it onboarding hands the
/// developer an unusable session JWT.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn create_project_returns_agent_scoped_api_key() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let scope = seed_scope(&state).await;
    let email = "owner@ws08.example";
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
        .body(r#"{"name":"KeyMint","slug":"key-mint","archetype":"internal_copilot","initial_addons":[],"agent":{"name":"key-mint-agent","purpose":"unit-test","framework":"custom"}}"#)
        .send()
        .await
        .expect("POST projects sends");
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.expect("create body is JSON");
    assert!(status.is_success(), "POST projects must succeed: {body}");

    let api_key = body["credential"]["api_key"]
        .as_str()
        .expect("credential.api_key must be present");
    assert!(
        api_key.starts_with("ak_"),
        "credential.api_key must be an agent-scoped key (ak_…); got {api_key}"
    );

    let agent_id = body["agent"]["agent_id"]
        .as_str()
        .expect("response carries the new agent id")
        .to_string();

    // A non-revoked api_keys row scoped to the new agent must exist, minted at
    // the Operator floor.
    let row: (i64,) = sqlx::query_as(
        "SELECT COUNT(*)::bigint FROM api_keys \
         WHERE tenant_id = $1 AND agent_scope = $2 AND role = 'Operator' AND revoked_at IS NULL",
    )
    .bind(&scope.tenant_id)
    .bind(&agent_id)
    .fetch_one(&state.pool)
    .await
    .expect("count agent-scoped api_keys rows");
    assert_eq!(
        row.0, 1,
        "exactly one agent-scoped api_keys row must exist for the new agent"
    );
}

/// R30 #2 — PATCH project with `approval_threshold_role: "Admin"` persists the
/// column (previously a silent no-op — the apply SQL only wrote name/slug). A
/// subsequent GET must surface `"Admin"`, and an invalid value must 400.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn patch_project_persists_approval_threshold_role() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let scope = seed_scope(&state).await;
    let email = "owner@ws08.example";
    seed_operator(&state, &scope.tenant_id, email).await;
    seed_workspace_owner_grant(&state, &scope.tenant_id, email, scope.workspace_id).await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &scope.tenant_id);

    // Create a project (defaults to approval_threshold_role = 'Owner').
    let create = http
        .post(format!(
            "{base}/api/v1/workspaces/{}/projects",
            scope.workspace_id
        ))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(r#"{"name":"Thresh","slug":"thresh","archetype":"internal_copilot","initial_addons":[],"agent":{"name":"thresh-agent","purpose":"unit-test","framework":"custom"}}"#)
        .send()
        .await
        .expect("POST projects sends");
    let create_body: serde_json::Value = create.json().await.expect("create body is JSON");
    let project_id = create_body["project_id"]
        .as_str()
        .expect("create response carries project_id")
        .to_string();
    assert_eq!(
        create_body["approval_threshold_role"].as_str(),
        Some("Owner"),
        "new projects default to the Owner threshold"
    );

    // Invalid value → 400 (CHECK-constraint domain is 'Owner' | 'Admin').
    let bad = http
        .patch(format!(
            "{base}/api/v1/workspaces/{}/projects/{project_id}",
            scope.workspace_id
        ))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(r#"{"approval_threshold_role":"SuperAdmin"}"#)
        .send()
        .await
        .expect("PATCH bad threshold sends");
    assert_eq!(
        bad.status().as_u16(),
        400,
        "invalid approval_threshold_role must 400"
    );

    // Valid flip to 'Admin'.
    let patch = http
        .patch(format!(
            "{base}/api/v1/workspaces/{}/projects/{project_id}",
            scope.workspace_id
        ))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(r#"{"approval_threshold_role":"Admin"}"#)
        .send()
        .await
        .expect("PATCH threshold sends");
    assert!(
        patch.status().is_success(),
        "PATCH Admin threshold must succeed: status={}",
        patch.status()
    );

    // The column must now read 'Admin' (previously stuck at 'Owner').
    let stored: (String,) = sqlx::query_as(
        "SELECT approval_threshold_role FROM projects \
         WHERE project_id = $1::uuid AND tenant_id = $2",
    )
    .bind(&project_id)
    .bind(&scope.tenant_id)
    .fetch_one(&state.pool)
    .await
    .expect("fetch approval_threshold_role");
    assert_eq!(
        stored.0, "Admin",
        "approval_threshold_role must persist to 'Admin' after PATCH"
    );

    // GET the project and confirm the field round-trips.
    let get = http
        .get(format!(
            "{base}/api/v1/workspaces/{}/projects/{project_id}",
            scope.workspace_id
        ))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET project sends");
    let get_body: serde_json::Value = get.json().await.expect("GET body is JSON");
    assert_eq!(
        get_body["approval_threshold_role"].as_str(),
        Some("Admin"),
        "GET must surface the persisted Admin threshold"
    );
}

// ─── Non-load-bearing stubs dropped per WS-CLEANUP §C "drop and TODO" ────────
//
// TODO(WS-CLEANUP-followup): create_grants_project_admin —
//   POST .../projects seeds a ProjectAdmin role_grant for the creator.
// TODO(WS-CLEANUP-followup): empty_initial_addons_custom_archetype_yields_empty_addons —
//   `archetype: "custom"` + `initial_addons: []` produces zero
//   project_addon_state rows.
// TODO(WS-CLEANUP-followup): create_quota_breach_returns_422 —
//   POST .../projects past `max_projects_per_workspace` returns 422.
// TODO(WS-CLEANUP-followup): onboard_quota_breach_leaves_agent_id_null —
//   POST .../onboard-agent past `max_agents` returns 422 with the
//   project's `agent_id` left NULL.
// TODO(WS-CLEANUP-followup): onboard_happy_path_links_both_sides —
//   onboard sets `projects.agent_id` AND `agents.project_id` and
//   returns the API key.
// TODO(WS-CLEANUP-followup): soft_delete_preserves_agent_status —
//   already covered by `delete_project_does_not_modify_agents_status`
//   above; record retained as a TODO for the full audit-history +
//   410-on-heartbeat assertion.
// TODO(WS-CLEANUP-followup): soft_delete_invalidates_registry_cache —
//   soft-delete fires the registry-cache invalidation NOTIFY.
// TODO(WS-CLEANUP-followup): restore_preserves_prior_agent_lifecycle —
//   POST .../restore leaves the agent's lifecycle unchanged
//   (no archive/unsuspend dance).
// TODO(WS-CLEANUP-followup): restore_after_purge_returns_410 —
//   POST .../restore past the purge window returns 410 GONE.
// TODO(WS-CLEANUP-followup): list_filters_zero_for_no_grants —
//   GET .../projects returns 0 for an operator with no grants.
// TODO(WS-CLEANUP-followup): list_cascade_workspace_owner_sees_all —
//   WorkspaceOwner sees every project under the workspace without
//   explicit per-project grants.
// TODO(WS-CLEANUP-followup): list_tenant_cascade_is_conditional —
//   tenant cascade gated on workspaces.cascade_tenant_admins.
// TODO(WS-CLEANUP-followup): patch_immutable_fields_return_422 —
//   covered partially by `move_project_across_workspace_rejected_409`;
//   record retained for the tenant_id + archetype branches.
// TODO(WS-CLEANUP-followup): sdk_register_legacy_path_still_works —
//   /sdk/register continues to enforce B4 quota + B2 blocklist.
// TODO(WS-CLEANUP-followup): members_shape_matches_workspace_members —
//   /projects/.../members emits the MemberRow shape with `source`,
//   `group_id`, `group_name`.
// TODO(WS-CLEANUP-followup): audit_row_population_carries_scope_ids —
//   project creation emits a StateTransition audit row carrying
//   workspace_id + project_id in `detail` (until WS-14 promotes them
//   to dedicated columns).

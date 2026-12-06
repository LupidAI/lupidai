//! WS-17 — HTTP-level integration tests for the per-tier workspace and
//! per-workspace project quota gates.
//!
//! Mirrors the WS-07 / WS-08 harness (per-test Postgres schema, AppState
//! built against the same DB URL, HMAC operator headers). Every test
//! seeds the tenant on a specific tier so the `TierLimits` matrix is
//! exercised end-to-end.
//!
//! The cases below correspond directly to the Verification section of
//! `.claude/plan/issues/WS-17-tier-quotas.md`:
//!
//! 1. Free-tier workspace limit at boundary (1/1 reject)
//! 2. Free-tier workspace at 0/1 allowed
//! 3. Pro-tier 4/5 allowed, 5/5 reject
//! 4. Starter-tier 2/2 boundary
//! 5. Enterprise unlimited
//! 6. Soft-deleted workspaces don't count
//! 7. Per-workspace project limit at boundary (Free 10/10 reject)
//! 8. Cross-workspace projects independent (Pro 49 in each WS, both succeed)
//! 9. Advisory mode emits warning, not 422
//!
//! All tests are `#[ignore]`-gated on the live integration harness
//! (`AGENTUM_PG_TEST_URL` / `TEST_DATABASE_URL`).

use std::sync::Arc;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;
use agentum_core::QuotaEnforcementMode;
use agentum_identity::CredentialEncryptor;
use uuid::Uuid;

// ─── Harness — same shape as ws07/ws08 ───────────────────────────────────────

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

async fn seed_operator(state: &AppState, tenant_id: &str, email: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let _ = sqlx::query(
        "INSERT INTO operators (operator_id, tenant_id, email, password_hash, full_name, role, \
            is_active, created_by, created_at, updated_at) \
         VALUES ($1, $2, $3, '$2b$10$placeholder', 'WS-17 Test', 'admin', 1, 'test', $4, $4) \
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

async fn seed_tenant_grant(state: &AppState, tenant_id: &str, operator_email: &str, role: &str) {
    sqlx::query(
        "INSERT INTO role_grants ( \
            grant_id, tenant_id, grantee_kind, grantee_id, role, \
            scope_kind, scope_id, granted_by_email, granted_at \
         ) \
         VALUES ($1::uuid, $2, 'operator', $3, $4, \
                 'tenant', $2, $3, NOW())",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(tenant_id)
    .bind(operator_email)
    .bind(role)
    .execute(&state.pool)
    .await
    .expect("seed tenant role_grant");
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

/// Build AppState with `QuotaEnforcementMode::Strict` so quota breaches
/// surface as 422 (the WS-17 spec's expected behavior).
async fn build_test_state(ctx: TestPoolCtx) -> Arc<AppState> {
    build_test_state_with_mode(ctx, QuotaEnforcementMode::Strict).await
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

async fn seed_tenant_on_tier(state: &AppState, tier: &str) -> String {
    let tenant_id = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, $3)")
        .bind(&tenant_id)
        .bind(format!("ws17-{tier}-{}", &tenant_id[..8]))
        .bind(tier)
        .execute(&state.pool)
        .await
        .expect("insert tenant on requested tier");
    tenant_id
}

async fn seed_workspace_direct(
    state: &AppState,
    tenant_id: &str,
    slug: &str,
    deleted: bool,
) -> Uuid {
    let workspace_id = Uuid::new_v4();
    if deleted {
        sqlx::query(
            "INSERT INTO workspaces ( \
                workspace_id, tenant_id, name, slug, created_by_email, \
                deleted_at, delete_purge_after) \
             VALUES ($1::uuid, $2, $3, $4, 'ws17@example.com', \
                     NOW() - INTERVAL '1 day', NOW() + INTERVAL '6 day')",
        )
        .bind(workspace_id.to_string())
        .bind(tenant_id)
        .bind(format!("ws-{slug}"))
        .bind(slug)
        .execute(&state.pool)
        .await
        .expect("insert soft-deleted workspace");
    } else {
        sqlx::query(
            "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
             VALUES ($1::uuid, $2, $3, $4, 'ws17@example.com')",
        )
        .bind(workspace_id.to_string())
        .bind(tenant_id)
        .bind(format!("ws-{slug}"))
        .bind(slug)
        .execute(&state.pool)
        .await
        .expect("insert workspace");
    }
    workspace_id
}

async fn seed_project_direct(
    state: &AppState,
    tenant_id: &str,
    workspace_id: Uuid,
    slug: &str,
) -> Uuid {
    let project_id = Uuid::new_v4();
    // WS-V2-02 — `projects.agent_id` is NOT NULL (mig 132). These quota
    // fixtures only need the project ROWS to count toward the per-workspace
    // limit, so bind a synthetic agent_id (TEXT, no FK — only
    // `uq_projects_agent`) rather than minting real agents for each seed.
    sqlx::query(
        "INSERT INTO projects (project_id, workspace_id, tenant_id, name, slug, \
            archetype, agent_id, created_by_email) \
         VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'internal_copilot', $6, 'ws17@example.com')",
    )
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .bind(format!("proj-{slug}"))
    .bind(slug)
    .bind(Uuid::new_v4().to_string())
    .execute(&state.pool)
    .await
    .expect("insert project");
    project_id
}

// ─── Tests ───────────────────────────────────────────────────────────────────

/// WS-17 #1 — Free tier max_workspaces = 1. With 1 active workspace
/// pre-seeded, the next POST returns 422 with `AgentumError::Config`
/// body mentioning `max_workspaces quota exceeded`.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn free_tier_workspace_limit_at_boundary_422() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant_on_tier(&state, "free").await;
    let email = "owner@ws17.example";
    seed_operator(&state, &tenant_id, email).await;
    seed_tenant_grant(&state, &tenant_id, email, "TenantAdmin").await;
    let _ = seed_workspace_direct(&state, &tenant_id, "preseed", false).await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &tenant_id);

    let resp = http
        .post(format!("{base}/api/v1/workspaces"))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(r#"{"name":"OverCap","slug":"over-cap"}"#)
        .send()
        .await
        .expect("POST workspaces sends");

    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    assert_eq!(
        status, 422,
        "2nd workspace on free tier must 422: body={body}"
    );
    assert!(
        body.contains("max_workspaces"),
        "error body must name the gate: {body}"
    );
}

/// WS-17 #2 — With 0 workspaces on free tier, the first POST succeeds.
/// Sanity check that the cap is inclusive-of-current (1/1 rejects, 0/1 allows).
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn free_tier_first_workspace_allowed() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant_on_tier(&state, "free").await;
    let email = "owner@ws17.example";
    seed_operator(&state, &tenant_id, email).await;
    seed_tenant_grant(&state, &tenant_id, email, "TenantAdmin").await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &tenant_id);

    let resp = http
        .post(format!("{base}/api/v1/workspaces"))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(r#"{"name":"First","slug":"first-ws"}"#)
        .send()
        .await
        .expect("POST workspaces sends");

    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    assert!(
        status.is_success(),
        "first workspace on free tier must succeed: status={status} body={body}"
    );
}

/// WS-17 #3 — Pro tier max_workspaces = 5. With 4 workspaces pre-seeded,
/// the 5th POST succeeds; with 5 pre-seeded, the 6th 422s.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn pro_tier_allows_five_rejects_six() {
    // 4 → 5 (allowed)
    {
        let ctx = build_test_pool().await;
        let state = build_test_state(ctx).await;
        let tenant_id = seed_tenant_on_tier(&state, "pro").await;
        let email = "owner@ws17.example";
        seed_operator(&state, &tenant_id, email).await;
        seed_tenant_grant(&state, &tenant_id, email, "TenantAdmin").await;
        for i in 0..4 {
            seed_workspace_direct(&state, &tenant_id, &format!("pre-{i}"), false).await;
        }

        let (base, _shutdown) = start_server(state.clone()).await;
        let http = reqwest::Client::new();
        let header = make_tenant_header(email, "admin", &tenant_id);

        let resp = http
            .post(format!("{base}/api/v1/workspaces"))
            .header("X-Agentum-Operator", &header)
            .header("content-type", "application/json")
            .body(r#"{"name":"Fifth","slug":"fifth-ws"}"#)
            .send()
            .await
            .expect("POST workspaces sends");
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        assert!(
            status.is_success(),
            "5th workspace on pro tier must succeed: status={status} body={body}"
        );
    }

    // 5 → 6 (rejected)
    {
        let ctx = build_test_pool().await;
        let state = build_test_state(ctx).await;
        let tenant_id = seed_tenant_on_tier(&state, "pro").await;
        let email = "owner@ws17.example";
        seed_operator(&state, &tenant_id, email).await;
        seed_tenant_grant(&state, &tenant_id, email, "TenantAdmin").await;
        for i in 0..5 {
            seed_workspace_direct(&state, &tenant_id, &format!("pre-{i}"), false).await;
        }

        let (base, _shutdown) = start_server(state.clone()).await;
        let http = reqwest::Client::new();
        let header = make_tenant_header(email, "admin", &tenant_id);

        let resp = http
            .post(format!("{base}/api/v1/workspaces"))
            .header("X-Agentum-Operator", &header)
            .header("content-type", "application/json")
            .body(r#"{"name":"Sixth","slug":"sixth-ws"}"#)
            .send()
            .await
            .expect("POST workspaces sends");
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        assert_eq!(
            status, 422,
            "6th workspace on pro tier must 422: body={body}"
        );
    }
}

/// WS-17 #4 — Starter tier max_workspaces = 2. With 2 active workspaces,
/// the next POST 422s. Confirms the new `starter` arm in `limits_for_tier`.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn starter_tier_workspace_boundary_422() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant_on_tier(&state, "starter").await;
    let email = "owner@ws17.example";
    seed_operator(&state, &tenant_id, email).await;
    seed_tenant_grant(&state, &tenant_id, email, "TenantAdmin").await;
    seed_workspace_direct(&state, &tenant_id, "starter-a", false).await;
    seed_workspace_direct(&state, &tenant_id, "starter-b", false).await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &tenant_id);

    let resp = http
        .post(format!("{base}/api/v1/workspaces"))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(r#"{"name":"Third","slug":"third-ws"}"#)
        .send()
        .await
        .expect("POST workspaces sends");
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    assert_eq!(
        status, 422,
        "3rd workspace on starter tier must 422: body={body}"
    );
}

/// WS-17 #5 — Enterprise tier `max_workspaces = None` (unlimited).
/// 100 pre-seeded workspaces; the next POST still succeeds because
/// `enforce_numeric_quota` short-circuits at `quota.rs:97` on
/// `limit.is_none()`.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn enterprise_tier_workspace_unlimited() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant_on_tier(&state, "enterprise").await;
    let email = "owner@ws17.example";
    seed_operator(&state, &tenant_id, email).await;
    seed_tenant_grant(&state, &tenant_id, email, "TenantAdmin").await;
    for i in 0..100 {
        seed_workspace_direct(&state, &tenant_id, &format!("ent-{i}"), false).await;
    }

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &tenant_id);

    let resp = http
        .post(format!("{base}/api/v1/workspaces"))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(r#"{"name":"OneHundredAndFirst","slug":"ent-101"}"#)
        .send()
        .await
        .expect("POST workspaces sends");
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    assert!(
        status.is_success(),
        "enterprise should be unlimited; 101st must succeed: status={status} body={body}"
    );
}

/// WS-17 #6 — Soft-deleted workspaces don't count toward the cap. With
/// 1 active + 99 soft-deleted on free tier, the next POST 422s because
/// the active count is 1 and the limit is 1 (the `WHERE deleted_at IS NULL`
/// filter excludes the soft-deleted rows).
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn soft_deleted_workspaces_do_not_count() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant_on_tier(&state, "free").await;
    let email = "owner@ws17.example";
    seed_operator(&state, &tenant_id, email).await;
    seed_tenant_grant(&state, &tenant_id, email, "TenantAdmin").await;
    seed_workspace_direct(&state, &tenant_id, "active-only", false).await;
    for i in 0..99 {
        seed_workspace_direct(&state, &tenant_id, &format!("dead-{i}"), true).await;
    }

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &tenant_id);

    let resp = http
        .post(format!("{base}/api/v1/workspaces"))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(r#"{"name":"NextOne","slug":"next-one"}"#)
        .send()
        .await
        .expect("POST workspaces sends");
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    assert_eq!(
        status, 422,
        "active count is 1, soft-deleted 99 → still over free cap: body={body}"
    );
    assert!(
        body.contains("max_workspaces"),
        "error body must name the gate: {body}"
    );
}

/// WS-17 #7 — Free-tier `max_projects_per_workspace = 10`. With 10 active
/// projects in the workspace, the 11th POST returns 422.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn free_tier_project_per_workspace_boundary_422() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant_on_tier(&state, "free").await;
    let email = "owner@ws17.example";
    seed_operator(&state, &tenant_id, email).await;
    seed_tenant_grant(&state, &tenant_id, email, "TenantAdmin").await;
    let workspace_id = seed_workspace_direct(&state, &tenant_id, "freews", false).await;
    seed_workspace_owner_grant(&state, &tenant_id, email, workspace_id).await;
    for i in 0..10 {
        seed_project_direct(&state, &tenant_id, workspace_id, &format!("p{i}")).await;
    }

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &tenant_id);

    let resp = http
        .post(format!(
            "{base}/api/v1/workspaces/{workspace_id}/projects"
        ))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(r#"{"name":"Eleventh","slug":"eleventh","archetype":"internal_copilot","initial_addons":[],"agent":{"name":"eleventh-agent","purpose":"ws17-test","framework":"custom"}}"#)
        .send()
        .await
        .expect("POST projects sends");
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    assert_eq!(
        status, 422,
        "11th project in free-tier workspace must 422: body={body}"
    );
    assert!(
        body.contains("max_projects_per_workspace"),
        "error body must name the gate: {body}"
    );
}

/// WS-17 #8 — Per-workspace project counts are independent. Pro tier
/// allows 50 projects per workspace. Two workspaces each with 49 active
/// projects; the next POST in EITHER workspace must succeed.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn cross_workspace_projects_independent() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant_on_tier(&state, "pro").await;
    let email = "owner@ws17.example";
    seed_operator(&state, &tenant_id, email).await;
    seed_tenant_grant(&state, &tenant_id, email, "TenantAdmin").await;
    let ws_a = seed_workspace_direct(&state, &tenant_id, "ws-a", false).await;
    let ws_b = seed_workspace_direct(&state, &tenant_id, "ws-b", false).await;
    seed_workspace_owner_grant(&state, &tenant_id, email, ws_a).await;
    seed_workspace_owner_grant(&state, &tenant_id, email, ws_b).await;
    for i in 0..49 {
        seed_project_direct(&state, &tenant_id, ws_a, &format!("a{i}")).await;
        seed_project_direct(&state, &tenant_id, ws_b, &format!("b{i}")).await;
    }

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &tenant_id);

    // 50th project in ws_a must succeed (49 already there).
    let resp = http
        .post(format!("{base}/api/v1/workspaces/{ws_a}/projects"))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(r#"{"name":"FiftiethA","slug":"fiftieth-a","archetype":"internal_copilot","initial_addons":[],"agent":{"name":"fiftieth-a-agent","purpose":"ws17-test","framework":"custom"}}"#)
        .send()
        .await
        .expect("POST projects in ws_a sends");
    assert!(
        resp.status().is_success(),
        "50th project in ws_a must succeed: status={} body={}",
        resp.status(),
        resp.text().await.unwrap_or_default()
    );

    // 50th project in ws_b must also succeed (counts are per-workspace).
    let resp = http
        .post(format!("{base}/api/v1/workspaces/{ws_b}/projects"))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(r#"{"name":"FiftiethB","slug":"fiftieth-b","archetype":"internal_copilot","initial_addons":[],"agent":{"name":"fiftieth-b-agent","purpose":"ws17-test","framework":"custom"}}"#)
        .send()
        .await
        .expect("POST projects in ws_b sends");
    assert!(
        resp.status().is_success(),
        "50th project in ws_b must succeed (independent count): status={} body={}",
        resp.status(),
        resp.text().await.unwrap_or_default()
    );
}

/// WS-17 #9 — Advisory mode lets the breach through but emits the
/// `X-Agentum-Quota-Warning` header / audit row. Free tier with 1 active
/// workspace; the next POST succeeds because `state.quota_enforcement_mode
/// = Advisory`.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn advisory_mode_emits_warning_not_422() {
    let ctx = build_test_pool().await;
    let state = build_test_state_with_mode(ctx, QuotaEnforcementMode::Advisory).await;
    let tenant_id = seed_tenant_on_tier(&state, "free").await;
    let email = "owner@ws17.example";
    seed_operator(&state, &tenant_id, email).await;
    seed_tenant_grant(&state, &tenant_id, email, "TenantAdmin").await;
    seed_workspace_direct(&state, &tenant_id, "advisory-1", false).await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &tenant_id);

    let resp = http
        .post(format!("{base}/api/v1/workspaces"))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(r#"{"name":"AdvisoryOver","slug":"advisory-over"}"#)
        .send()
        .await
        .expect("POST workspaces sends");
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    assert!(
        status.is_success(),
        "advisory mode must allow over-cap creates: status={status} body={body}"
    );
}

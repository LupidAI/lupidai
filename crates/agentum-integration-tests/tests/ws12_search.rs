//! WS-12 — HTTP-level integration tests for `GET /api/v1/search`.
//!
//! Spec: `.claude/plan/issues/WS-12-search-endpoint.md`.
//!
//! Harness mirrors `tests/ws19_break_glass_http.rs` (per-test Postgres
//! schema + full `AppState` against the live test stack + HMAC headers
//! verified by `middleware/auth.rs`). The `#[ignore]` gate keeps the
//! suite out of plain `cargo test` runs; a live Postgres + ClickHouse +
//! Scylla is required (the `AppState::from_config` constructor refuses
//! to boot without them).
//!
//! Cases (mapped to spec §Verification):
//!  1. Happy path — workspaces + projects + agents slices populated.
//!  2. `q` shorter than 2 chars → 422.
//!  3. Empty results — non-matching `q` → 200 with empty slices, total=0.
//!  4. `kind` filter restricts to the requested slices only.
//!  5. Soft-deleted workspaces are filtered out (even for SuperAdmin).
//!  6. `limit=200` clamps to 50.
//!  7. Cross-tenant isolation — tenant A's query never sees tenant B rows.
//!  8. Non-UUID `q` returns empty `audit_ids` (no ClickHouse round-trip
//!     required; tested via response shape).
//!  9. Per-result filtering — operator without ProjectRead does not see
//!     the project even though the SQL matched.
//! 10. `my_role` reports the highest grant when multiple grants overlap.

use std::sync::Arc;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;
use agentum_identity::CredentialEncryptor;
use uuid::Uuid;

// ─── Harness — adapted verbatim from ws19_break_glass_http.rs ───────────────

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
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(2)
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

// ─── Seed helpers ────────────────────────────────────────────────────────────

async fn seed_tenant(state: &AppState) -> String {
    let tenant_id = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
        .bind(&tenant_id)
        .bind(format!("ws12-test-{}", &tenant_id[..8]))
        .execute(&state.pool)
        .await
        .expect("insert tenant");
    tenant_id
}

async fn seed_operator(state: &AppState, tenant_id: &str, email: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let _ = sqlx::query(
        "INSERT INTO operators ( \
            operator_id, tenant_id, email, password_hash, full_name, role, \
            is_active, created_by, created_at, updated_at \
         ) \
         VALUES ($1, $2, $3, '$2b$10$placeholder', 'WS-12 Test', 'admin', \
                 1, 'test', $4, $4) \
         ON CONFLICT (operator_id) DO NOTHING",
    )
    .bind(format!(
        "usr_test_{}_{}",
        &email[..email.find('@').unwrap_or(email.len())],
        Uuid::new_v4().simple()
    ))
    .bind(tenant_id)
    .bind(email)
    .bind(now)
    .execute(&state.pool)
    .await;
}

async fn seed_role_grant(
    state: &AppState,
    tenant_id: &str,
    operator_email: &str,
    role: &str,
    scope_kind: &str,
    scope_id: &str,
) {
    sqlx::query(
        "INSERT INTO role_grants ( \
            grant_id, tenant_id, grantee_kind, grantee_id, role, \
            scope_kind, scope_id, granted_by_email, granted_at \
         ) \
         VALUES ($1::uuid, $2, 'operator', $3, $4, $5::scope_kind_t, $6, $3, NOW())",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(tenant_id)
    .bind(operator_email)
    .bind(role)
    .bind(scope_kind)
    .bind(scope_id)
    .execute(&state.pool)
    .await
    .expect("seed role_grant");
}

async fn seed_workspace(state: &AppState, tenant_id: &str, name: &str, slug: &str) -> Uuid {
    seed_workspace_with_cascade(state, tenant_id, name, slug, false).await
}

async fn seed_workspace_with_cascade(
    state: &AppState,
    tenant_id: &str,
    name: &str,
    slug: &str,
    cascade: bool,
) -> Uuid {
    let workspace_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workspaces ( \
            workspace_id, tenant_id, name, slug, cascade_tenant_admins, created_by_email \
         ) VALUES ($1::uuid, $2, $3, $4, $5::bool, 'ws12@example.com')",
    )
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .bind(name)
    .bind(slug)
    .bind(if cascade { "true" } else { "false" })
    .execute(&state.pool)
    .await
    .expect("insert workspace");
    workspace_id
}

async fn seed_project(
    state: &AppState,
    tenant_id: &str,
    workspace_id: Uuid,
    name: &str,
    slug: &str,
) -> Uuid {
    let project_id = Uuid::new_v4();
    // mig 132 (WS-V2-01) made projects.agent_id NOT NULL; it is TEXT with no FK
    // (only uq_projects_agent), so a fresh per-project UUID satisfies the
    // constraint without seeding an agents row.
    sqlx::query(
        "INSERT INTO projects ( \
            project_id, workspace_id, tenant_id, name, slug, archetype, agent_id, created_by_email \
         ) VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'internal_copilot', $6, 'ws12@example.com')",
    )
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .bind(name)
    .bind(slug)
    .bind(Uuid::new_v4().to_string())
    .execute(&state.pool)
    .await
    .expect("insert project");
    project_id
}

async fn soft_delete_workspace(state: &AppState, workspace_id: Uuid) {
    sqlx::query("UPDATE workspaces SET deleted_at = NOW() WHERE workspace_id = $1::uuid")
        .bind(workspace_id.to_string())
        .execute(&state.pool)
        .await
        .expect("soft-delete workspace");
}

async fn get_search(base: &str, header: &str, query: &str) -> reqwest::Response {
    reqwest::Client::new()
        .get(format!("{base}/api/v1/search?{query}"))
        .header("X-Agentum-Operator", header)
        .send()
        .await
        .expect("GET /search sends")
}

// ─── Tests ───────────────────────────────────────────────────────────────────

/// #1 — Happy path: operator with WorkspaceOwner + ProjectAdmin grants
/// queries for "acme"; workspace + project slices are populated.
///
/// Note: a bare `TenantSuperAdmin` grant alone is NOT sufficient to see
/// the workspace slice — its action set is the tenant-plane wildcard ONLY
/// (per `scope_access.rs:279-283`; foreign workspace access goes through
/// break-glass). The search endpoint's per-row gate requires the
/// concrete `Action::WorkspaceRead` / `Action::ProjectRead`, which only
/// comes from a workspace- or project-plane grant (or via
/// `cascade_tenant_admins=true` + WorkspaceOwner cascade).
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn search_happy_path_populates_workspaces_projects() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let op = "owner@ws12.example";
    seed_operator(&state, &tenant_id, op).await;
    // TenantViewer satisfies the `Action::TenantRead` router gate.
    seed_role_grant(&state, &tenant_id, op, "TenantViewer", "tenant", &tenant_id).await;
    let ws_id = seed_workspace(&state, &tenant_id, "Acme Workspace", "acme-ws").await;
    // WorkspaceOwner cascades into the project plane via derived rule 1,
    // so the projects slice surfaces too.
    seed_role_grant(
        &state,
        &tenant_id,
        op,
        "WorkspaceOwner",
        "workspace",
        &ws_id.to_string(),
    )
    .await;
    let _pj_id = seed_project(&state, &tenant_id, ws_id, "Acme Project", "acme-pj").await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let header = make_tenant_header(op, "viewer", &tenant_id);

    let resp = get_search(&base, &header, "q=acme").await;
    assert_eq!(resp.status().as_u16(), 200, "search must 200");
    let body: serde_json::Value = resp.json().await.expect("json body");

    let workspaces = body["results"]["workspaces"]
        .as_array()
        .expect("workspaces slice");
    assert!(
        !workspaces.is_empty(),
        "workspaces slice populated: {workspaces:?}"
    );
    let projects = body["results"]["projects"]
        .as_array()
        .expect("projects slice");
    assert!(
        !projects.is_empty(),
        "projects slice populated: {projects:?}"
    );
    assert!(
        body["total"].as_u64().unwrap_or(0) >= 2,
        "total >= 2 (workspace + project): {body}"
    );
    // workspace_id is required on every project row (WS-12 contract gap fix).
    assert!(
        projects[0]["workspace_id"].is_string(),
        "project workspace_id populated"
    );
}

/// #2 — `q` shorter than the 2-char minimum → 422.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn search_q_too_short_rejected_422() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let su = "su@ws12.example";
    seed_operator(&state, &tenant_id, su).await;
    seed_role_grant(
        &state,
        &tenant_id,
        su,
        "TenantSuperAdmin",
        "tenant",
        &tenant_id,
    )
    .await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let header = make_tenant_header(su, "superadmin", &tenant_id);
    let resp = get_search(&base, &header, "q=a").await;
    assert_eq!(resp.status().as_u16(), 422, "q too short must 422");
}

/// #3 — Non-matching `q` → 200 with every requested slice as `[]` and
/// `total = 0`.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn search_empty_results_returns_200_with_empty_arrays() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let su = "su@ws12.example";
    seed_operator(&state, &tenant_id, su).await;
    seed_role_grant(
        &state,
        &tenant_id,
        su,
        "TenantSuperAdmin",
        "tenant",
        &tenant_id,
    )
    .await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let header = make_tenant_header(su, "superadmin", &tenant_id);
    let resp = get_search(&base, &header, "q=zz-not-a-real-thing-zz").await;
    assert_eq!(resp.status().as_u16(), 200, "empty results still 200");
    let body: serde_json::Value = resp.json().await.expect("json body");
    assert_eq!(body["total"].as_u64().unwrap_or(99), 0, "total=0");
    for kind in [
        "workspaces",
        "projects",
        "agents",
        "agent_users",
        "audit_ids",
    ] {
        assert!(
            body["results"][kind]
                .as_array()
                .map(|a| a.is_empty())
                .unwrap_or(true),
            "{kind} slice empty"
        );
    }
}

/// #4 — `kind=workspace,project` returns ONLY those two slices populated;
/// the other three slices are absent from the response (the omission is
/// the documented contract — `SearchResponse` declares every slice as
/// optional).
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn search_kind_filter_restricts_response_slices() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let su = "su@ws12.example";
    seed_operator(&state, &tenant_id, su).await;
    seed_role_grant(
        &state,
        &tenant_id,
        su,
        "TenantSuperAdmin",
        "tenant",
        &tenant_id,
    )
    .await;
    let ws_id = seed_workspace(&state, &tenant_id, "Acme Workspace", "acme-ws").await;
    let _pj_id = seed_project(&state, &tenant_id, ws_id, "Acme Project", "acme-pj").await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let header = make_tenant_header(su, "superadmin", &tenant_id);
    let resp = get_search(&base, &header, "q=acme&kind=workspace,project").await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = resp.json().await.expect("json body");
    assert!(
        body["results"]["workspaces"].is_array(),
        "workspaces present"
    );
    assert!(body["results"]["projects"].is_array(), "projects present");
    assert!(
        body["results"].get("agents").is_none(),
        "agents slice omitted"
    );
    assert!(
        body["results"].get("agent_users").is_none(),
        "agent_users slice omitted"
    );
    assert!(
        body["results"].get("audit_ids").is_none(),
        "audit_ids slice omitted"
    );
}

/// #5 — Soft-deleted workspaces never surface even for a SuperAdmin
/// (the LOWER() partial index excludes them via the `WHERE deleted_at
/// IS NULL` predicate).
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn search_soft_deleted_workspace_excluded() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let su = "su@ws12.example";
    seed_operator(&state, &tenant_id, su).await;
    seed_role_grant(
        &state,
        &tenant_id,
        su,
        "TenantSuperAdmin",
        "tenant",
        &tenant_id,
    )
    .await;
    let ws_id = seed_workspace(&state, &tenant_id, "Acme Tombstone", "acme-tomb").await;
    soft_delete_workspace(&state, ws_id).await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let header = make_tenant_header(su, "superadmin", &tenant_id);
    let resp = get_search(&base, &header, "q=acme").await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = resp.json().await.expect("json body");
    let workspaces = body["results"]["workspaces"]
        .as_array()
        .expect("slice present");
    assert!(
        workspaces.is_empty(),
        "soft-deleted workspace must not surface: {workspaces:?}"
    );
}

/// #6 — `limit=200` clamps to 50. Seed 75 workspaces and grant the
/// operator `WorkspaceViewer` on each so the per-row filter does not
/// drop them; assert the response contains AT MOST 50 rows.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn search_limit_clamps_to_max_50() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let op = "viewer@ws12.example";
    seed_operator(&state, &tenant_id, op).await;
    seed_role_grant(&state, &tenant_id, op, "TenantViewer", "tenant", &tenant_id).await;
    for i in 0..75 {
        let ws = seed_workspace(
            &state,
            &tenant_id,
            &format!("Acme {i:03}"),
            &format!("acme-{i:03}"),
        )
        .await;
        seed_role_grant(
            &state,
            &tenant_id,
            op,
            "WorkspaceViewer",
            "workspace",
            &ws.to_string(),
        )
        .await;
    }

    let (base, _shutdown) = start_server(state.clone()).await;
    let header = make_tenant_header(op, "viewer", &tenant_id);
    let resp = get_search(&base, &header, "q=acme&limit=200&kind=workspace").await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = resp.json().await.expect("json body");
    let workspaces = body["results"]["workspaces"]
        .as_array()
        .expect("slice present");
    assert!(
        workspaces.len() <= 50,
        "limit caps at 50, got {}",
        workspaces.len()
    );
    // And must actually return some, otherwise the cap is not exercised.
    assert!(!workspaces.is_empty(), "expected workspaces to surface");
}

/// #7 — Cross-tenant isolation. Tenant A's caller never sees tenant B's
/// workspaces even when the names match.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn search_cross_tenant_isolation() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_a = seed_tenant(&state).await;
    let tenant_b = seed_tenant(&state).await;
    let su_a = "su-a@ws12.example";
    seed_operator(&state, &tenant_a, su_a).await;
    seed_role_grant(
        &state,
        &tenant_a,
        su_a,
        "TenantSuperAdmin",
        "tenant",
        &tenant_a,
    )
    .await;
    let _ws_a = seed_workspace(&state, &tenant_a, "Acme A", "acme-a").await;
    let _ws_b = seed_workspace(&state, &tenant_b, "Acme B", "acme-b").await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let header_a = make_tenant_header(su_a, "superadmin", &tenant_a);
    let resp = get_search(&base, &header_a, "q=acme").await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = resp.json().await.expect("json body");
    let workspaces = body["results"]["workspaces"]
        .as_array()
        .expect("slice present");
    for ws in workspaces {
        assert_eq!(
            ws["tenant_id"].as_str().unwrap_or(""),
            tenant_a,
            "tenant_a query must not return tenant_b rows: {ws}"
        );
    }
}

/// #8 — Non-UUID `q` returns empty `audit_ids` array (the slice is still
/// present in the response when `kind` is unset).
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn search_non_uuid_q_returns_empty_audit_ids() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let su = "su@ws12.example";
    seed_operator(&state, &tenant_id, su).await;
    seed_role_grant(
        &state,
        &tenant_id,
        su,
        "TenantSuperAdmin",
        "tenant",
        &tenant_id,
    )
    .await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let header = make_tenant_header(su, "superadmin", &tenant_id);
    let resp = get_search(&base, &header, "q=acme").await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = resp.json().await.expect("json body");
    let audit_ids = body["results"]["audit_ids"]
        .as_array()
        .expect("audit_ids slice present");
    assert!(
        audit_ids.is_empty(),
        "non-UUID q must yield zero audit_ids: {audit_ids:?}"
    );
}

/// #9 — Per-result filtering. Operator has a WorkspaceViewer grant on
/// workspace A only; workspaces B and C in the same tenant are filtered
/// out even though their names match.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn search_per_row_permission_filter() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let op = "viewer@ws12.example";
    seed_operator(&state, &tenant_id, op).await;
    // Give the operator the minimum `TenantRead` to pass the action gate.
    seed_role_grant(&state, &tenant_id, op, "TenantViewer", "tenant", &tenant_id).await;

    let ws_a = seed_workspace(&state, &tenant_id, "Acme Alpha", "acme-alpha").await;
    let _ws_b = seed_workspace(&state, &tenant_id, "Acme Beta", "acme-beta").await;
    let _ws_c = seed_workspace(&state, &tenant_id, "Acme Gamma", "acme-gamma").await;

    // Only workspace A grants WorkspaceViewer.
    seed_role_grant(
        &state,
        &tenant_id,
        op,
        "WorkspaceViewer",
        "workspace",
        &ws_a.to_string(),
    )
    .await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let header = make_tenant_header(op, "viewer", &tenant_id);
    let resp = get_search(&base, &header, "q=acme&kind=workspace").await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = resp.json().await.expect("json body");
    let workspaces = body["results"]["workspaces"]
        .as_array()
        .expect("slice present");
    let names: Vec<&str> = workspaces
        .iter()
        .filter_map(|v| v["name"].as_str())
        .collect();
    assert!(
        names.iter().all(|n| n.contains("Alpha")),
        "viewer must see ONLY workspace A; got: {names:?}"
    );
    assert!(
        !names.is_empty(),
        "viewer must see at least the granted workspace"
    );
}

/// #10 — `my_role` highest-wins. Operator has both WorkspaceAdmin and
/// WorkspaceViewer on the same workspace; `my_role` is `WorkspaceAdmin`.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn search_my_role_returns_highest_grant() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let op = "double@ws12.example";
    seed_operator(&state, &tenant_id, op).await;
    seed_role_grant(&state, &tenant_id, op, "TenantViewer", "tenant", &tenant_id).await;

    let ws = seed_workspace(&state, &tenant_id, "Acme Highest", "acme-highest").await;
    seed_role_grant(
        &state,
        &tenant_id,
        op,
        "WorkspaceViewer",
        "workspace",
        &ws.to_string(),
    )
    .await;
    seed_role_grant(
        &state,
        &tenant_id,
        op,
        "WorkspaceAdmin",
        "workspace",
        &ws.to_string(),
    )
    .await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let header = make_tenant_header(op, "viewer", &tenant_id);
    let resp = get_search(&base, &header, "q=acme&kind=workspace").await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = resp.json().await.expect("json body");
    let workspaces = body["results"]["workspaces"]
        .as_array()
        .expect("slice present");
    let row = workspaces
        .iter()
        .find(|w| w["name"].as_str() == Some("Acme Highest"))
        .expect("workspace row present");
    assert_eq!(
        row["my_role"].as_str().unwrap_or(""),
        "WorkspaceAdmin",
        "highest-wins: WorkspaceAdmin > WorkspaceViewer; got {row}"
    );
}

/// Smoke — `q` whose row count is exactly zero in our schema confirms
/// `total` is a `u64` (some serializers emit it as a string). Guards the
/// frontend's parser from a wire-shape regression.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn search_total_is_numeric() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let su = "su@ws12.example";
    seed_operator(&state, &tenant_id, su).await;
    seed_role_grant(
        &state,
        &tenant_id,
        su,
        "TenantSuperAdmin",
        "tenant",
        &tenant_id,
    )
    .await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let header = make_tenant_header(su, "superadmin", &tenant_id);
    let resp = get_search(&base, &header, "q=__noop__").await;
    let body: serde_json::Value = resp.json().await.expect("json body");
    assert!(body["total"].is_number(), "total must be a JSON number");
}

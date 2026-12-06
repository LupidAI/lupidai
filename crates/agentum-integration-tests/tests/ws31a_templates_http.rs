//! WS-31a — HTTP-level integration tests for workspace templates.
//!
//! Spec: `.claude/plan/issues/WS-31a-workspace-templates.md`.
//!
//! ## Harness shape
//!
//! Mirrors `tests/ws07_workspaces_http.rs` / `tests/ws08_projects_http.rs`:
//! per-test Postgres schema, full `AppState` built against the live test
//! stack, HMAC operator headers verified by
//! `middleware/auth.rs::verify_operator_hmac`. The `#[ignore]` gate keeps
//! the suite out of plain `cargo test` runs; a live Postgres + ClickHouse
//! + Scylla is required.
//!
//! ## Cases
//!
//! Covers cases #3-#11 from the WS-31a spec's Verification block. Cases
//! #1 + #2 (inline `config_json_strings_parse` + `addon_ids_resolve_in_catalog`)
//! live in `crates/agentum-core/src/templates.rs`.

use std::sync::Arc;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;
use agentum_identity::CredentialEncryptor;
use serde_json::Value as JsonValue;
use sqlx::Row;
use uuid::Uuid;

// ─── Harness — verbatim from ws07_workspaces_http.rs ────────────────────────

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
        "INSERT INTO operators ( \
            operator_id, tenant_id, email, password_hash, full_name, role, \
            is_active, created_by, created_at, updated_at \
         ) \
         VALUES ($1, $2, $3, '$2b$10$placeholder', 'WS-31a Test', 'admin', \
                 1, 'test', $4, $4) \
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

async fn seed_tenant(state: &AppState) -> String {
    let tenant_id = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
        .bind(&tenant_id)
        .bind(format!("ws31a-test-{}", &tenant_id[..8]))
        .execute(&state.pool)
        .await
        .expect("insert tenant");
    tenant_id
}

// ─── Helpers ────────────────────────────────────────────────────────────────

/// POST a new workspace with the given template_id (or none) and return
/// (workspace_id, warning_header_value).
async fn create_workspace_with_template(
    base: &str,
    http: &reqwest::Client,
    header: &str,
    name: &str,
    slug: &str,
    template_id: Option<&str>,
) -> (Uuid, Option<String>) {
    let body = match template_id {
        Some(t) => {
            format!(r#"{{"name":"{name}","slug":"{slug}","template_id":"{t}"}}"#)
        }
        None => format!(r#"{{"name":"{name}","slug":"{slug}"}}"#),
    };
    let resp = http
        .post(format!("{base}/api/v1/workspaces"))
        .header("X-Agentum-Operator", header)
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .expect("POST workspaces sends");
    assert!(
        resp.status().is_success(),
        "POST /workspaces must succeed: status={} body={}",
        resp.status(),
        resp.text().await.unwrap_or_default()
    );
    let warning = resp
        .headers()
        .get("warning")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let body: JsonValue = resp.json().await.expect("workspace response JSON");
    // `WorkspaceMemberPayload` uses `#[serde(flatten)] workspace: Workspace`,
    // so `workspace_id` is at the top level of the response body.
    let workspace_id_str = body
        .get("workspace_id")
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("workspace_id in response body: {body}"));
    let workspace_id = Uuid::parse_str(workspace_id_str).expect("parse workspace_id");
    (workspace_id, warning)
}

async fn create_project_in_workspace(
    base: &str,
    http: &reqwest::Client,
    header: &str,
    workspace_id: Uuid,
    name: &str,
    slug: &str,
    archetype: &str,
) -> (Uuid, Option<String>) {
    // WS-V2-02 — the create endpoint now mints the agent in the same tx, so
    // the body carries a required `agent` payload.
    let body = format!(
        r#"{{"name":"{name}","slug":"{slug}","archetype":"{archetype}","initial_addons":[],"agent":{{"name":"{slug}-agent","purpose":"ws31a-test","framework":"custom"}}}}"#
    );
    let resp = http
        .post(format!("{base}/api/v1/workspaces/{workspace_id}/projects"))
        .header("X-Agentum-Operator", header)
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .expect("POST projects sends");
    assert!(
        resp.status().is_success(),
        "POST /projects must succeed: status={} body={}",
        resp.status(),
        resp.text().await.unwrap_or_default()
    );
    let warning = resp
        .headers()
        .get("warning")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let body: JsonValue = resp.json().await.expect("project response JSON");
    // `ProjectCreatedResponse` uses `#[serde(flatten)] project: Project`,
    // so `project_id` is at the top level of the response body.
    let project_id_str = body
        .get("project_id")
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("project_id in response body: {body}"));
    let project_id = Uuid::parse_str(project_id_str).expect("parse project_id");
    (project_id, warning)
}

// ─── Tests ──────────────────────────────────────────────────────────────────

/// #3 — GET /api/v1/templates/workspaces returns 200 with 3 entries.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn list_workspace_templates_returns_three_entries() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let email = "owner@ws31a.example";
    seed_operator(&state, &tenant_id, email).await;
    seed_tenant_grant(&state, &tenant_id, email, "TenantAdmin").await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &tenant_id);

    let resp = http
        .get(format!("{base}/api/v1/templates/workspaces"))
        .header("X-Agentum-Operator", &header)
        .send()
        .await
        .expect("GET templates sends");
    assert_eq!(resp.status(), 200);
    let body: JsonValue = resp.json().await.expect("templates JSON");
    let templates = body
        .get("templates")
        .and_then(|v| v.as_array())
        .expect("templates array");
    assert_eq!(templates.len(), 3, "exactly 3 v1 templates");
    let ids: Vec<&str> = templates
        .iter()
        .filter_map(|t| t.get("id").and_then(|v| v.as_str()))
        .collect();
    assert!(ids.contains(&"customer-support"));
    assert!(ids.contains(&"internal-tools"));
    assert!(ids.contains(&"compliance-sensitive"));
}

/// #4 — POST workspace with `template_id: "customer-support"` →
/// `workspace_addon_state` has 0 rows (all 3 are Project-only); Warning 299
/// lists the 3 skipped at workspace scope.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn customer_support_template_skips_all_at_workspace_scope() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let email = "owner@ws31a.example";
    seed_operator(&state, &tenant_id, email).await;
    seed_tenant_grant(&state, &tenant_id, email, "TenantAdmin").await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &tenant_id);

    let (workspace_id, warning) = create_workspace_with_template(
        &base,
        &http,
        &header,
        "CS Workspace",
        "cs-workspace",
        Some("customer-support"),
    )
    .await;

    // No workspace_addon_state rows (all 3 are Project-only).
    let count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*)::bigint FROM workspace_addon_state WHERE workspace_id = $1::uuid",
    )
    .bind(workspace_id.to_string())
    .fetch_one(&state.workspaces_pg_pool)
    .await
    .expect("count workspace_addon_state rows");
    assert_eq!(count.0, 0, "all customer-support addons are Project-only");

    let w = warning.expect("Warning 299 header present");
    assert!(w.contains("addon.sink.slack"), "warning text: {w}");
    assert!(w.contains("addon.detection.alerts"), "warning text: {w}");
    assert!(
        w.contains("addon.observability.behavioral"),
        "warning text: {w}"
    );
}

/// #5 — POST workspace `compliance-sensitive` → `workspace_addon_state` has
/// 1 row (`addon.sink.syslog`); Warning lists pii-advanced, hitl,
/// signed-revisions as skipped.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn compliance_template_seeds_only_syslog_at_workspace_scope() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let email = "owner@ws31a.example";
    seed_operator(&state, &tenant_id, email).await;
    seed_tenant_grant(&state, &tenant_id, email, "TenantAdmin").await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &tenant_id);

    let (workspace_id, warning) = create_workspace_with_template(
        &base,
        &http,
        &header,
        "Compliance Workspace",
        "compliance-workspace",
        Some("compliance-sensitive"),
    )
    .await;

    let rows = sqlx::query(
        "SELECT addon_id::text AS addon_id, enabled_by_email::text AS enabler \
         FROM workspace_addon_state WHERE workspace_id = $1::uuid",
    )
    .bind(workspace_id.to_string())
    .fetch_all(&state.workspaces_pg_pool)
    .await
    .expect("fetch workspace_addon_state rows");
    assert_eq!(rows.len(), 1, "only syslog is Workspace-allowed");
    let addon_id: String = rows[0].try_get("addon_id").expect("addon_id");
    let enabler: String = rows[0].try_get("enabler").expect("enabler");
    assert_eq!(addon_id, "addon.sink.syslog");
    assert_eq!(enabler, "system_template");

    let w = warning.expect("Warning 299 header present");
    assert!(w.contains("addon.policy.pii-advanced"), "warning text: {w}");
    assert!(w.contains("addon.policy.hitl"), "warning text: {w}");
    assert!(
        w.contains("addon.compliance.signed-revisions"),
        "warning text: {w}"
    );
}

/// #6 — POST workspace with `template_id: "nonexistent"` → workspace
/// created; Warning header says template unknown; no state rows.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn unknown_template_warns_and_seeds_nothing() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let email = "owner@ws31a.example";
    seed_operator(&state, &tenant_id, email).await;
    seed_tenant_grant(&state, &tenant_id, email, "TenantAdmin").await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &tenant_id);

    let (workspace_id, warning) = create_workspace_with_template(
        &base,
        &http,
        &header,
        "Unknown WS",
        "unknown-ws",
        Some("nonexistent"),
    )
    .await;

    let count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*)::bigint FROM workspace_addon_state WHERE workspace_id = $1::uuid",
    )
    .bind(workspace_id.to_string())
    .fetch_one(&state.workspaces_pg_pool)
    .await
    .expect("count workspace_addon_state rows");
    assert_eq!(count.0, 0, "no rows seeded for unknown template");

    let w = warning.expect("Warning 299 header present");
    assert!(
        w.contains("nonexistent") && w.contains("unknown"),
        "warning text: {w}"
    );
}

/// #7 — POST workspace `customer-support` THEN POST project →
/// `project_addon_state` has 3 rows (slack/alerts/behavioral) all
/// carrying `enabled_by_email = 'system_template'`; no Warning on the
/// project response.
///
/// WS-31a-followup: fixed by ordering template apply before the archetype
/// loop in the same tx (template seeds + `ON CONFLICT DO NOTHING` on the
/// archetype loop = template wins on overlap).
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn customer_support_template_seeds_three_addons_at_project_scope() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let email = "owner@ws31a.example";
    seed_operator(&state, &tenant_id, email).await;
    seed_tenant_grant(&state, &tenant_id, email, "TenantAdmin").await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &tenant_id);

    let (workspace_id, _) = create_workspace_with_template(
        &base,
        &http,
        &header,
        "CS WS p7",
        "cs-ws-p7",
        Some("customer-support"),
    )
    .await;

    let (project_id, project_warning) = create_project_in_workspace(
        &base,
        &http,
        &header,
        workspace_id,
        "CS Proj",
        "cs-proj",
        "internal_copilot",
    )
    .await;

    // Re-tightened: every template-seeded row must carry the
    // `system_template` sentinel in `enabled_by_email`.
    let rows = sqlx::query(
        "SELECT addon_id::text AS addon_id, enabled_by_email::text AS enabler \
         FROM project_addon_state \
         WHERE project_id = $1::uuid AND addon_id IN ( \
             'addon.sink.slack','addon.detection.alerts','addon.observability.behavioral' \
         ) ORDER BY addon_id",
    )
    .bind(project_id.to_string())
    .fetch_all(&state.workspaces_pg_pool)
    .await
    .expect("fetch project_addon_state rows");
    let ids: Vec<String> = rows
        .iter()
        .map(|r| r.try_get::<String, _>("addon_id").unwrap())
        .collect();
    assert_eq!(
        ids,
        vec![
            "addon.detection.alerts".to_string(),
            "addon.observability.behavioral".to_string(),
            "addon.sink.slack".to_string(),
        ],
        "customer-support template's 3 project-scope addons must exist in project_addon_state"
    );
    for r in &rows {
        let enabler: String = r.try_get("enabler").expect("enabler col");
        let addon_id: String = r.try_get("addon_id").expect("addon_id col");
        assert_eq!(
            enabler, "system_template",
            "template-seeded row {addon_id} must carry system_template sentinel"
        );
    }

    // No Warning header about template skips (every addon is Project-allowed).
    if let Some(w) = project_warning {
        assert!(
            !w.contains("workspace template"),
            "unexpected template skip warning on project: {w}"
        );
    }
}

/// #8 — POST workspace `compliance-sensitive` THEN POST project →
/// `project_addon_state` has 2 rows (pii-advanced, hitl) both carrying
/// `enabled_by_email = 'system_template'`; Warning lists syslog,
/// signed-revisions as skipped at project scope.
///
/// WS-31a-followup: fixed by ordering template apply before the archetype
/// loop in the same tx.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn compliance_template_seeds_two_addons_at_project_scope() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let email = "owner@ws31a.example";
    seed_operator(&state, &tenant_id, email).await;
    seed_tenant_grant(&state, &tenant_id, email, "TenantAdmin").await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &tenant_id);

    let (workspace_id, _) = create_workspace_with_template(
        &base,
        &http,
        &header,
        "Compliance WS p8",
        "comp-ws-p8",
        Some("compliance-sensitive"),
    )
    .await;

    let (project_id, project_warning) = create_project_in_workspace(
        &base,
        &http,
        &header,
        workspace_id,
        "Comp Proj",
        "comp-proj",
        "permission_aware_graph",
    )
    .await;

    let rows = sqlx::query(
        "SELECT addon_id::text AS addon_id, enabled_by_email::text AS enabler \
         FROM project_addon_state \
         WHERE project_id = $1::uuid AND addon_id IN ( \
             'addon.policy.hitl','addon.policy.pii-advanced' \
         ) ORDER BY addon_id",
    )
    .bind(project_id.to_string())
    .fetch_all(&state.workspaces_pg_pool)
    .await
    .expect("fetch project_addon_state rows");
    let ids: Vec<String> = rows
        .iter()
        .map(|r| r.try_get::<String, _>("addon_id").unwrap())
        .collect();
    assert_eq!(
        ids,
        vec![
            "addon.policy.hitl".to_string(),
            "addon.policy.pii-advanced".to_string(),
        ],
        "compliance template's 2 project-scope addons must exist in project_addon_state"
    );
    for r in &rows {
        let enabler: String = r.try_get("enabler").expect("enabler col");
        let addon_id: String = r.try_get("addon_id").expect("addon_id col");
        assert_eq!(
            enabler, "system_template",
            "template-seeded row {addon_id} must carry system_template sentinel"
        );
    }

    let w = project_warning.expect("Warning 299 header present");
    assert!(w.contains("addon.sink.syslog"), "warning text: {w}");
    assert!(
        w.contains("addon.compliance.signed-revisions"),
        "warning text: {w}"
    );
}

/// #9 — HITL config carries the template-seeded `{"approvers": []}` shape
/// (WS-31a-followup: template apply runs before the archetype loop, so
/// the template config wins on overlap).
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn hitl_config_seeded_with_empty_approvers() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let email = "owner@ws31a.example";
    seed_operator(&state, &tenant_id, email).await;
    seed_tenant_grant(&state, &tenant_id, email, "TenantAdmin").await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &tenant_id);

    let (workspace_id, _) = create_workspace_with_template(
        &base,
        &http,
        &header,
        "Compliance WS p9",
        "comp-ws-p9",
        Some("compliance-sensitive"),
    )
    .await;

    let (project_id, _) = create_project_in_workspace(
        &base,
        &http,
        &header,
        workspace_id,
        "Comp Proj P9",
        "comp-proj-p9",
        "permission_aware_graph",
    )
    .await;

    let row = sqlx::query(
        "SELECT config::text AS config FROM project_addon_state \
         WHERE project_id = $1::uuid AND addon_id = 'addon.policy.hitl'",
    )
    .bind(project_id.to_string())
    .fetch_one(&state.workspaces_pg_pool)
    .await
    .expect("fetch hitl row");
    let config_str: String = row.try_get("config").expect("config col");
    let parsed: JsonValue = serde_json::from_str(&config_str).expect("config is JSON");
    // Re-tightened: must be exactly `{"approvers": []}` (the template
    // config). Anything else (e.g. `{}`) means archetype seeding shadowed
    // the template — the bug WS-31a-followup fixes.
    let approvers = parsed
        .get("approvers")
        .and_then(|v| v.as_array())
        .expect("template-seeded hitl config must carry `approvers` key");
    assert!(approvers.is_empty(), "approvers must default to []");
}

/// #10 — No template at workspace → project create proceeds with no
/// template seeding; no Warning header about templates.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn no_workspace_template_skips_project_seeding() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let email = "owner@ws31a.example";
    seed_operator(&state, &tenant_id, email).await;
    seed_tenant_grant(&state, &tenant_id, email, "TenantAdmin").await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &tenant_id);

    let (workspace_id, ws_warning) =
        create_workspace_with_template(&base, &http, &header, "Bare WS", "bare-ws", None).await;
    assert!(
        ws_warning.is_none(),
        "no template → no Warning on workspace create"
    );

    let (project_id, project_warning) = create_project_in_workspace(
        &base,
        &http,
        &header,
        workspace_id,
        "Bare Proj",
        "bare-proj",
        "internal_copilot",
    )
    .await;

    // No `system_template` rows at all.
    let count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*)::bigint FROM project_addon_state \
         WHERE project_id = $1::uuid AND enabled_by_email = 'system_template'",
    )
    .bind(project_id.to_string())
    .fetch_one(&state.workspaces_pg_pool)
    .await
    .expect("count system_template rows");
    assert_eq!(count.0, 0, "no template means no template-seeded rows");

    if let Some(w) = project_warning {
        assert!(
            !w.contains("workspace template"),
            "no template → no template warning on project: {w}"
        );
    }
}

/// #11 — `enabled_by_email` sentinel: the system writes
/// `'system_template'` when it inserts a row from template apply.
/// Verified at BOTH workspace scope (syslog row) AND project scope
/// (pii-advanced, hitl) — WS-31a-followup made the template apply run
/// before the archetype loop, so template seeds win on overlap and the
/// `system_template` marker is preserved at project scope.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn every_template_seeded_row_uses_system_template_sentinel() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let email = "owner@ws31a.example";
    seed_operator(&state, &tenant_id, email).await;
    seed_tenant_grant(&state, &tenant_id, email, "TenantAdmin").await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &tenant_id);

    let (workspace_id, _) = create_workspace_with_template(
        &base,
        &http,
        &header,
        "Compliance WS p11",
        "comp-ws-p11",
        Some("compliance-sensitive"),
    )
    .await;

    let (_project_id, _) = create_project_in_workspace(
        &base,
        &http,
        &header,
        workspace_id,
        "Comp Proj P11",
        "comp-proj-p11",
        "permission_aware_graph",
    )
    .await;

    // Workspace-scope: 1 row (syslog), must be system_template.
    let ws_rows = sqlx::query(
        "SELECT enabled_by_email::text AS enabler FROM workspace_addon_state \
         WHERE workspace_id = $1::uuid",
    )
    .bind(workspace_id.to_string())
    .fetch_all(&state.workspaces_pg_pool)
    .await
    .expect("fetch workspace rows");
    assert_eq!(ws_rows.len(), 1);
    let ws_enabler: String = ws_rows[0].try_get("enabler").expect("enabler col");
    assert_eq!(ws_enabler, "system_template");

    // Project-scope (re-tightened): the two project-allowed compliance
    // template addons (pii-advanced, hitl) MUST carry the
    // `system_template` sentinel — template apply ran first in the same
    // tx and the archetype loop's `ON CONFLICT DO NOTHING` skipped them.
    let count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*)::bigint FROM project_addon_state \
         WHERE project_id = (SELECT project_id FROM projects WHERE workspace_id = $1::uuid LIMIT 1) \
           AND enabled_by_email = 'system_template' \
           AND addon_id IN ('addon.policy.hitl','addon.policy.pii-advanced')",
    )
    .bind(workspace_id.to_string())
    .fetch_one(&state.workspaces_pg_pool)
    .await
    .expect("count project sentinel rows");
    assert_eq!(
        count.0, 2,
        "compliance template's 2 project-scope addons (hitl + pii-advanced) \
         must carry the system_template sentinel — if this drops below 2 the \
         archetype loop is shadowing template seeds again (the WS-31a-followup bug)"
    );
}

/// #12 (WS-31a-followup) — template seeding coexists with user-opt-in
/// `initial_addons`. POST project under a `customer-support` workspace
/// with `initial_addons: ["addon.sink.webhook"]`. Template addons carry
/// the system_template sentinel; the user-opt-in addon carries the
/// operator email; no overlap, no error.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn template_seeded_addon_with_initial_addons_user_opt_in_still_works() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;
    let tenant_id = seed_tenant(&state).await;
    let email = "owner@ws31a.example";
    seed_operator(&state, &tenant_id, email).await;
    seed_tenant_grant(&state, &tenant_id, email, "TenantAdmin").await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &tenant_id);

    let (workspace_id, _) = create_workspace_with_template(
        &base,
        &http,
        &header,
        "CS WS p12",
        "cs-ws-p12",
        Some("customer-support"),
    )
    .await;

    // Inline the create-project request so we can pass a non-empty
    // `initial_addons` list (the shared helper hardcodes `[]`).
    let body = r#"{"name":"CS Proj P12","slug":"cs-proj-p12","archetype":"internal_copilot","initial_addons":["addon.sink.webhook"],"agent":{"name":"cs-proj-p12-agent","purpose":"ws31a-test","framework":"custom"}}"#;
    let resp = http
        .post(format!("{base}/api/v1/workspaces/{workspace_id}/projects"))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .expect("POST projects sends");
    assert!(
        resp.status().is_success(),
        "POST /projects must succeed: status={} body={}",
        resp.status(),
        resp.text().await.unwrap_or_default()
    );
    let payload: JsonValue = resp.json().await.expect("project response JSON");
    let project_id_str = payload
        .get("project_id")
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("project_id in response body: {payload}"));
    let project_id = Uuid::parse_str(project_id_str).expect("parse project_id");

    // Template-seeded addons must carry `system_template`.
    let template_rows = sqlx::query(
        "SELECT addon_id::text AS addon_id, enabled_by_email::text AS enabler \
         FROM project_addon_state \
         WHERE project_id = $1::uuid AND addon_id IN ( \
             'addon.sink.slack','addon.detection.alerts','addon.observability.behavioral' \
         ) ORDER BY addon_id",
    )
    .bind(project_id.to_string())
    .fetch_all(&state.workspaces_pg_pool)
    .await
    .expect("fetch template rows");
    assert_eq!(
        template_rows.len(),
        3,
        "all 3 template addons must be present"
    );
    for r in &template_rows {
        let enabler: String = r.try_get("enabler").expect("enabler col");
        let addon_id: String = r.try_get("addon_id").expect("addon_id col");
        assert_eq!(
            enabler, "system_template",
            "template-seeded row {addon_id} must carry system_template sentinel"
        );
    }

    // The user-opt-in addon must be present and carry the operator's email
    // (not `system_template`). `addon.sink.webhook` is Project-allowed and
    // is NOT in the customer-support template's addon list, so there's no
    // overlap to worry about — it's a pure user-opt-in.
    let webhook_row = sqlx::query(
        "SELECT enabled_by_email::text AS enabler, enabled::bool AS enabled \
         FROM project_addon_state \
         WHERE project_id = $1::uuid AND addon_id = 'addon.sink.webhook'",
    )
    .bind(project_id.to_string())
    .fetch_one(&state.workspaces_pg_pool)
    .await
    .expect("fetch webhook row");
    let webhook_enabler: String = webhook_row.try_get("enabler").expect("enabler col");
    let webhook_enabled: bool = webhook_row.try_get("enabled").expect("enabled col");
    assert_eq!(
        webhook_enabler, email,
        "user-opt-in addon must carry the operator's email"
    );
    assert!(
        webhook_enabled,
        "user-opt-in addon must be enabled (initial_addons → enabled=true)"
    );
}

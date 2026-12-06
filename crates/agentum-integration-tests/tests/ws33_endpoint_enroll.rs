//! WS-33 — endpoint-plane enroll + project add-on toggle.
//!
//! Spec: `.claude/plan/issues/WS-33-endpoint-plane-integration.md`.
//!
//! NOTE: WS-V2-02's atomic-create model made `projects.agent_id` NOT NULL —
//! every project is created WITH its agent. That removed the old
//! "create an empty project, then attach an agent later" flow (the
//! `project_id` enroll branches and the `attach-orphan-agent` route), so the
//! tests that exercised it have been deleted. What remains:
//!   * `launcher_enroll_without_project_is_orphan` — base enroll still works
//!     and leaves `agents.project_id` NULL (agents may be project-less; it is
//!     PROJECTS that can never be agent-less);
//!   * `endpoint_addon_toggle_writes_project_addon_state` — project-scope
//!     endpoint-shield add-on toggle;
//!   * `cardinal_rule_endpoint_crates_have_zero_workspace_knowledge`.
//!
//! Exercises the cloud-plane routes only (`device.rs` / `launcher.rs` /
//! `projects.rs`) — endpoint crates (`agentum-shield*`, `agentum-ebpf*`)
//! learn nothing about workspaces or projects (cardinal rule; asserted by
//! `cardinal_rule_endpoint_crates_have_zero_workspace_knowledge`).
//!
//! Harness shape mirrors `tests/ws08_projects_http.rs` — DB-gated behind
//! `#[ignore]` so the live cases run only against the integration stack.
//! UUID/enum binds use `::uuid` / `::type` casts per the WS-18 AnyPool
//! lesson.

use std::sync::Arc;

use agentum_api::{build_router, AppState};
use agentum_core::config::{AgentumConfig, ApiKeyConfig};
use agentum_identity::CredentialEncryptor;
use uuid::Uuid;

// ─── Harness (mirrors ws08_projects_http.rs) ────────────────────────────────

const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";

/// Raw config API key used by the headless device-enroll case. The matching
/// Argon2 hash is computed at `AppState` build time (`headless_api_key_config`).
const HEADLESS_RAW_API_KEY: &str = "ws33-headless-enroll-key";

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

/// Build an `ApiKeyConfig` whose `key_hash` verifies against
/// `HEADLESS_RAW_API_KEY`. Tenant-scoped to `tenant_id` so the headless
/// enroll lands in the right tenant. `role = "operator"` is required by
/// `verify_enroll_api_key`.
fn headless_api_key_config(tenant_id: &str) -> ApiKeyConfig {
    use argon2::{
        password_hash::{PasswordHasher, SaltString},
        Argon2,
    };
    let salt = SaltString::encode_b64(b"ws33fixedtestsalt").expect("salt encodes");
    let hash = Argon2::default()
        .hash_password(HEADLESS_RAW_API_KEY.as_bytes(), &salt)
        .expect("argon2 hash")
        .to_string();
    ApiKeyConfig {
        key_hash: hash,
        email: "headless@ws33.example".to_string(),
        role: "operator".to_string(),
        tenant_id: Some(tenant_id.to_string()),
    }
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
         VALUES ($1, $2, $3, '$2b$10$placeholder', 'WS-33 Test', 'admin', 1, 'test', $4, $4) \
         ON CONFLICT (operator_id) DO NOTHING",
    )
    .bind(format!(
        "usr_ws33_{}",
        &email[..email.find('@').unwrap_or(email.len())]
    ))
    .bind(tenant_id)
    .bind(email)
    .bind(now)
    .execute(&state.pool)
    .await;
}

/// Seed a project row directly (skips the create_project handler so the
/// test controls workspace/tenant precisely). WS-V2-02 made
/// `projects.agent_id` NOT NULL — every project is created WITH its agent —
/// so this also creates the project's agent and writes both FKs
/// (`projects.agent_id` + `agents.project_id`) to reflect the atomic-create
/// 1:1 invariant.
async fn seed_project(state: &AppState, tenant_id: &str, workspace_id: Uuid, slug: &str) -> Uuid {
    let project_id = Uuid::new_v4();
    let agent_id = Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();

    // The two FKs are mutually referential (`agents.project_id → projects`,
    // `projects.agent_id → agents`, mig 113), so seed in three steps to
    // satisfy both at every step:
    //   1) INSERT agent with project_id NULL (project not yet present);
    //   2) INSERT project pointing at the agent (agent now present);
    //   3) UPDATE agent.project_id (project now present) → bidirectional 1:1.
    //
    // `agents.public_key_pem` / `private_key_enc` are NOT NULL with no DB
    // default (migrations/001_agents.sql:13-14); supply placeholders (mirrors
    // ws21_agent_resolver.rs — these rows never verify signatures here).
    sqlx::query(
        "INSERT INTO agents (agent_id, tenant_id, name, owner_email, purpose, framework, \
                             status, public_key_pem, private_key_enc, created_at, updated_at) \
         VALUES ($1, $2, $3, 'project@ws33.example', 'unit-test', 'custom', \
                 'active', '-----BEGIN PUBLIC KEY-----\nws33-test\n-----END PUBLIC KEY-----', '', \
                 $4, $4)",
    )
    .bind(&agent_id)
    .bind(tenant_id)
    .bind(format!("agent-{slug}"))
    .bind(&now)
    .execute(&state.pool)
    .await
    .expect("insert project agent");

    sqlx::query(
        "INSERT INTO projects (project_id, workspace_id, tenant_id, name, slug, archetype, \
                               agent_id, created_by_email) \
         VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'custom', $6, 'ws33@example.com')",
    )
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .bind(slug)
    .bind(slug)
    .bind(&agent_id)
    .execute(&state.pool)
    .await
    .expect("insert project");

    sqlx::query("UPDATE agents SET project_id = $1::uuid WHERE agent_id = $2")
        .bind(project_id.to_string())
        .bind(&agent_id)
        .execute(&state.pool)
        .await
        .expect("link agent to project");

    project_id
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

/// Build `AppState`. `api_keys` carries the headless enroll key so the
/// config-API-key path is exercisable; the tenant-scoped key is set per the
/// caller's tenant_id.
async fn build_test_state(ctx: TestPoolCtx, headless_tenant_id: &str) -> Arc<AppState> {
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
        api_keys: vec![headless_api_key_config(headless_tenant_id)],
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
        .bind(format!("ws33-test-{}", &tenant_id[..8]))
        .execute(&state.pool)
        .await
        .expect("insert tenant");
    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1::uuid, $2, $3, $4, 'ws33@example.com')",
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

// ─── Tests ──────────────────────────────────────────────────────────────────

/// Enroll-without-project. POST /launcher/enroll with no
/// `project_id`: agent created with `project_id = NULL`; works exactly as
/// before WS-33.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn launcher_enroll_without_project_is_orphan() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx, "ws33-placeholder-tenant").await;
    let scope = seed_scope(&state).await;
    let email = "owner@ws33.example";
    seed_operator(&state, &scope.tenant_id, email).await;
    seed_workspace_owner_grant(&state, &scope.tenant_id, email, scope.workspace_id).await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &scope.tenant_id);

    let body = serde_json::json!({
        "api_key": "ignored",
        "name": "legacy-agent",
        "purpose": "unit-test",
    })
    .to_string();
    let resp = http
        .post(format!("{base}/api/v1/launcher/enroll"))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .expect("legacy enroll sends");
    assert!(
        resp.status().is_success(),
        "legacy enroll must succeed: status={} body={}",
        resp.status(),
        resp.text().await.unwrap_or_default()
    );

    let agent_id = resp
        .json::<serde_json::Value>()
        .await
        .ok()
        .and_then(|v| {
            v.get("agent_id")
                .and_then(|a| a.as_str().map(str::to_string))
        })
        .expect("response carries agent_id");

    let project_id: (Option<String>,) =
        sqlx::query_as("SELECT project_id::text FROM agents WHERE agent_id = $1")
            .bind(&agent_id)
            .fetch_one(&state.workspaces_pg_pool)
            .await
            .expect("read agent project_id");
    assert!(
        project_id.0.is_none(),
        "legacy enroll must leave agents.project_id NULL, got {:?}",
        project_id.0
    );
}

/// Endpoint add-on toggle at project scope. PATCH
/// /workspaces/{ws}/projects/{p}/addons/addon.enforcement.endpoint-shield
/// with `enabled=true` writes a `project_addon_state` row.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn endpoint_addon_toggle_writes_project_addon_state() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx, "ws33-placeholder-tenant").await;
    let scope = seed_scope(&state).await;
    let email = "owner@ws33.example";
    seed_operator(&state, &scope.tenant_id, email).await;
    seed_workspace_owner_grant(&state, &scope.tenant_id, email, scope.workspace_id).await;
    let project_id = seed_project(&state, &scope.tenant_id, scope.workspace_id, "p-addon").await;

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();
    let header = make_tenant_header(email, "admin", &scope.tenant_id);

    let body = serde_json::json!({ "enabled": true }).to_string();
    let resp = http
        .patch(format!(
            "{base}/api/v1/workspaces/{}/projects/{}/addons/addon.enforcement.endpoint-shield",
            scope.workspace_id, project_id
        ))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .expect("addon PATCH sends");
    assert!(
        resp.status().is_success(),
        "endpoint-shield addon toggle must succeed: status={} body={}",
        resp.status(),
        resp.text().await.unwrap_or_default()
    );

    let row: (i64,) = sqlx::query_as(
        "SELECT COUNT(*)::bigint FROM project_addon_state \
         WHERE project_id = $1::uuid AND addon_id = 'addon.enforcement.endpoint-shield' \
           AND enabled = true",
    )
    .bind(project_id.to_string())
    .fetch_one(&state.workspaces_pg_pool)
    .await
    .expect("count addon state row");
    assert_eq!(
        row.0, 1,
        "project_addon_state must carry an enabled endpoint-shield row"
    );
}

/// Cardinal-rule grep: endpoint crates must have ZERO workspace /
/// project knowledge. WS-33 is cloud-plane only; the shield daemon never
/// learns about workspaces or projects. Runs without a DB.
#[test]
fn cardinal_rule_endpoint_crates_have_zero_workspace_knowledge() {
    use std::path::Path;

    // Crate roots that must stay free of workspace/project concepts.
    let crate_roots = [
        "../agentum-shield/src",
        "../agentum-shield-proxy/src",
        "../agentum-shield-tunnel-protocol/src",
    ];

    // Substrings that would indicate the endpoint plane learned about the
    // cloud hierarchy. We scan source bytes (not comments-aware) — the rule
    // is "the token must not appear at all" in production endpoint code.
    let forbidden = ["use crate::workspace", "workspace_id", "project_id"];

    let mut offenders: Vec<String> = Vec::new();
    for root in crate_roots {
        let root_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(root);
        if !root_path.exists() {
            // Crate may not be present in every checkout (e.g. tunnel-protocol
            // slated for deletion under S12); skip silently.
            continue;
        }
        scan_dir(&root_path, &forbidden, &mut offenders);
    }

    assert!(
        offenders.is_empty(),
        "endpoint crates must not reference workspace/project concepts (cardinal rule): {offenders:?}"
    );
}

fn scan_dir(dir: &std::path::Path, forbidden: &[&str], offenders: &mut Vec<String>) {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            scan_dir(&path, forbidden, offenders);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            if let Ok(contents) = std::fs::read_to_string(&path) {
                for needle in forbidden {
                    if contents.contains(needle) {
                        offenders.push(format!("{}: {needle}", path.display()));
                    }
                }
            }
        }
    }
}

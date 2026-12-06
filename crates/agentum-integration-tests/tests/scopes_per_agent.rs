//! S1-BE-SCOPES-AGENT-FILTER — HTTP-level tests for
//! `GET /api/v1/agents/:agent_id/scopes`.
//!
//! Three cases per the spec's verification list:
//!   1. Operator with grant only on project A: `GET /agents/:agent_a/scopes`
//!      returns A's rows.
//!   2. Same operator: `GET /agents/:agent_b/scopes` returns 403/404
//!      (the middleware surfaces `resource_not_found` when the operator
//!      has no grant on the agent's project — 404 not 403 so cross-tenant
//!      ID-scanning can't infer existence).
//!   3. SuperAdmin: both succeed.
//!
//! Harness shape mirrors `s1_10_scopes_http.rs` — per-test schema over a
//! live Postgres + ClickHouse + Scylla. Gated on `TEST_DATABASE_URL`.
//!
//! Run manually:
//!
//! ```bash
//! TEST_DATABASE_URL=postgres://agentum:agentum_secret@localhost:5432/agentum \
//! CLICKHOUSE_URL=http://agentum:agentum_secret@localhost:8123 \
//! SCYLLA_NODES=127.0.0.1:9042 \
//!   cargo test -p agentum-integration-tests --test scopes_per_agent -- --ignored
//! ```

use std::sync::Arc;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;
use agentum_identity::CredentialEncryptor;

// ─── Helpers (verbatim copy of s1_10_scopes_http.rs) ──────────────────────────

const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";
const SYSTEM_TENANT_ID: &str = "00000000-0000-0000-0000-000000000001";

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

fn make_admin_header(email: &str, tenant_id: &str) -> String {
    make_tenant_header(email, "admin", tenant_id)
}

/// SuperAdmin HMAC header. Tenant scope is irrelevant for super-admins;
/// the header payload must still carry a tenant — use SYSTEM.
fn make_superadmin_header(email: &str) -> String {
    make_tenant_header(email, "superadmin", SYSTEM_TENANT_ID)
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

// ─── Spec-specific fixtures ───────────────────────────────────────────────────

const TENANT: &str = "11111111-1111-1111-1111-111111111111";

/// Minimal install body declaring a single `account_id` dimension. The
/// per-agent scope endpoint runs the same live-schema gate as the
/// tenant-aggregate route, so we must install before any GET succeeds.
fn schema_install_body() -> serde_json::Value {
    serde_json::json!({
        "definition": {
            "version": 1,
            "dimensions": [
                {
                    "name": "account_id",
                    "source": { "kind": "context", "path": "account_id" },
                    "clickhouse": {
                        "column": "dim_account_id",
                        "codec": "String",
                        "materialized": true,
                    },
                },
            ],
        },
    })
}

async fn install_schema(http: &reqwest::Client, base: &str, tenant: &str, op_header: &str) {
    let resp = http
        .post(format!("{base}/api/v1/tenants/{tenant}/schema"))
        .header("X-Agentum-Operator", op_header)
        .json(&schema_install_body())
        .send()
        .await
        .expect("install sends");
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.expect("json body");
    assert!(
        status == 200 || status == 201,
        "fixture schema install must succeed (got {status}): {body}"
    );
}

/// Seed a (workspace, project, agent) triple in the tenant. Returns
/// `(workspace_id, project_id, agent_id)`. The role `created_by_email`
/// is set to a sentinel so the WS-06 derived rules don't accidentally
/// grant the test operator any unintended access.
async fn seed_ws_project_agent(
    pool: &sqlx::AnyPool,
    tenant: &str,
) -> (uuid::Uuid, uuid::Uuid, uuid::Uuid) {
    let ws_id = uuid::Uuid::new_v4();
    let pj_id = uuid::Uuid::new_v4();
    let agent_id = uuid::Uuid::new_v4();

    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1::uuid, $2, $3, $4, 'seed@example.com')",
    )
    .bind(ws_id.to_string())
    .bind(tenant)
    .bind(format!("ws-{}", &ws_id.to_string()[..8]))
    .bind(format!("ws-{}", &ws_id.to_string()[..8]))
    .execute(pool)
    .await
    .expect("insert workspace");

    sqlx::query(
        "INSERT INTO projects (project_id, workspace_id, tenant_id, name, slug, archetype, created_by_email) \
         VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'internal_copilot', 'seed@example.com')",
    )
    .bind(pj_id.to_string())
    .bind(ws_id.to_string())
    .bind(tenant)
    .bind(format!("pj-{}", &pj_id.to_string()[..8]))
    .bind(format!("pj-{}", &pj_id.to_string()[..8]))
    .execute(pool)
    .await
    .expect("insert project");

    sqlx::query(
        "INSERT INTO agents (agent_id, tenant_id, project_id, name, owner_email, public_key_pem, private_key_enc) \
         VALUES ($1, $2, $3::uuid, $4, 'seed@example.com', 'pem', 'enc')",
    )
    .bind(agent_id.to_string())
    .bind(tenant)
    .bind(pj_id.to_string())
    .bind(format!("agent-{}", &agent_id.to_string()[..8]))
    .execute(pool)
    .await
    .expect("insert agent");

    (ws_id, pj_id, agent_id)
}

/// Insert a direct project-plane grant of `role` on `project_id` for
/// `operator_email`. ProjectViewer's static action set includes both
/// `ProjectAuditRead` and `ProjectScopesRead`.
async fn grant_project_viewer(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    operator_email: &str,
    project_id: uuid::Uuid,
) {
    sqlx::query(
        "INSERT INTO role_grants \
         (grant_id, tenant_id, grantee_kind, grantee_id, role, scope_kind, scope_id, granted_by_email) \
         VALUES ($1::uuid, $2, 'operator', $3, 'ProjectViewer', 'project', $4, 'seed@example.com')",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(tenant_id)
    .bind(operator_email)
    .bind(project_id.to_string())
    .execute(pool)
    .await
    .expect("insert role_grants");
}

async fn seed_scope_for_agent(
    state: &Arc<AppState>,
    tenant: uuid::Uuid,
    agent: uuid::Uuid,
    value: &str,
) {
    use chrono::Utc;
    state
        .scope_index_store
        .upsert_batch(vec![agentum_identity::UpsertScope {
            tenant_id: tenant,
            agent_id: agent,
            scope_dimension: "account_id".into(),
            scope_value: value.into(),
            last_seen_at: Utc::now(),
            event_count_delta: 1,
        }])
        .await
        .expect("seed upsert");
}

async fn seed_tenant(pool: &sqlx::AnyPool, tenant_id: &str) {
    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
        .bind(tenant_id)
        .bind("scopes-per-agent-test")
        .execute(pool)
        .await
        .expect("insert tenant");
}

// ─── Cases ────────────────────────────────────────────────────────────────────

/// Project-scoped operator with a grant only on project A sees A's
/// rows. Required by the spec's Verification list.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn project_scoped_operator_can_read_granted_agent() {
    let pool = setup_db().await;
    seed_tenant(&pool, TENANT).await;
    let state = build_test_state(pool.clone()).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let http = reqwest::Client::new();
    let admin = make_admin_header("admin-a@example.com", TENANT);
    install_schema(&http, &base, TENANT, &admin).await;

    let tenant_uuid: uuid::Uuid = TENANT.parse().unwrap();
    let (_ws_a, pj_a, agent_a) = seed_ws_project_agent(&pool, TENANT).await;
    seed_scope_for_agent(&state, tenant_uuid, agent_a, "acct-A1").await;

    let operator = "ops-a@example.com";
    grant_project_viewer(&pool, TENANT, operator, pj_a).await;

    let viewer = make_tenant_header(operator, "viewer", TENANT);
    let resp = http
        .get(format!(
            "{base}/api/v1/agents/{agent_a}/scopes?dimension=account_id"
        ))
        .header("X-Agentum-Operator", &viewer)
        .send()
        .await
        .expect("GET sends");
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.expect("json body");
    let entries = body
        .get("entries")
        .and_then(|v| v.as_array())
        .expect("entries");
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0].get("value").and_then(|v| v.as_str()),
        Some("acct-A1")
    );
}

/// Same operator hitting a sibling project's agent is denied. The
/// middleware surfaces `resource_not_found` (404) — not 403 — so an
/// operator scanning agent IDs across projects can't infer existence.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn project_scoped_operator_denied_for_other_project_agent() {
    let pool = setup_db().await;
    seed_tenant(&pool, TENANT).await;
    let state = build_test_state(pool.clone()).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let http = reqwest::Client::new();
    let admin = make_admin_header("admin-a@example.com", TENANT);
    install_schema(&http, &base, TENANT, &admin).await;

    let tenant_uuid: uuid::Uuid = TENANT.parse().unwrap();
    let (_ws_a, pj_a, _agent_a) = seed_ws_project_agent(&pool, TENANT).await;
    let (_ws_b, _pj_b, agent_b) = seed_ws_project_agent(&pool, TENANT).await;
    seed_scope_for_agent(&state, tenant_uuid, agent_b, "acct-B1").await;

    let operator = "ops-a-only@example.com";
    grant_project_viewer(&pool, TENANT, operator, pj_a).await;

    let viewer = make_tenant_header(operator, "viewer", TENANT);
    let resp = http
        .get(format!(
            "{base}/api/v1/agents/{agent_b}/scopes?dimension=account_id"
        ))
        .header("X-Agentum-Operator", &viewer)
        .send()
        .await
        .expect("GET sends");
    // The middleware returns 403 or 404 — both indicate "no grant".
    // 403 is the canonical "permission denied" path when the resource
    // resolves; 404 only fires when the resource itself can't be found
    // for the operator's tenant. For an in-tenant agent in another
    // project the resolver completes, the action check fails, → 403.
    let status = resp.status();
    assert!(
        status == 403 || status == 404,
        "operator without project grant must be denied (got {status})"
    );
}

/// SuperAdmin sees both agents regardless of project grants.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL + ClickHouse + Scylla"]
async fn super_admin_can_read_any_agent_scopes() {
    let pool = setup_db().await;
    seed_tenant(&pool, TENANT).await;
    let state = build_test_state(pool.clone()).await;
    let (base, _shutdown) = start_server(state.clone()).await;

    let http = reqwest::Client::new();
    // Install the schema as the tenant admin so the live-schema gate
    // passes; SuperAdmin then reads against that schema.
    let admin = make_admin_header("admin-a@example.com", TENANT);
    install_schema(&http, &base, TENANT, &admin).await;

    let tenant_uuid: uuid::Uuid = TENANT.parse().unwrap();
    let (_ws_a, _pj_a, agent_a) = seed_ws_project_agent(&pool, TENANT).await;
    let (_ws_b, _pj_b, agent_b) = seed_ws_project_agent(&pool, TENANT).await;
    seed_scope_for_agent(&state, tenant_uuid, agent_a, "acct-A1").await;
    seed_scope_for_agent(&state, tenant_uuid, agent_b, "acct-B1").await;

    let sa = make_superadmin_header("sa@example.com");
    for (agent, expected) in [(agent_a, "acct-A1"), (agent_b, "acct-B1")] {
        let resp = http
            .get(format!(
                "{base}/api/v1/agents/{agent}/scopes?dimension=account_id"
            ))
            .header("X-Agentum-Operator", &sa)
            .send()
            .await
            .expect("GET sends");
        assert_eq!(
            resp.status(),
            200,
            "SuperAdmin must read every agent's scopes (failed for {agent})"
        );
        let body: serde_json::Value = resp.json().await.expect("json body");
        let entries = body
            .get("entries")
            .and_then(|v| v.as_array())
            .expect("entries");
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].get("value").and_then(|v| v.as_str()),
            Some(expected)
        );
    }
}

//! WS-V2-05 — shared test harness for the access-endpoint integration
//! tests. Lives under a subdirectory so cargo does NOT compile it as its
//! own test binary; each `ws_v2_05_*.rs` file `mod ws_v2_05_common;`-es it.
//!
//! Auth + seed scaffolding mirrors `ws20c_tenant_audit_filter.rs`.

#![allow(dead_code)]

use std::sync::Arc;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;
use agentum_identity::CredentialEncryptor;
use uuid::Uuid;

pub const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";
const DEFAULT_PG_URL: &str = "postgres://agentum:agentum_secret@localhost:5432/agentum";
const DEFAULT_CH_URL: &str = "http://agentum:agentum_secret@localhost:8123";

pub fn make_tenant_header(email: &str, role: &str, tenant_id: &str) -> String {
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

/// Build an `AppState` against the live data tier in a fresh per-run
/// Postgres schema, then seed a tenant. Returns `(state, tenant_id)`.
pub async fn test_state_and_tenant(slug: &str) -> (Arc<AppState>, String) {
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
        .unwrap_or_else(|_| DEFAULT_PG_URL.to_string());
    let bootstrap = sqlx::any::AnyPoolOptions::new()
        .max_connections(1)
        .connect(&db_url)
        .await
        .unwrap_or_else(|e| {
            panic!(
                "WS-V2-05 test requires Postgres at TEST_DATABASE_URL/AGENTUM_PG_TEST_URL \
                 ({db_url}); connect failed: {e}. Start the agentum data tier."
            )
        });
    let schema = format!("test_{slug}_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\""))
        .execute(&bootstrap)
        .await
        .expect("create schema");
    bootstrap.close().await;

    let url_with_schema = if db_url.contains('?') {
        format!("{db_url}&options=-csearch_path%3D{schema}%2Cpublic")
    } else {
        format!("{db_url}?options=-csearch_path%3D{schema}%2Cpublic")
    };
    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(5)
        .connect(&url_with_schema)
        .await
        .expect("connect with per-run schema");
    sqlx::migrate!("../../migrations")
        .run(&pool)
        .await
        .expect("run workspace migrations against WS-V2-05 test schema");

    let (_, enc_hex) = CredentialEncryptor::generate();
    let (_, cap_hex) = CredentialEncryptor::generate();
    let ch_url = std::env::var("TEST_CLICKHOUSE_URL")
        .or_else(|_| std::env::var("CLICKHOUSE_URL"))
        .unwrap_or_else(|_| DEFAULT_CH_URL.to_string());

    let cfg = AgentumConfig {
        encryption_key_hex: enc_hex,
        capability_secret_hex: cap_hex[..64].to_string(),
        operator_secret_hex: TEST_OPERATOR_SECRET_HEX.to_string(),
        hitl_timeout_seconds: 5,
        access_review_days: 90,
        database_url: url_with_schema.clone(),
        postgres_url: Some(url_with_schema),
        clickhouse_url: Some(ch_url),
        scylla_nodes: vec!["127.0.0.1:9042".to_string()],
        ..AgentumConfig::default()
    };

    let state = Arc::new(
        AppState::from_config(&cfg, pool)
            .await
            .expect("WS-V2-05 test requires reachable ClickHouse + Scylla"),
    );

    let tenant_id = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO tenants (tenant_id, name, tier) VALUES ($1, $2, 'enterprise')")
        .bind(&tenant_id)
        .bind(format!("wsv205-{}", &tenant_id[..8]))
        .execute(&state.pool)
        .await
        .expect("insert tenant");

    (state, tenant_id)
}

pub async fn start_server(state: Arc<AppState>) -> (String, tokio::sync::oneshot::Sender<()>) {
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

pub async fn seed_operator(state: &AppState, tenant_id: &str, email: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let _ = sqlx::query(
        "INSERT INTO operators ( \
            operator_id, tenant_id, email, password_hash, full_name, role, \
            is_active, created_by, created_at, updated_at \
         ) \
         VALUES ($1, $2, $3, '$2b$10$placeholder', 'WS-V2-05 Test', 'admin', \
                 1, 'test', $4, $4) \
         ON CONFLICT (operator_id) DO NOTHING",
    )
    .bind(format!("usr_test_{}", Uuid::new_v4().simple()))
    .bind(tenant_id)
    .bind(email)
    .bind(now)
    .execute(&state.pool)
    .await;
}

pub async fn seed_role_grant(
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
    .expect("seed operator role_grant");
}

/// Seed a GROUP-scoped grant: the `role_grants` row's grantee is the
/// group (`grantee_kind='group'`, `grantee_id=group_id`).
pub async fn seed_group_role_grant(
    state: &AppState,
    tenant_id: &str,
    group_id: Uuid,
    role: &str,
    scope_kind: &str,
    scope_id: &str,
) {
    sqlx::query(
        "INSERT INTO role_grants ( \
            grant_id, tenant_id, grantee_kind, grantee_id, role, \
            scope_kind, scope_id, granted_by_email, granted_at \
         ) \
         VALUES ($1::uuid, $2, 'group', $3, $4, $5::scope_kind_t, $6, 'system@test', NOW())",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(tenant_id)
    .bind(group_id.to_string())
    .bind(role)
    .bind(scope_kind)
    .bind(scope_id)
    .execute(&state.pool)
    .await
    .expect("seed group role_grant");
}

pub async fn seed_group(state: &AppState, tenant_id: &str, slug: &str) -> Uuid {
    let group_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO groups (group_id, tenant_id, name, slug, created_by_email) \
         VALUES ($1::uuid, $2, $3, $4, 'wsv205@example.com')",
    )
    .bind(group_id.to_string())
    .bind(tenant_id)
    .bind(format!("Group {slug}"))
    .bind(slug)
    .execute(&state.pool)
    .await
    .expect("insert group");
    group_id
}

pub async fn seed_group_membership(state: &AppState, group_id: Uuid, operator_email: &str) {
    sqlx::query(
        "INSERT INTO group_memberships (group_id, operator_email, added_by_email) \
         VALUES ($1::uuid, $2, 'wsv205@example.com')",
    )
    .bind(group_id.to_string())
    .bind(operator_email)
    .execute(&state.pool)
    .await
    .expect("insert group_membership");
}

pub async fn seed_workspace(
    state: &AppState,
    tenant_id: &str,
    slug: &str,
    cascade_tenant_admins: bool,
) -> Uuid {
    let workspace_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO workspaces (workspace_id, tenant_id, name, slug, created_by_email, \
            cascade_tenant_admins) \
         VALUES ($1::uuid, $2, $3, $4, 'wsv205@example.com', $5)",
    )
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .bind(format!("ws-{slug}"))
    .bind(slug)
    .bind(cascade_tenant_admins)
    .execute(&state.pool)
    .await
    .expect("insert workspace");
    workspace_id
}

pub async fn seed_project(
    state: &AppState,
    workspace_id: Uuid,
    tenant_id: &str,
    slug: &str,
    created_by_email: &str,
) -> Uuid {
    let project_id = Uuid::new_v4();
    // mig 132 (WS-V2-01) made projects.agent_id NOT NULL; uq_projects_agent requires it
    // unique. The access tests don't exercise the agent row itself (projects.agent_id has
    // no FK — see 108_projects.sql:20), so a fresh per-project UUID satisfies both.
    let agent_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO projects (project_id, workspace_id, tenant_id, name, slug, archetype, \
            agent_id, created_by_email) \
         VALUES ($1::uuid, $2::uuid, $3, $4, $5, 'custom', $6, $7)",
    )
    .bind(project_id.to_string())
    .bind(workspace_id.to_string())
    .bind(tenant_id)
    .bind(format!("proj-{slug}"))
    .bind(slug)
    .bind(agent_id.to_string())
    .bind(created_by_email)
    .execute(&state.pool)
    .await
    .expect("insert project");
    project_id
}

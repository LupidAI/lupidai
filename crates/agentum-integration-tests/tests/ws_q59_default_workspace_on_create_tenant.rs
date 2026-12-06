//! WS-Q59 — POST /api/v1/tenants atomically provisions a Default Workspace
//! and a WorkspaceOwner role-grant alongside the tenant row.
//!
//! Spec: `.claude/plan/issues/WS-Q59-NEW-TENANT-DEFAULT-WORKSPACE.md`.
//! Master design §8.4 (`.claude/plan/WORKSPACES_PROJECTS_GROUPS.md:652-659`).
//!
//! Harness shape mirrors `tests/ws07_workspaces_http.rs:209-256` — per-test
//! Postgres schema, AppState built against the same test URL, SuperAdmin
//! HMAC operator header. The handler is gated by `require_super_admin`, so
//! the header role must be `"superadmin"` (see
//! `crates/agentum-api/src/middleware/auth.rs:80` for the role-string set).

use std::sync::Arc;

use agentum_api::{build_router, AppState};
use agentum_core::config::AgentumConfig;
use agentum_identity::CredentialEncryptor;
use uuid::Uuid;

// ─── Harness — verbatim from ws07_workspaces_http.rs ──────────────────────────

const TEST_OPERATOR_SECRET_HEX: &str =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";

fn make_operator_header(email: &str, role: &str, tenant_id: &str) -> String {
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

// ─── Tests ───────────────────────────────────────────────────────────────────

/// WS-Q59 happy path — POST /api/v1/tenants returns 201 with a
/// `default_workspace_id` field, and exactly one workspace + one
/// WorkspaceOwner role-grant exist in the DB for the new tenant.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn create_tenant_provisions_default_workspace_and_owner_grant() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;

    let superadmin_email = "wsq59-sa@lupid.local";
    // SuperAdmin tenant_id binding in the HMAC header is the system
    // tenant — POST /tenants is platform-level (cross-tenant).
    let sa_header_tenant = agentum_core::SYSTEM_TENANT_ID_STR;
    let header = make_operator_header(superadmin_email, "superadmin", sa_header_tenant);

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();

    let unique_suffix = Uuid::new_v4().simple().to_string();
    let tenant_name = format!("AcmeTest-Q59-{unique_suffix}");
    let expected_workspace_name = format!("{tenant_name} Workspace");

    let resp = http
        .post(format!("{base}/api/v1/tenants"))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(format!(r#"{{"name":"{tenant_name}","tier":"free"}}"#))
        .send()
        .await
        .expect("POST /tenants sends");

    let status = resp.status();
    let body_text = resp.text().await.unwrap_or_default();
    assert_eq!(
        status, 201,
        "POST /tenants must return 201: status={status} body={body_text}"
    );

    let body: serde_json::Value = serde_json::from_str(&body_text).expect("response body is JSON");
    let new_tenant_id = body
        .get("tenant_id")
        .and_then(|v| v.as_str())
        .expect("response has tenant_id");
    let default_ws_id = body
        .get("default_workspace_id")
        .and_then(|v| v.as_str())
        .expect("response has default_workspace_id");
    assert!(!new_tenant_id.is_empty(), "tenant_id must be non-empty");
    assert!(
        !default_ws_id.is_empty(),
        "default_workspace_id must be non-empty"
    );

    // 1) Tenant row exists.
    let tenant_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*)::bigint FROM tenants WHERE tenant_id = $1")
            .bind(new_tenant_id)
            .fetch_one(&state.pool)
            .await
            .expect("count tenants");
    assert_eq!(tenant_count, 1, "tenant row must exist");

    // 2) Workspace row check.
    #[derive(sqlx::FromRow)]
    struct WsRow {
        workspace_id: String,
        name: String,
        slug: String,
        cascade_tenant_admins: bool,
        created_by_email: String,
    }
    let ws_rows: Vec<WsRow> = sqlx::query_as(
        "SELECT workspace_id::text AS workspace_id, name, slug, \
                cascade_tenant_admins, created_by_email \
         FROM workspaces WHERE tenant_id = $1",
    )
    .bind(new_tenant_id)
    .fetch_all(&state.pool)
    .await
    .expect("query workspaces");
    assert_eq!(
        ws_rows.len(),
        1,
        "exactly one Default Workspace expected for the new tenant"
    );
    let ws = &ws_rows[0];
    assert_eq!(
        ws.workspace_id, default_ws_id,
        "workspace_id matches response"
    );
    assert_eq!(ws.slug, "default", "slug must be 'default'");
    assert!(
        ws.cascade_tenant_admins,
        "cascade_tenant_admins must be TRUE per §8.4"
    );
    assert_eq!(ws.name, expected_workspace_name, "workspace name pattern");
    assert_eq!(
        ws.created_by_email, superadmin_email,
        "created_by_email must be the invoking SuperAdmin"
    );

    // 3) Role-grant check — exactly one WorkspaceOwner grant for the
    //    invoking SuperAdmin on the Default Workspace, granted by 'system'.
    #[derive(sqlx::FromRow)]
    struct GrantRow {
        role: String,
        scope_kind: String,
        scope_id: String,
        granted_by_email: String,
    }
    let grant_rows: Vec<GrantRow> = sqlx::query_as(
        "SELECT role, scope_kind::text AS scope_kind, scope_id, granted_by_email \
         FROM role_grants \
         WHERE tenant_id = $1 AND grantee_id = $2",
    )
    .bind(new_tenant_id)
    .bind(superadmin_email)
    .fetch_all(&state.pool)
    .await
    .expect("query role_grants");
    assert_eq!(
        grant_rows.len(),
        1,
        "exactly one WorkspaceOwner grant for the SuperAdmin"
    );
    let g = &grant_rows[0];
    assert_eq!(g.role, "WorkspaceOwner", "role must be WorkspaceOwner");
    assert_eq!(g.scope_kind, "workspace", "scope_kind must be workspace");
    assert_eq!(
        g.scope_id, default_ws_id,
        "scope_id must match the Default Workspace"
    );
    assert_eq!(
        g.granted_by_email, "system",
        "granted_by_email must be 'system' per mig 115 precedent"
    );
}

/// WS-Q59 atomicity — force the role_grants insert to fail and assert
/// that the tenant row was rolled back. We cannot collide on the
/// server-generated `tenant_id` / `workspace_id`, so we attach a
/// `BEFORE INSERT` trigger to `role_grants` in the test schema that
/// unconditionally raises an exception. The handler's third insert
/// then fails; the transaction rolls back; `tenants` must be unchanged.
#[tokio::test]
#[ignore = "requires live Postgres + ClickHouse + Scylla"]
async fn create_tenant_rolls_back_when_role_grant_insert_fails() {
    let ctx = build_test_pool().await;
    let state = build_test_state(ctx).await;

    let superadmin_email = "wsq59-rollback@lupid.local";
    let sa_header_tenant = agentum_core::SYSTEM_TENANT_ID_STR;
    let header = make_operator_header(superadmin_email, "superadmin", sa_header_tenant);

    // Install a trip-wire trigger on role_grants that raises whenever
    // a row would be inserted with our sentinel grantee_id. The
    // handler binds `op.email` as `grantee_id`, so we match on that.
    sqlx::query(
        "CREATE OR REPLACE FUNCTION wsq59_block_role_grant() \
         RETURNS trigger AS $$ \
         BEGIN \
           IF NEW.grantee_id = 'wsq59-rollback@lupid.local' THEN \
             RAISE EXCEPTION 'wsq59-rollback-tripwire'; \
           END IF; \
           RETURN NEW; \
         END; \
         $$ LANGUAGE plpgsql;",
    )
    .execute(&state.pool)
    .await
    .expect("create tripwire function");
    sqlx::query(
        "CREATE TRIGGER wsq59_block_role_grant_trg \
         BEFORE INSERT ON role_grants \
         FOR EACH ROW EXECUTE FUNCTION wsq59_block_role_grant();",
    )
    .execute(&state.pool)
    .await
    .expect("attach tripwire trigger");

    let (base, _shutdown) = start_server(state.clone()).await;
    let http = reqwest::Client::new();

    let unique_suffix = Uuid::new_v4().simple().to_string();
    let tenant_name = format!("AcmeRollback-Q59-{unique_suffix}");

    let resp = http
        .post(format!("{base}/api/v1/tenants"))
        .header("X-Agentum-Operator", &header)
        .header("content-type", "application/json")
        .body(format!(r#"{{"name":"{tenant_name}","tier":"free"}}"#))
        .send()
        .await
        .expect("POST /tenants sends");

    let status = resp.status();
    assert!(
        status.is_server_error() || status.is_client_error(),
        "trigger should force a non-2xx response: got {status}"
    );

    // Rollback assertion: no tenant row with this name may exist —
    // the entire transaction must have been rolled back.
    let tenant_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*)::bigint FROM tenants WHERE name = $1")
            .bind(&tenant_name)
            .fetch_one(&state.pool)
            .await
            .expect("count tenants");
    assert_eq!(
        tenant_count, 0,
        "tenant row must NOT exist after the inner insert failed"
    );

    // Belt-and-braces: no orphan workspace row either.
    let ws_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint FROM workspaces \
         WHERE name = $1",
    )
    .bind(format!("{tenant_name} Workspace"))
    .fetch_one(&state.pool)
    .await
    .expect("count workspaces");
    assert_eq!(
        ws_count, 0,
        "workspace row must NOT exist after the inner insert failed"
    );
}
